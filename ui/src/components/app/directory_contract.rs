//! Client synchronization and background PoW publishing for the permissionless
//! Public Board Directory contract (`fora-directory-contract`).

use crate::components::app::send_client_request;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::to_cbor_vec;
#[cfg(not(feature = "no-sync"))]
use dioxus::logger::tracing::{debug, warn};
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, Parameters, UpdateData};
#[cfg(not(feature = "no-sync"))]
use fora_directory_core::{
    derive_daily_author_tag, utc_day_from_ms, DirectoryActivityPingV1, PING_POW_BITS,
};
use fora_directory_core::{
    DirectoryDeltaV1, DirectoryGhostKeyProofV1, DirectoryListingV1, DirectoryParametersV1,
    DirectoryStateV1, SigningKeySet, HYBRID_DEFAULT, LISTING_POW_BITS, MAX_LISTING_POW_BITS,
};
#[cfg(not(feature = "no-sync"))]
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(feature = "no-sync"))]
use std::sync::{LazyLock, Mutex};

pub static DIRECTORY_STATE: GlobalSignal<DirectoryStateV1> =
    Global::new(DirectoryStateV1::default);
pub static DIRECTORY_SYNCED: GlobalSignal<bool> = Global::new(|| cfg!(feature = "no-sync"));
pub static DIRECTORY_LOADING: GlobalSignal<bool> = Global::new(|| false);
pub static DIRECTORY_LAST_FETCH_MS: GlobalSignal<i64> = Global::new(|| 0);

static DIRECTORY_LOAD_GEN: AtomicU64 = AtomicU64::new(0);
#[cfg(not(feature = "no-sync"))]
const DIRECTORY_LOAD_TIMEOUT_SECS: u64 = 10;

#[cfg(not(feature = "no-sync"))]
type SentPingKey = ([u8; 32], u32, [u8; 16]);

#[cfg(not(feature = "no-sync"))]
static SENT_PINGS_SESSION: LazyLock<Mutex<HashSet<SentPingKey>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Reset directory sync and in-flight flags after a WebSocket disconnect so
/// the next load/view re-subscribes without discarding cached directory state.
pub fn reset_sync_state_on_disconnect() {
    DIRECTORY_LOAD_GEN.fetch_add(1, Ordering::SeqCst);
    *DIRECTORY_SYNCED.write() = false;
    *DIRECTORY_LOADING.write() = false;
    *DIRECTORY_LAST_FETCH_MS.write() = 0;
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

static CACHED_DIRECTORY_KEY: std::sync::OnceLock<ContractKey> = std::sync::OnceLock::new();

pub fn directory_params() -> DirectoryParametersV1 {
    DirectoryParametersV1::new(format!(
        "fora:public-directory:r{}",
        fora_core::CONTRACT_REVISION
    ))
}

pub fn directory_key() -> ContractKey {
    *CACHED_DIRECTORY_KEY.get_or_init(|| {
        let params = directory_params();
        let encoded = Parameters::from(to_cbor_vec(&params));
        contract_key_for(WasmAsset::DirectoryContract, encoded)
    })
}

pub fn directory_contract_id() -> ContractInstanceId {
    *directory_key().id()
}

pub fn is_directory_contract_response(response: &ContractResponse) -> bool {
    let expected = directory_contract_id();
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id() == expected,
        ContractResponse::NotFound { instance_id } => *instance_id == expected,
        _ => false,
    }
}

/// Return the current active listing for `owner_vk` if listed in the directory.
pub fn listing_for_board(owner_vk: &KeySetId) -> Option<DirectoryListingV1> {
    let bytes = owner_vk.to_bytes();
    DIRECTORY_STATE
        .read()
        .entries
        .iter()
        .find(|e| e.listing.board_owner == bytes)
        .map(|e| e.listing.clone())
}

/// Non-reactive variant of `listing_for_board` for async/event-handler callers.
pub fn listing_for_board_peek(owner_vk: &KeySetId) -> Option<DirectoryListingV1> {
    let bytes = owner_vk.to_bytes();
    DIRECTORY_STATE
        .peek()
        .entries
        .iter()
        .find(|e| e.listing.board_owner == bytes)
        .map(|e| e.listing.clone())
}

fn highest_known_listing_meta(owner_bytes: &[u8; 32]) -> (u64, Option<i64>) {
    let state = DIRECTORY_STATE.peek();
    let mut best_gen = 0u64;
    let mut first_listed: Option<i64> = None;
    for entry in &state.entries {
        if &entry.listing.board_owner == owner_bytes
            && entry.listing.generation >= best_gen {
                best_gen = entry.listing.generation;
                first_listed = Some(entry.listing.first_listed_at);
            }
    }
    for tomb in &state.delisted {
        if &tomb.board_owner == owner_bytes && tomb.generation >= best_gen {
            best_gen = tomb.generation;
            first_listed = Some(tomb.first_listed_at);
        }
    }
    (best_gen, first_listed)
}

/// Fetch and subscribe to the global public board directory contract.
pub async fn load_directory(force: bool) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = force;
        *DIRECTORY_SYNCED.write() = true;
        *DIRECTORY_LOADING.write() = false;
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let now = now_ms();
        let last = *DIRECTORY_LAST_FETCH_MS.peek();
        if !force && now.saturating_sub(last) < 10_000 {
            return Ok(());
        }
        *DIRECTORY_LAST_FETCH_MS.write() = now;
        *DIRECTORY_LOADING.write() = true;
        let load_gen = DIRECTORY_LOAD_GEN
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        let contract_id = directory_contract_id();
        let res = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: contract_id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|e| format!("get public directory: {e}"));
        if res.is_err() {
            *DIRECTORY_LOADING.write() = false;
            *DIRECTORY_LAST_FETCH_MS.write() = last;
        } else {
            // Stop the refresh spinner after a short window if the directory
            // contract has not been published yet on Freenet (or peers do not
            // answer). If legacy directory generations exist, trigger the
            // backward carry-forward probe on timeout too (in case the node
            // did not emit an explicit NotFound) and keep loading active while
            // migration is running.
            crate::util::safe_spawn_local(async move {
                crate::util::sleep(std::time::Duration::from_secs(DIRECTORY_LOAD_TIMEOUT_SECS))
                    .await;
                if DIRECTORY_LOAD_GEN.load(Ordering::SeqCst) == load_gen
                    && *DIRECTORY_LOADING.peek()
                {
                    if crate::components::app::contract_migration::is_directory_migration_active_peek()
                    {
                        return;
                    }
                    if DIRECTORY_STATE.peek().entries.is_empty() {
                        let probed =
                            crate::components::app::contract_migration::maybe_start_standalone_probe(
                                crate::components::app::contract_migration::ContractKind::Directory,
                                contract_id,
                                to_cbor_vec(&directory_params()),
                            )
                            .await;
                        if probed {
                            return;
                        }
                    }
                    *DIRECTORY_LOADING.write() = false;
                }
            });
        }
        res
    }
}

async fn publish_directory_delta(delta: DirectoryDeltaV1) -> Result<(), String> {
    let params = directory_params();
    let merged_state = {
        let mut next = DIRECTORY_STATE.peek().clone();
        next.apply_delta(&params, &delta)?;
        *DIRECTORY_STATE.write() = next.clone();
        next
    };

    #[cfg(feature = "no-sync")]
    {
        let _ = merged_state;
        *DIRECTORY_SYNCED.write() = true;
        Ok(())
    }

    #[cfg(not(feature = "no-sync"))]
    {
        let key = directory_key();
        let synced = *DIRECTORY_SYNCED.peek();
        if synced {
            let delta_bytes = to_cbor_vec(&delta);
            match send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(delta_bytes.into()),
            }))
            .await
            {
                Ok(()) => return Ok(()),
                Err(err) => {
                    warn!("directory Update failed, falling back to Put: {err}");
                }
            }
        }
        let code = load_contract_code(WasmAsset::DirectoryContract).await?;
        let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code,
            Parameters::from(to_cbor_vec(&params)),
        )));
        let state = WrappedState::new(to_cbor_vec(&merged_state));
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state,
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|e| format!("put public directory: {e}"))
    }
}

/// Asynchronously grind a listing PoW nonce in browser-friendly chunks so the
/// UI stays responsive even at 22–26 bit difficulty.
async fn grind_listing_pow_async(
    namespace: &str,
    board_owner: &[u8; 32],
    generation: u64,
    updated_at: i64,
    min_pow_bits: u32,
    mut on_progress: impl FnMut(u64),
) -> (u64, u32) {
    const CHUNK: u64 = 65_536;
    let target = min_pow_bits.clamp(LISTING_POW_BITS, MAX_LISTING_POW_BITS);
    let mut nonce = 0u64;
    loop {
        if let Some((found, bits)) = DirectoryListingV1::grind_pow_chunk(
            namespace,
            board_owner,
            generation,
            updated_at,
            false,
            target,
            nonce,
            CHUNK,
        ) {
            on_progress(found.saturating_add(1));
            return (found, bits);
        }
        nonce = nonce.wrapping_add(CHUNK);
        on_progress(nonce);
        crate::util::sleep(std::time::Duration::from_millis(8)).await;
    }
}

/// Asynchronously grind an activity ping PoW nonce in small chunks.
#[cfg(not(feature = "no-sync"))]
async fn grind_ping_pow_async(
    namespace: &str,
    board_owner: &[u8; 32],
    day: u32,
    author_tag: &[u8; 16],
    timestamp_ms: i64,
    min_pow_bits: u32,
) -> u64 {
    const CHUNK: u64 = 65_536;
    let target = min_pow_bits.clamp(PING_POW_BITS, 22);
    let mut nonce = 0u64;
    loop {
        if let Some((found, _)) = DirectoryActivityPingV1::grind_pow_chunk(
            namespace,
            board_owner,
            day,
            author_tag,
            timestamp_ms,
            target,
            nonce,
            CHUNK,
        ) {
            return found;
        }
        nonce = nonce.wrapping_add(CHUNK);
        crate::util::sleep(std::time::Duration::from_millis(8)).await;
    }
}

/// Sign (with configurable async BLAKE3 PoW and optional GhostKey proof) and
/// publish or update a public board listing.
pub async fn publish_board_listing_with_options(
    owner_sk: ForaSigningKey,
    name: String,
    description: String,
    tag: String,
    min_pow_bits: u32,
    ghostkey_proof: Option<DirectoryGhostKeyProofV1>,
    on_progress: impl FnMut(u64),
) -> Result<u32, String> {
    let params = directory_params();
    let owner_bytes = owner_sk.key_set_id().to_bytes();
    let (prev_gen, prev_first) = highest_known_listing_meta(&owner_bytes);
    let now = now_ms();
    let first_listed_at = prev_first.unwrap_or(now).min(now);
    let generation = prev_gen.saturating_add(1).max(1);
    let signing_key_set = SigningKeySet::from_seed(owner_sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("failed to derive directory signing key set: {e}"))?;

    let (pow_nonce, achieved_bits) = grind_listing_pow_async(
        &params.namespace,
        &owner_bytes,
        generation,
        now,
        min_pow_bits,
        on_progress,
    )
    .await;

    let listing = DirectoryListingV1::new_signed_with_options(
        &params,
        owner_sk.verifying_key(),
        &signing_key_set,
        name,
        description,
        tag,
        first_listed_at,
        now,
        generation,
        false,
        min_pow_bits,
        Some(pow_nonce),
        ghostkey_proof,
    )?;

    publish_directory_delta(DirectoryDeltaV1 {
        listings: vec![listing],
        pings: Vec::new(),
    })
    .await?;
    Ok(achieved_bits)
}

/// Sign and publish an instant delist tombstone removing a board from the directory.
pub async fn delist_board(owner_sk: ForaSigningKey) -> Result<(), String> {
    let params = directory_params();
    let owner_bytes = owner_sk.key_set_id().to_bytes();
    let (prev_gen, prev_first) = highest_known_listing_meta(&owner_bytes);
    let now = now_ms();
    let first_listed_at = prev_first.unwrap_or(now).min(now);
    let generation = prev_gen.saturating_add(1).max(1);
    let signing_key_set = SigningKeySet::from_seed(owner_sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("failed to derive directory signing key set: {e}"))?;

    let listing = DirectoryListingV1::new_signed(
        &params,
        owner_sk.verifying_key(),
        &signing_key_set,
        String::new(),
        String::new(),
        String::new(),
        first_listed_at,
        now,
        generation,
        true,
    )?;

    publish_directory_delta(DirectoryDeltaV1 {
        listings: vec![listing],
        pings: Vec::new(),
    })
    .await
}

/// Fire-and-forget background activity ping after posting a topic or reply on a
/// public board. Strictly respects:
/// 1. User preference (`SHARE_DIRECTORY_ACTIVITY`, enabled by default, opt-out anytime)
/// 2. Board owner opt-in (only pings boards explicitly listed in the directory)
/// 3. Once-per-UTC-day per `(board, author)` deduplication (0 CPU / 0 traffic when already pinged)
pub fn maybe_ping_board_activity(board_owner: KeySetId, author_id: MemberId) {
    #[cfg(feature = "no-sync")]
    {
        let _ = (board_owner, author_id);
    }

    #[cfg(not(feature = "no-sync"))]
    {
        if !crate::components::app::share_directory_activity_for_board_peek(&board_owner) {
            return;
        }
        let owner_bytes = board_owner.to_bytes();
        let initial_ts = now_ms();
        let Ok(initial_day) = utc_day_from_ms(initial_ts) else {
            return;
        };
        let initial_tag = derive_daily_author_tag(&owner_bytes, author_id.as_bytes(), initial_day);

        if SENT_PINGS_SESSION
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(owner_bytes, initial_day, initial_tag))
        {
            return;
        }

        crate::util::safe_spawn_local(async move {
            // Brief yield so the UI renders the user's new post before any background work.
            crate::util::sleep(std::time::Duration::from_millis(80)).await;

            if !crate::components::app::share_directory_activity_for_board_peek(&board_owner) {
                return;
            }

            // Ensure we have fetched the directory at least once so we know if this board opted in.
            if !*DIRECTORY_SYNCED.peek() {
                let _ = load_directory(false).await;
                for _ in 0..10 {
                    if *DIRECTORY_SYNCED.peek() {
                        break;
                    }
                    crate::util::sleep(std::time::Duration::from_millis(200)).await;
                }
            }

            // Compute a single consistent `(ping_ts, ping_day, ping_tag)` after
            // awaiting directory sync so session deduplication, the signed ping
            // payload, and any error-path rollback stay identical across UTC
            // midnight rollovers.
            let ping_ts = now_ms();
            let Ok(ping_day) = utc_day_from_ms(ping_ts) else {
                return;
            };
            let ping_tag = derive_daily_author_tag(&owner_bytes, author_id.as_bytes(), ping_day);
            let ping_key = (owner_bytes, ping_day, ping_tag);

            // Only ping boards that are actively listed in the directory and not already
            // pinged today by this user's daily salted author_tag.
            let should_ping = {
                let state = DIRECTORY_STATE.peek();
                state
                    .entries
                    .iter()
                    .find(|e| e.listing.board_owner == owner_bytes)
                    .map(|entry| {
                        !entry
                            .recent_pings
                            .iter()
                            .any(|p| p.day == ping_day && p.author_tag == ping_tag)
                    })
                    .unwrap_or(false)
            };
            if !should_ping {
                return;
            }

            {
                let mut set = SENT_PINGS_SESSION
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !set.insert(ping_key) {
                    return;
                }
            }

            let params = directory_params();
            let board_id_b58 = bs58::encode(owner_bytes).into_string();
            let filter_prefs = crate::components::app::DIRECTORY_FILTER_PREFS.peek().clone();
            let ping_pow_bits = u32::from(
                filter_prefs
                    .board_ping_pow_overrides
                    .get(&board_id_b58)
                    .copied()
                    .unwrap_or(filter_prefs.send_ping_pow_bits),
            );

            // Per-identity GhostKey ping opt-in (with optional per-forum override).
            // Only the posting identity's own linked GhostKey is ever eligible,
            // guaranteeing that unlinked/anonymous aliases never leak another identity's GhostKey.
            let eligible_gk_fingerprint: Option<String> = {
                let boards = crate::components::app::BOARDS.peek();
                boards.map.get(&board_owner).and_then(|bd| {
                    let profile = boards.profile_for_board(bd)?;
                    let fp = profile.ghostkey_fingerprint.as_ref()?.trim();
                    if fp.is_empty() || profile.ghostkey_proof.is_none() {
                        return None;
                    }
                    let attach = filter_prefs
                        .board_ping_ghostkey_overrides
                        .get(&board_id_b58)
                        .copied()
                        .unwrap_or(profile.directory_ping_ghostkey);
                    attach.then(|| fp.to_string())
                })
            };

            let pow_nonce = grind_ping_pow_async(
                &params.namespace,
                &owner_bytes,
                ping_day,
                &ping_tag,
                ping_ts,
                ping_pow_bits,
            )
            .await;

            let gk_proof = if let Some(fp) = eligible_gk_fingerprint {
                match crate::components::app::ghostkey::sign_directory_ping_ghostkey_for_fingerprint(
                    &fp,
                    &params.namespace,
                    &owner_bytes,
                    ping_day,
                    &ping_tag,
                    ping_ts,
                    pow_nonce,
                )
                .await
                {
                    Ok((proof, _)) => Some(proof),
                    Err(err) => {
                        debug!("Optional GhostKey ping attestation skipped: {err}");
                        None
                    }
                }
            } else {
                None
            };

            match DirectoryActivityPingV1::new_with_options(
                &params,
                owner_bytes,
                author_id.as_bytes(),
                ping_ts,
                ping_pow_bits,
                Some(pow_nonce),
                gk_proof,
            ) {
                Ok(ping) => {
                    if let Err(err) = publish_directory_delta(DirectoryDeltaV1 {
                        listings: Vec::new(),
                        pings: vec![ping],
                    })
                    .await
                    {
                        debug!("background directory activity ping failed: {err}");
                        SENT_PINGS_SESSION
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&ping_key);
                    }
                }
                Err(err) => {
                    debug!("directory activity ping mine failed: {err}");
                    SENT_PINGS_SESSION
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&ping_key);
                }
            }
        });
    }
}

/// Stop the loading spinner when the Freenet node reports the global directory
/// contract has not been published yet (`not found` or GET failure).
/// Keeps `DIRECTORY_SYNCED` false so the first listing performs a full `Put`.
pub fn handle_directory_not_found() {
    DIRECTORY_LOAD_GEN.fetch_add(1, Ordering::SeqCst);
    *DIRECTORY_LOADING.write() = false;
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    let params = directory_params();
    match response {
        ContractResponse::GetResponse { state, .. } => {
            if !state.as_ref().is_empty() {
                let incoming: DirectoryStateV1 = fora_core::cbor_de::decode_slice(state.as_ref())
                    .map_err(|e| format!("decode directory state: {e}"))?;
                let mut merged = DIRECTORY_STATE.peek().clone();
                merged.merge_state(&params, &incoming)?;
                *DIRECTORY_STATE.write() = merged;
            }
            *DIRECTORY_SYNCED.write() = true;
            *DIRECTORY_LOADING.write() = false;
        }
        ContractResponse::PutResponse { key } => {
            *DIRECTORY_SYNCED.write() = true;
            *DIRECTORY_LOADING.write() = false;
            if let Err(err) = send_client_request(ClientRequest::ContractOp(
                ContractRequest::Subscribe {
                    key: *key.id(),
                    summary: None,
                },
            ))
            .await
            {
                dioxus::logger::tracing::warn!(
                    "Failed to subscribe to public directory {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { .. } => {
            *DIRECTORY_SYNCED.write() = true;
            *DIRECTORY_LOADING.write() = false;
        }
        ContractResponse::SubscribeResponse { .. } => {}
        ContractResponse::NotFound { instance_id } => {
            let probed = crate::components::app::contract_migration::maybe_start_standalone_probe(
                crate::components::app::contract_migration::ContractKind::Directory,
                instance_id,
                to_cbor_vec(&params),
            )
            .await;
            if !probed {
                *DIRECTORY_LOADING.write() = false;
                dioxus::logger::tracing::debug!(
                    "Directory contract not found on network yet: {instance_id}"
                );
            }
        }
        ContractResponse::UpdateNotification { update, .. } => {
            let mut merged = DIRECTORY_STATE.peek().clone();
            match update {
                UpdateData::State(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let incoming: DirectoryStateV1 = fora_core::cbor_de::decode_slice(bytes.as_ref())
                            .map_err(|e| format!("decode directory notification state: {e}"))?;
                        merged.merge_state(&params, &incoming)?;
                    }
                }
                UpdateData::Delta(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let delta: DirectoryDeltaV1 = fora_core::cbor_de::decode_slice(bytes.as_ref())
                            .map_err(|e| format!("decode directory notification delta: {e}"))?;
                        merged.apply_delta(&params, &delta)?;
                    }
                }
                UpdateData::StateAndDelta { state, delta } => {
                    if !state.as_ref().is_empty() {
                        let incoming: DirectoryStateV1 = fora_core::cbor_de::decode_slice(state.as_ref())
                            .map_err(|e| format!("decode directory state: {e}"))?;
                        merged.merge_state(&params, &incoming)?;
                    }
                    if !delta.as_ref().is_empty() {
                        let d: DirectoryDeltaV1 = fora_core::cbor_de::decode_slice(delta.as_ref())
                            .map_err(|e| format!("decode directory delta: {e}"))?;
                        merged.apply_delta(&params, &d)?;
                    }
                }
                _ => {}
            }
            *DIRECTORY_STATE.write() = merged;
            *DIRECTORY_SYNCED.write() = true;
            *DIRECTORY_LOADING.write() = false;
        }
        _ => {}
    }
    Ok(())
}
