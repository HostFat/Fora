mod get_response;
mod put_response;
mod subscribe_response;
mod update_notification;
mod update_response;

use super::board_synchronizer::BoardSynchronizer;
use super::error::SynchronizerError;
use crate::board_data::Boards;
use crate::components::app::chat_delegate::{
    clear_pending_scrubbed_boards, complete_legacy_pending_response, complete_pending_response,
    fire_load_signing_key_vault_request, has_pending_scrubbed_boards, is_legacy_delegate_key,
    mark_legacy_migration_done, save_boards_to_delegate, set_skip_legacy_cached,
    spawn_mirror_signing_keys, spawn_upgrade_key_vault_from_boards, stash_pending_scrubbed_boards,
    take_pending_scrubbed_boards, BOARDS_STORAGE_KEY, SIGNING_KEYS_VAULT_STORAGE_KEY,
    SKIP_LEGACY_STORAGE_KEY,
};
use crate::components::app::dm_delegate::{complete_dm_pending, is_dm_delegate_key};
use crate::components::app::document_title::update_document_title;
use crate::components::app::sync_info::{BoardSyncStatus, SYNC_INFO};
use crate::components::app::{BOARDS, BOARDS_LOADED, DELEGATE_HAD_BOARDS};
use crate::util::owner_vk_to_contract_key;
use fora_core::cbor_de::decode_slice;
use dioxus::logger::tracing::{debug, error, info, warn};
use dioxus::prelude::ReadableExt;

use freenet_stdlib::client_api::{ContractResponse, HostResponse};
use freenet_stdlib::prelude::OutboundDelegateMsg;
pub use get_response::handle_get_response;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::chat_delegate::ChatDelegateResponseMsg;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_dm_core::delegate::DmDelegateResponseEnvelope;
pub use put_response::handle_put_response;
pub use subscribe_response::handle_subscribe_response;
pub use update_notification::handle_update_notification;
pub use update_response::handle_update_response;

/// Handles responses from the Freenet API
pub struct ResponseHandler {
    board_synchronizer: BoardSynchronizer,
}

/// Response flags returned from handle_api_response
#[derive(Default)]
pub struct ResponseFlags {
    /// Backoff delay (ms) if a re-PUT should be scheduled (subscription failed
    /// but we have local state and are within the retry cap).
    pub reput_delay_ms: Option<u64>,
    /// True if subscriptions were initiated and need timeout monitoring
    pub subscriptions_initiated: bool,
    /// True when more `Disconnected` boards are ready and waiting for a
    /// `MAX_CONCURRENT_BOARD_PUTS` slot to open.
    pub has_more_disconnected: bool,
}

impl ResponseHandler {
    pub fn new(board_synchronizer: BoardSynchronizer) -> Self {
        Self { board_synchronizer }
    }

    // Create a new ResponseHandler that shares the same BoardSynchronizer
    pub fn new_with_shared_synchronizer(synchronizer: &BoardSynchronizer) -> Self {
        // Clone the BoardSynchronizer to share the same state
        Self {
            board_synchronizer: synchronizer.clone(),
        }
    }

    /// Handles individual API responses.
    /// Returns flags indicating what follow-up actions are needed.
    pub async fn handle_api_response(
        &mut self,
        response: HostResponse,
    ) -> Result<ResponseFlags, SynchronizerError> {
        let mut flags = ResponseFlags::default();

        match response {
            HostResponse::Ok => {
                info!("Received OK response from API");
            }
            HostResponse::ContractResponse(contract_response) => {
                crate::components::app::unsubscribe::note_contract_response(&contract_response);
                if matches!(
                    contract_response,
                    ContractResponse::UnsubscribeResponse { .. }
                ) {
                    return Ok(flags);
                }
                if let ContractResponse::PutResponse { key } = &contract_response {
                    crate::components::app::put_guard::note_put_completed(key.id());
                }
                crate::components::app::contract_migration::maybe_subscribe_on_put_response(
                    &contract_response,
                )
                .await;
                if crate::components::app::contract_migration::handle_deep_waiter_response(
                    &contract_response,
                ) {
                    return Ok(flags);
                }
                if crate::components::app::contract_migration::is_legacy_probe_response(
                    &contract_response,
                ) {
                    if let Some(carried) =
                        crate::components::app::contract_migration::handle_probe_response(
                            contract_response,
                        )
                        .await
                    {
                        let synthetic = ContractResponse::GetResponse {
                            key: carried.current_key,
                            contract: None,
                            state: freenet_stdlib::prelude::WrappedState::new(carried.state_bytes),
                        };
                        return Box::pin(self.handle_api_response(
                            HostResponse::ContractResponse(synthetic),
                        ))
                        .await;
                    }
                    return Ok(flags);
                }
                if crate::util::site_mirror::handle_mirror_contract_response(
                    &contract_response,
                ) {
                    return Ok(flags);
                }
                if crate::util::media_share::handle_media_page_contract_response(
                    &contract_response,
                ) {
                    return Ok(flags);
                }
                if crate::components::app::web_update::is_web_container_response(
                    &contract_response,
                ) {
                    crate::components::app::web_update::handle_contract_response(
                        contract_response,
                    )
                    .await;
                    return Ok(flags);
                }
                if crate::components::app::dm_contract::is_dm_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::dm_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::directory_contract::is_directory_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::directory_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::fork_contract::is_fork_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::fork_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::topic_meta_contract::is_topic_meta_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::topic_meta_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::file_contract::is_file_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::file_contract::handle_contract_response(
                        &contract_response,
                    );
                    return Ok(flags);
                }
                if crate::components::app::attestation_contract::is_attestation_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::attestation_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::ephemeral_contract::is_ephemeral_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::ephemeral_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::canary_contract::is_canary_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::canary_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::mod_overlay_contract::is_mod_overlay_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::mod_overlay_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::media_v2_contract::is_media_v2_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::media_v2_contract::handle_contract_response(
                        &contract_response,
                    );
                    return Ok(flags);
                }
                if crate::components::app::imageboard_contract::is_imageboard_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::imageboard_contract::handle_contract_response(
                        &contract_response,
                    );
                    return Ok(flags);
                }
                if crate::components::app::pow_signal_contract::is_pow_signal_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::pow_signal_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::freenet_bitcoin::is_freenet_bitcoin_response(
                    &contract_response,
                ) {
                    crate::components::app::freenet_bitcoin::handle_contract_response(
                        contract_response,
                    )
                    .await;
                    return Ok(flags);
                }
                if crate::components::app::vault_contract::is_vault_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::vault_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::dm_inbox_contract::is_dm_inbox_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::dm_inbox_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::activity_contract::is_activity_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::activity_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::moderation_contract::is_moderation_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::moderation_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::profile_contract::is_profile_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::profile_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::member_contract::is_member_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::member_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::secret_contract::is_secret_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::secret_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::section_contract::is_section_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::section_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                if crate::components::app::viso_client::is_viso_persona_response(
                    &contract_response,
                ) {
                    crate::components::app::viso_client::handle_viso_persona_response(
                        contract_response,
                    );
                    return Ok(flags);
                }
                if crate::components::app::topic_contract::is_topic_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::topic_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
                    return Ok(flags);
                }
                match contract_response {
                ContractResponse::GetResponse {
                    key,
                    contract: _,
                    state,
                } => {
                    handle_get_response(
                        &mut self.board_synchronizer,
                        key,
                        Vec::new(),
                        state.to_vec(),
                    )
                    .await?;
                }
                ContractResponse::PutResponse { key } => {
                    handle_put_response(&mut self.board_synchronizer, key).await?;
                }
                ContractResponse::UpdateNotification { key, update } => {
                    handle_update_notification(&mut self.board_synchronizer, key, update)?;
                }
                ContractResponse::UpdateResponse { key, summary } => {
                    handle_update_response(key, summary.to_vec());
                }
                ContractResponse::SubscribeResponse { key, subscribed } => {
                    let already_subscribed = {
                        let sync_info = SYNC_INFO.peek();
                        sync_info
                            .get_owner_vk_for_instance_id(key.id())
                            .and_then(|owner_vk| sync_info.sync_status_of(&owner_vk))
                            == Some(BoardSyncStatus::Subscribed)
                    };
                    flags.reput_delay_ms = handle_subscribe_response(key, subscribed);
                    flags.has_more_disconnected =
                        SYNC_INFO.peek().has_disconnected_boards_ready();
                    if subscribed && !already_subscribed {
                        // Fetch current contract state after transitioning into
                        // Subscribed. On reconnect, boards loaded from delegate
                        // storage may be stale. Subscribe doesn't return state,
                        // so we need an explicit GET once per subscription.
                        if let Err(e) = self.board_synchronizer.get_contract_state(&key).await {
                            error!(
                                "Failed to GET state after subscribe for {}: {}",
                                key.id(),
                                e
                            );
                        }
                    }
                }
                ContractResponse::NotFound { instance_id } => {
                    debug!("Contract not found on network: {}", instance_id);
                    let owner_vk = SYNC_INFO
                        .peek()
                        .get_owner_vk_for_instance_id(&instance_id)
                        .or_else(|| {
                            crate::components::app::PENDING_INVITES
                                .peek()
                                .map
                                .keys()
                                .copied()
                                .find(|k| *owner_vk_to_contract_key(k).id() == instance_id)
                        })
                        .or_else(|| {
                            BOARDS
                                .peek()
                                .map
                                .iter()
                                .find(|(_, b)| *b.contract_key.id() == instance_id)
                                .map(|(k, _)| *k)
                        });
                    if let Some(owner_vk) = owner_vk {
                        crate::components::app::contract_migration::maybe_start_board_probe(
                            owner_vk,
                            instance_id,
                        )
                        .await;
                    }
                }
                _ => {
                    info!("Unhandled contract response: {:?}", contract_response);
                }
                }
            }
            HostResponse::DelegateResponse { key, values } => {
                // Check if this is a response from any known legacy delegate
                let is_legacy_delegate = is_legacy_delegate_key(key.bytes());
                if is_legacy_delegate {
                    info!("Received response from LEGACY delegate - checking for migration data");
                }

                debug!(
                    "Received delegate response from API with key: {:?} containing {} values",
                    key,
                    values.len()
                );
                for (i, v) in values.iter().enumerate() {
                    debug!("Processing delegate response value #{}", i);
                    if crate::components::app::ghostkey::is_ghostkey_delegate_key(key.bytes()) {
                        if let OutboundDelegateMsg::ApplicationMessage(app_msg) = v {
                            if !crate::components::app::ghostkey::complete_pending_response(
                                app_msg.payload.as_slice(),
                            ) {
                                warn!("GhostKey delegate response had no pending waiter");
                            }
                        }
                        continue;
                    }
                    if is_dm_delegate_key(key.bytes())
                        || crate::components::app::dm_delegate::is_legacy_dm_delegate_key(
                            key.bytes(),
                        )
                    {
                        if let OutboundDelegateMsg::ApplicationMessage(app_msg) = v {
                            match decode_slice::<DmDelegateResponseEnvelope>(
                                app_msg.payload.as_slice(),
                            ) {
                                Ok(envelope) => {
                                    if !complete_dm_pending(
                                        envelope.request_id,
                                        envelope.response,
                                    ) {
                                        warn!(
                                            "DM response for unknown request {}",
                                            envelope.request_id
                                        );
                                    }
                                }
                                Err(error) => {
                                    error!("Could not decode DM delegate response: {error}");
                                }
                            }
                        }
                        continue;
                    }
                    match v {
                        OutboundDelegateMsg::ApplicationMessage(app_msg) => {
                            debug!(
                                "Delegate response is an ApplicationMessage ({} bytes), processed flag: {}",
                                app_msg.payload.len(),
                                app_msg.processed
                            );

                            // Try to deserialize as a response
                            let deserialization_result = decode_slice::<ChatDelegateResponseMsg>(
                                app_msg.payload.as_slice(),
                            );

                            if let Ok(response) = deserialization_result {
                                // Never log the whole value: the boards store can
                                // be tens of megabytes, and formatting it here
                                // freezes the page before it is applied.
                                let summary = match &response {
                                    ChatDelegateResponseMsg::GetResponse { key, value } => {
                                        format!(
                                            "GetResponse key={key:?} value_bytes={}",
                                            value.as_ref().map_or(0, Vec::len)
                                        )
                                    }
                                    ChatDelegateResponseMsg::ListResponse { keys } => {
                                        format!("ListResponse keys={}", keys.len())
                                    }
                                    ChatDelegateResponseMsg::StoreResponse {
                                        key,
                                        value_size,
                                        result,
                                    } => format!(
                                        "StoreResponse key={key:?} value_size={value_size} result={result:?}"
                                    ),
                                    ChatDelegateResponseMsg::DeleteResponse { key, result } => {
                                        format!("DeleteResponse key={key:?} result={result:?}")
                                    }
                                    ChatDelegateResponseMsg::ExportAllResponse {
                                        entries,
                                        truncated,
                                    } => format!(
                                        "ExportAllResponse entries={} truncated={truncated}",
                                        entries.len()
                                    ),
                                    ChatDelegateResponseMsg::StoreSigningKeyResponse {
                                        board_key,
                                        result,
                                    } => format!(
                                        "StoreSigningKeyResponse board={board_key:?} result={result:?}"
                                    ),
                                    ChatDelegateResponseMsg::GetPublicKeyResponse {
                                        board_key,
                                        public_key,
                                        ..
                                    } => format!(
                                        "GetPublicKeyResponse board={board_key:?} found={}",
                                        public_key.is_some()
                                    ),
                                    ChatDelegateResponseMsg::SignResponse {
                                        board_key,
                                        request_id,
                                        signature,
                                    } => format!(
                                        "SignResponse board={board_key:?} request={request_id} ok={}",
                                        signature.is_ok()
                                    ),
                                };
                                info!(
                                    "Successfully deserialized as ChatDelegateResponseMsg: {summary}"
                                );

                                // Route legacy delegate responses to legacy migration waiters first
                                // so they never collide with current-delegate pending requests.
                                if is_legacy_delegate
                                    && complete_legacy_pending_response(
                                        key.bytes(),
                                        response.clone(),
                                    ) {
                                        info!("Completed pending legacy delegate migration request");
                                        continue;
                                    }

                                // Try to complete any pending request waiting for this response
                                let completed = if is_legacy_delegate {
                                    false
                                } else {
                                    complete_pending_response(response.clone())
                                };

                                if completed {
                                    info!("Completed pending delegate request");
                                }

                                // Process the response based on its type
                                match response {
                                    ChatDelegateResponseMsg::GetResponse { key, value } => {
                                        if completed {
                                            info!(
                                                "GetResponse for key {:?} already delivered to pending caller",
                                                String::from_utf8_lossy(key.as_bytes())
                                            );
                                            continue;
                                        }
                                        info!(
                                            "Got value for key: {:?}, value present: {}",
                                            String::from_utf8_lossy(key.as_bytes()),
                                            value.is_some()
                                        );

                                        if key.as_bytes() == SKIP_LEGACY_STORAGE_KEY {
                                            let skip = value.is_some();
                                            set_skip_legacy_cached(skip);
                                            info!("Legacy migration skip marker present: {skip}");
                                            continue;
                                        }

                                        if key.as_bytes() == crate::util::hd_wallet::MASTER_SEED_STORAGE_KEY {
                                            if is_legacy_delegate {
                                                continue;
                                            }
                                            let parsed = value
                                                .as_deref()
                                                .and_then(crate::util::hd_wallet::MasterSeedStoreV1::decode);
                                            let has_seed = parsed.is_some();
                                            let sync_on = parsed
                                                .as_ref()
                                                .map(|s| s.vault_sync_enabled)
                                                .unwrap_or(false);
                                            if let Some(ref s) = parsed {
                                                crate::util::hd_wallet::cache_active_master_seed(
                                                    Some(s.master_seed),
                                                );
                                            }
                                            info!(
                                                "Loaded HD master seed store from delegate (present={has_seed}, vault_sync={sync_on})"
                                            );
                                            crate::util::defer(move || {
                                                crate::util::hd_wallet::apply_loaded_hd_store(parsed);
                                                if has_seed && sync_on {
                                                    crate::util::safe_spawn_local(async {
                                                        let _ = crate::components::app::vault_contract::load_and_subscribe_vault().await;
                                                    });
                                                }
                                            });
                                            continue;
                                        }

                                        if key.as_bytes() == SIGNING_KEYS_VAULT_STORAGE_KEY {
                                            if is_legacy_delegate {
                                                continue;
                                            }
                                            let had_keys = Boards::merge_loaded_key_vault_bytes(
                                                value.as_deref(),
                                            );
                                            info!(
                                                "Loaded signing key vault from delegate (has_keys={had_keys})"
                                            );
                                            if let Some((mut pending_boards, pending_is_legacy)) =
                                                take_pending_scrubbed_boards()
                                            {
                                                let hydrated = pending_boards
                                                    .hydrate_from_cached_key_vault();
                                                info!(
                                                    "Hydrated {hydrated} signing key(s) for pending startup boards load"
                                                );
                                                if pending_boards.has_any_scrubbed_keys() {
                                                    self.handle_unhydrated_scrubbed_boards(
                                                        pending_boards,
                                                        pending_is_legacy,
                                                        &mut flags,
                                                    )
                                                    .await;
                                                } else {
                                                    self.apply_loaded_boards_from_delegate(
                                                        pending_boards,
                                                        pending_is_legacy,
                                                        &mut flags,
                                                    )
                                                    .await;
                                                }
                                            }
                                            continue;
                                        }

                                        // Check if this is the startup boards load.
                                        // Save-merge reads must not re-run startup; the RAII guard
                                        // in `merge_stored_boards()` owns clearing the flag.
                                        if key.as_bytes() == BOARDS_STORAGE_KEY {
                                            if crate::components::app::chat_delegate::is_boards_read_for_merge()
                                            {
                                                info!(
                                                    "Ignoring unmatched boards_data GetResponse while save-merge is active"
                                                );
                                                continue;
                                            }
                                            if let Some(boards_data) = value {
                                                // Decode with per-board recovery support
                                                match Boards::decode(&boards_data)
                                                    .ok_or_else(|| "Boards::decode returned None".to_string())
                                                {
                                                    Ok(mut loaded_boards) => {
                                                        if loaded_boards.has_any_scrubbed_keys() {
                                                            if Boards::cached_key_vault_loaded() {
                                                                let hydrated = loaded_boards
                                                                    .hydrate_from_cached_key_vault();
                                                                info!(
                                                                    "Hydrated {hydrated} signing key(s) from cached vault during startup load"
                                                                );
                                                                if loaded_boards.has_any_scrubbed_keys() {
                                                                    clear_pending_scrubbed_boards();
                                                                    self.handle_unhydrated_scrubbed_boards(
                                                                        loaded_boards,
                                                                        is_legacy_delegate,
                                                                        &mut flags,
                                                                    )
                                                                    .await;
                                                                } else {
                                                                    clear_pending_scrubbed_boards();
                                                                    self.apply_loaded_boards_from_delegate(
                                                                        loaded_boards,
                                                                        is_legacy_delegate,
                                                                        &mut flags,
                                                                    )
                                                                    .await;
                                                                }
                                                            } else {
                                                                info!("boards_data arrived with scrubbed keys before signing key vault; waiting for vault response");
                                                                stash_pending_scrubbed_boards(
                                                                    loaded_boards,
                                                                    is_legacy_delegate,
                                                                );
                                                                wasm_bindgen_futures::spawn_local(
                                                                    async {
                                                                        futures_timer::Delay::new(
                                                                            std::time::Duration::from_millis(500),
                                                                        )
                                                                        .await;
                                                                        if has_pending_scrubbed_boards()
                                                                            && !Boards::cached_key_vault_loaded()
                                                                        {
                                                                            info!("Retrying signing key vault load for pending scrubbed boards");
                                                                            fire_load_signing_key_vault_request().await;
                                                                        }
                                                                    },
                                                                );
                                                            }
                                                        } else {
                                                            clear_pending_scrubbed_boards();
                                                            if !is_legacy_delegate {
                                                                // Old un-scrubbed `boards_data`: extract and store
                                                                // the vault in the background so future saves scrub it.
                                                                spawn_upgrade_key_vault_from_boards(
                                                                    &loaded_boards,
                                                                );
                                                            }
                                                            self.apply_loaded_boards_from_delegate(
                                                                loaded_boards,
                                                                is_legacy_delegate,
                                                                &mut flags,
                                                            )
                                                            .await;
                                                        }
                                                    }
                                                    Err(e) => {
                                                        error!(
                                                            "Failed to deserialize boards data: {}",
                                                            e
                                                        );
                                                        if !is_legacy_delegate {
                                                            *DELEGATE_HAD_BOARDS.write() = true;
                                                            *BOARDS_LOADED.write() = true;
                                                            crate::components::app::toasts::show_error(
                                                                "Could not decode saved board data from local storage. Restore from a backup or 24-word recovery phrase.",
                                                            );
                                                        }
                                                    }
                                                }
                                            } else if is_legacy_delegate {
                                                info!("No boards data found in legacy delegate");
                                            } else {
                                                info!("No boards data found in delegate");
                                                clear_pending_scrubbed_boards();
                                                // Nothing stored in current delegate yet: allow saving
                                                // new boards, but do NOT mark legacy migration done here
                                                // so legacy delegates can still be checked.
                                                *BOARDS_LOADED.write() = true;
                                            }
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::OWNED_IMAGES_STORAGE_KEY
                                        {
                                            let loaded = value.and_then(|bytes| {
                                                match decode_slice::<
                                                    Vec<crate::board_data::OwnedImage>,
                                                >(&bytes[..])
                                                {
                                                    Ok(list) => Some(list),
                                                    Err(error) => {
                                                        error!(
                                                            "Failed to deserialize the owned images: {error}"
                                                        );
                                                        None
                                                    }
                                                }
                                            });
                                            let legacy =
                                                crate::util::owned_images::take_legacy();
                                            crate::util::defer(move || {
                                                crate::util::owned_images::apply_loaded(loaded);
                                                let has_any = !BOARDS.peek().owned_images.is_empty();
                                                // The board blob still carried entries:
                                                // write them under the new key once. A
                                                // missing key with no legacy entries has
                                                // nothing to migrate.
                                                if legacy && has_any {
                                                    crate::util::owned_images::mark_dirty();
                                                    wasm_bindgen_futures::spawn_local(async {
                                                        if let Err(error) =
                                                            save_boards_to_delegate().await
                                                        {
                                                            warn!(
                                                                "Could not migrate the owned images: {error}"
                                                            );
                                                        }
                                                    });
                                                }
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::PENDING_UPLOADS_STORAGE_KEY
                                        {
                                            let store = value.and_then(|bytes| {
                                                crate::util::pending_uploads::decode_store(&bytes)
                                            });
                                            let legacy =
                                                crate::util::pending_uploads::take_legacy();
                                            // Queue the merge outside the message
                                            // loop; a zero-delay task is enough and
                                            // does not depend on the defer runtime.
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::util::pending_uploads::apply_store(store);
                                                let has_any = BOARDS
                                                    .peek()
                                                    .map
                                                    .values()
                                                    .any(|board| !board.pending_uploads.is_empty());
                                                if legacy && has_any {
                                                    crate::util::pending_uploads::mark_dirty();
                                                    if let Err(error) =
                                                        save_boards_to_delegate().await
                                                    {
                                                        warn!(
                                                            "Could not migrate the pending uploads: {error}"
                                                        );
                                                    }
                                                }
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::DM_UI_STATE_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::app::dm_inbox_contract::apply_persisted_ui_state(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::MEMBER_FAVORITES_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::members::apply_persisted_favorites(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::UI_PREFS_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::app::apply_persisted_ui_prefs(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::IB_PREFS_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::app::imageboard_contract::apply_persisted_ib_prefs(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::MEDIA_SHARES_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::util::media_share::apply_persisted_media_shares(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::BOOKMARKS_FOLLOWS_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::bookmarks_modal::apply_persisted_bookmarks_follows(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::TIME_MACHINE_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::app::time_machine::apply_persisted_time_machine(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::IB_TIME_MACHINE_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::app::ib_time_machine::apply_persisted_ib_time_machine(value);
                                            });
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::BTC_TIP_CACHE_STORAGE_KEY
                                        {
                                            wasm_bindgen_futures::spawn_local(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(10))
                                                    .await;
                                                crate::components::app::freenet_bitcoin::apply_persisted_btc_tip_cache(value);
                                            });
                                        } else {
                                            warn!(
                                                "Unexpected key in GetResponse: {:?}",
                                                String::from_utf8_lossy(key.as_bytes())
                                            );
                                        }
                                    }
                                    ChatDelegateResponseMsg::ListResponse { keys } => {
                                        info!("Listed {} keys", keys.len());
                                    }
                                    ChatDelegateResponseMsg::StoreResponse {
                                        key,
                                        result,
                                        value_size: _,
                                    } => match result {
                                        Ok(_) => info!(
                                            "Successfully stored key: {:?}",
                                            String::from_utf8_lossy(key.as_bytes())
                                        ),
                                        Err(e) => warn!(
                                            "Failed to store key: {:?}, error: {}",
                                            String::from_utf8_lossy(key.as_bytes()),
                                            e
                                        ),
                                    },
                                    ChatDelegateResponseMsg::DeleteResponse { key, result } => {
                                        match result {
                                            Ok(_) => info!(
                                                "Successfully deleted key: {:?}",
                                                String::from_utf8_lossy(key.as_bytes())
                                            ),
                                            Err(e) => warn!(
                                                "Failed to delete key: {:?}, error: {}",
                                                String::from_utf8_lossy(key.as_bytes()),
                                                e
                                            ),
                                        }
                                    }
                                    ChatDelegateResponseMsg::ExportAllResponse {
                                        entries,
                                        truncated,
                                    } => {
                                        info!(
                                            "Received ExportAllResponse with {} entries (truncated={})",
                                            entries.len(),
                                            truncated
                                        );
                                    }
                                    // Signing key management responses
                                    ChatDelegateResponseMsg::StoreSigningKeyResponse {
                                        board_key,
                                        result,
                                    } => match result {
                                        Ok(_) => {
                                            info!("Stored signing key for board: {:?}", board_key)
                                        }
                                        Err(e) => warn!("Failed to store signing key: {}", e),
                                    },
                                    ChatDelegateResponseMsg::GetPublicKeyResponse {
                                        board_key,
                                        public_key,
                                        ..
                                    } => {
                                        info!(
                                            "Got public key for board {:?}: present={}",
                                            board_key,
                                            public_key.is_some()
                                        );
                                    }
                                    ChatDelegateResponseMsg::SignResponse {
                                        board_key,
                                        signature,
                                        ..
                                    } => match signature {
                                        Ok(_) => info!("Got signature for board: {:?}", board_key),
                                        Err(e) => {
                                            warn!("Failed to sign for board {:?}: {}", board_key, e)
                                        }
                                    },
                                }
                            } else {
                                warn!("Failed to deserialize chat delegate response");
                            }
                        }
                        _ => {
                            warn!("Unhandled delegate response: {:?}", v);
                        }
                    }
                }
            }
            _ => {
                warn!("Unhandled API response: {:?}", response);
            }
        }
        Ok(flags)
    }

    pub fn get_board_synchronizer_mut(&mut self) -> &mut BoardSynchronizer {
        &mut self.board_synchronizer
    }

    // Get a reference to the board synchronizer
    pub fn get_board_synchronizer(&self) -> &BoardSynchronizer {
        &self.board_synchronizer
    }

    /// Recover gracefully when `boards_data` still contains scrubbed keys after
    /// signing-key vault hydration: drop only the unhydrated entries, preserve
    /// `DELEGATE_HAD_BOARDS = true` so empty saves cannot overwrite stored data,
    /// apply any valid remaining boards (or unblock `BOARDS_LOADED`), and show an
    /// actionable error toast so startup never deadlocks.
    async fn handle_unhydrated_scrubbed_boards(
        &mut self,
        mut loaded_boards: Boards,
        is_legacy_delegate: bool,
        flags: &mut ResponseFlags,
    ) {
        let had_any_boards = !loaded_boards.map.is_empty();
        let (dropped_boards, dropped_profiles) = loaded_boards.strip_unhydrated_scrubbed_entries();
        error!(
            "Boards loaded from delegate still had unhydrated scrubbed keys after vault load (dropped {} board(s), {} profile(s))",
            dropped_boards, dropped_profiles
        );
        if had_any_boards {
            *DELEGATE_HAD_BOARDS.write() = true;
        }
        crate::components::app::toasts::show_error(format!(
            "Some signing keys were missing from the local key vault ({dropped_boards} board(s), {dropped_profiles} profile(s) skipped). Restore from a backup or 24-word recovery phrase."
        ));
        if !loaded_boards.map.is_empty() || !loaded_boards.profiles.is_empty() {
            self.apply_loaded_boards_from_delegate(loaded_boards, is_legacy_delegate, flags)
                .await;
        } else if !is_legacy_delegate {
            *BOARDS_LOADED.write() = true;
        }
    }

    /// Merge a fully hydrated `Boards` snapshot loaded from delegate storage
    /// into runtime `BOARDS`, decrypt private/category secrets, republish and
    /// subscribe every board, and trigger legacy migration follow-up if needed.
    async fn apply_loaded_boards_from_delegate(
        &mut self,
        loaded_boards: Boards,
        is_legacy_delegate: bool,
        flags: &mut ResponseFlags,
    ) {
        let stored_pending: usize = loaded_boards
            .map
            .values()
            .map(|board| board.pending_uploads.len())
            .sum();
        info!(
            "Loaded boards from delegate: {} boards, {} pending uploads",
            loaded_boards.map.len(),
            stored_pending
        );

        if is_legacy_delegate {
            info!("Successfully loaded boards from LEGACY delegate - migrating to new delegate");
        } else {
            info!("Successfully loaded boards from delegate");
        }

        if !loaded_boards.map.is_empty() {
            *DELEGATE_HAD_BOARDS.write() = true;
        }
        // Older blobs kept the image index and the composer queues inside the
        // board map. Note them after the merge so a save cannot read them from
        // an empty map first.
        let had_legacy_images = !loaded_boards.owned_images.is_empty();
        let had_legacy_pending = loaded_boards
            .map
            .values()
            .any(|board| !board.pending_uploads.is_empty());

        // Collect board keys and mirror all board + profile signing keys
        // before loaded_boards is moved into defer.
        let board_keys: Vec<_> = loaded_boards.map.keys().copied().collect();
        spawn_mirror_signing_keys(&loaded_boards);
        // Keep the states so each one can be put back on the node after a
        // contract re-key.
        let states_for_put: Vec<(KeySetId, fora_core::ChatBoardStateV1)> = loaded_boards
            .map
            .iter()
            .map(|(key, board_data)| (*key, board_data.board_state.clone()))
            .collect();

        // Merge the loaded boards with the current boards
        let loaded_is_empty = loaded_boards.map.is_empty();
        let current_is_empty = BOARDS.peek().map.is_empty();
        crate::util::defer(move || {
            if loaded_is_empty && !current_is_empty {
                info!("Ignoring an empty delegate board load over a non-empty map");
                *BOARDS_LOADED.write() = true;
                return;
            }
            BOARDS.with_mut(|current_boards| {
                if let Err(e) = current_boards.merge(loaded_boards) {
                    error!("Failed to merge boards: {}", e);
                    crate::components::app::toasts::show_error(format!("Load merge failed: {e}"));
                } else {
                    info!("Successfully merged boards from delegate");

                    // Re-decrypt ALL secret versions for each board (secrets are #[serde(skip)]).
                    // The active profile may have no recipient blob after a join or a
                    // profile switch; the owner key and every stored profile are tried too,
                    // so a reload does not leave the board on "key missing".
                    let profiles = current_boards.profiles.clone();
                    for board_data in current_boards.map.values_mut() {
                        if board_data.board_state.configuration.configuration.privacy_mode
                            == PrivacyMode::Private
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
                            if board_data.is_current_owner()
                                && board_data.distribute_missing_board_secrets()
                            {
                                crate::components::app::mark_needs_sync(board_data.owner_vk);
                            }
                        }
                    }

                    // Open category secrets for each loaded board.
                    for board_data in current_boards.map.values_mut() {
                        board_data.decrypt_category_secrets();
                    }
                }
            });
            crate::util::owned_images::note_legacy(had_legacy_images);
            crate::util::pending_uploads::note_legacy(had_legacy_pending);
            // Saves are refused until this is true, so set it only after the
            // merge has placed the stored boards in BOARDS.
            *BOARDS_LOADED.write() = true;
            // Send any upgrade pointer now, before a reload can drop the
            // non-persisted migration record.
            wasm_bindgen_futures::spawn_local(async {
                futures_timer::Delay::new(std::time::Duration::from_secs(2)).await;
                let _ = crate::components::app::freenet_api::board_synchronizer::send_upgrade_pointers().await;
            });
        });

        // The board list is already usable; fetch the larger image index
        // separately so startup does not wait for it.
        wasm_bindgen_futures::spawn_local(async {
            crate::components::app::chat_delegate::fire_load_owned_images_request().await;
            crate::components::app::chat_delegate::fire_load_pending_uploads_request().await;
        });

        // Update document title after merge so board data exists
        crate::util::defer(|| {
            update_document_title();
        });

        // Subscribe to loaded boards with bounded concurrency so opening a tab
        // with many boards never fires an unbounded wave of 1 MiB PUTs at once.
        let mut ordered_keys = board_keys;
        if let Some(active_key) = crate::components::app::CURRENT_BOARD.peek().owner_key {
            if let Some(pos) = ordered_keys.iter().position(|k| *k == active_key) {
                if pos > 0 {
                    let active = ordered_keys.remove(pos);
                    ordered_keys.insert(0, active);
                }
            }
        }
        info!(
            "Subscribing to {} boards loaded from delegate (max {} concurrent PUTs)",
            ordered_keys.len(),
            super::constants::MAX_CONCURRENT_BOARD_PUTS
        );
        for board_key in ordered_keys {
            crate::components::app::vault_contract::evict_gap_probe_for_owner(&board_key);
            if matches!(
                SYNC_INFO.peek().sync_status_of(&board_key),
                Some(BoardSyncStatus::Subscribing | BoardSyncStatus::Subscribed)
            ) {
                info!(
                    "Board {:?} is already subscribing/subscribed; skipping duplicate republish",
                    owner_vk_to_contract_key(&board_key).id()
                );
                continue;
            }
            // Register every loaded board synchronously in SYNC_INFO so any
            // deferred batch picks it up via ProcessBoards once a slot frees.
            SYNC_INFO.with_mut(|sync_info| {
                sync_info.register_new_board(board_key);
            });
            if SYNC_INFO.peek().subscribing_count() >= super::constants::MAX_CONCURRENT_BOARD_PUTS {
                info!(
                    "Deferring initial republish for board {:?} until an active PUT slot completes",
                    owner_vk_to_contract_key(&board_key).id()
                );
                flags.subscriptions_initiated = true;
                continue;
            }
            let sent_revision = SYNC_INFO.with_mut(|sync_info| {
                sync_info.update_sync_status(&board_key, BoardSyncStatus::Subscribing);
                sync_info.local_revision_of(&board_key)
            });

            // A board loaded from the delegate may have been created with an
            // older contract build. Put the state back first: the node must
            // cache the WASM and parameters before a subscribe can succeed.
            // Do NOT send Subscribe immediately after Put — `handle_put_response`
            // subscribes once the node confirms the Put and caches the contract
            // (avoiding "contract WASM/parameters not cached locally" races).
            // For placeholder states, `republish_board` sends a subscribing GET
            // instead of a PUT.
            if let Some((_, state)) = states_for_put.iter().find(|(key, _)| key == &board_key) {
                match republish_board(board_key, state).await {
                    Ok(()) => {
                        info!(
                            "Initiated sync for loaded board {:?}",
                            owner_vk_to_contract_key(&board_key).id()
                        );
                        if !crate::board_data::is_placeholder_board_state(state, &board_key) {
                            SYNC_INFO.with_mut(|sync_info| {
                                sync_info.mark_sent_revision(&board_key, sent_revision, state);
                            });
                        }
                        flags.subscriptions_initiated = true;
                    }
                    Err(e) => {
                        error!(
                            "Failed to re-publish board {:?}: {}",
                            owner_vk_to_contract_key(&board_key).id(),
                            e
                        );
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info.update_sync_status(&board_key, BoardSyncStatus::Error(e));
                        });
                    }
                }
            } else {
                // Defensive fallback if no state snapshot was collected.
                let contract_key = owner_vk_to_contract_key(&board_key);
                if let Err(e) = self
                    .board_synchronizer
                    .subscribe_to_contract(&contract_key)
                    .await
                {
                    error!(
                        "Failed to subscribe to loaded board {:?}: {}",
                        contract_key.id(),
                        e
                    );
                } else {
                    flags.subscriptions_initiated = true;
                }
            }
        }

        // If this was from a legacy delegate, save to the new delegate
        if is_legacy_delegate && !loaded_is_empty {
            info!("Migrating board data from legacy delegate to new delegate");
            wasm_bindgen_futures::spawn_local(async {
                match save_boards_to_delegate().await {
                    Ok(_) => {
                        info!("Successfully migrated board data to new delegate");
                        mark_legacy_migration_done();
                        crate::components::app::chat_delegate::compact_older_legacy_delegates()
                            .await;
                    }
                    Err(e) => {
                        error!("Failed to migrate board data to new delegate: {}", e);
                        // Don't mark as done - will retry on next startup
                    }
                }
            });
        }
    }
}

/// Put a board state to the node with the bundled contract. Used after a
/// contract re-key so a board loaded from the delegate has a contract the
/// node can update.
///
/// If `state` is still an unsigned local placeholder (e.g. restored from the
/// HD vault or imported from a backup before its first network `GET`), this
/// sends a subscribing `ContractRequest::Get` instead of a `Put` — preventing
/// `InvalidSignature` rejections and letting legacy contract migration recover
/// the board if needed.
pub(crate) async fn republish_board(
    owner: KeySetId,
    state: &fora_core::ChatBoardStateV1,
) -> Result<(), String> {
    use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
    use freenet_stdlib::prelude::{
        ContractContainer, ContractWasmAPIVersion, Parameters, WrappedContract, WrappedState,
    };
    if crate::board_data::is_placeholder_board_state(state, &owner) {
        let contract_key = owner_vk_to_contract_key(&owner);
        info!(
            "Board {:?} holds a placeholder state; fetching via GET instead of PUT ({})",
            fora_core::board_state::member::MemberId::from(owner),
            contract_key.id()
        );
        let request = ContractRequest::Get {
            key: *contract_key.id(),
            return_contract_code: true,
            subscribe: true,
            blocking_subscribe: false,
        };
        return crate::components::app::send_client_request(ClientRequest::ContractOp(request))
            .await
            .map_err(|error| error.to_string());
    }
    let parameters = ChatBoardParametersV1 { owner };
    let code =
        crate::constants::load_contract_code(crate::constants::WasmAsset::BoardContract).await?;
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        Parameters::from(crate::util::to_cbor_vec(&parameters)),
    )));
    let slim_state = crate::components::app::sync_info::slim_root_state(state);
    let request = ContractRequest::Put {
        contract,
        state: WrappedState::new(crate::util::to_cbor_vec(&slim_state)),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    };
    crate::components::app::send_client_request(ClientRequest::ContractOp(request))
        .await
        .map_err(|error| error.to_string())
}
