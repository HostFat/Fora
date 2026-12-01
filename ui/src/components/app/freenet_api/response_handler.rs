mod get_response;
mod put_response;
mod subscribe_response;
mod update_notification;
mod update_response;

use super::board_synchronizer::BoardSynchronizer;
use super::error::SynchronizerError;
use crate::board_data::Boards;
use crate::components::app::chat_delegate::{
    complete_pending_response, is_legacy_delegate_key, mark_legacy_migration_done,
    note_legacy_migration_response_empty, save_boards_to_delegate, set_skip_legacy_cached,
    BOARDS_STORAGE_KEY, SKIP_LEGACY_STORAGE_KEY,
};
use crate::components::app::dm_delegate::{complete_dm_pending, is_dm_delegate_key};
use crate::components::app::document_title::update_document_title;
use crate::components::app::notifications::mark_initial_sync_complete;
use crate::components::app::sync_info::{BoardSyncStatus, SYNC_INFO};
use crate::components::app::{BOARDS, BOARDS_LOADED, DELEGATE_HAD_BOARDS};
use crate::util::owner_vk_to_contract_key;
use ciborium::de::from_reader;
use dioxus::logger::tracing::{error, info, warn};
use dioxus::prelude::ReadableExt;

use freenet_stdlib::client_api::{ContractResponse, HostResponse};
use freenet_stdlib::prelude::OutboundDelegateMsg;
pub use get_response::handle_get_response;
use plaza_core::board_state::privacy::PrivacyMode;
use plaza_core::board_state::ChatBoardParametersV1;
use plaza_core::chat_delegate::ChatDelegateResponseMsg;
use plaza_dm_core::delegate::DmDelegateResponseEnvelope;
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
    /// True if a re-PUT should be scheduled (subscription failed but we have local state)
    pub needs_reput: bool,
    /// True if subscriptions were initiated and need timeout monitoring
    pub subscriptions_initiated: bool,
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
                if crate::components::app::section_contract::is_section_contract_response(
                    &contract_response,
                ) {
                    crate::components::app::section_contract::handle_contract_response(
                        contract_response,
                    )
                    .await?;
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
                    flags.needs_reput = handle_subscribe_response(key, subscribed);
                    if subscribed {
                        // Fetch current contract state after successful subscribe.
                        // On reconnect, boards loaded from delegate storage may be stale.
                        // Subscribe doesn't return state, so we need an explicit GET.
                        if let Err(e) = self.board_synchronizer.get_contract_state(&key).await {
                            error!(
                                "Failed to GET state after subscribe for {}: {}",
                                key.id(),
                                e
                            );
                        }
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

                info!(
                    "Received delegate response from API with key: {:?} containing {} values",
                    key,
                    values.len()
                );
                for (i, v) in values.iter().enumerate() {
                    info!("Processing delegate response value #{}", i);
                    if is_dm_delegate_key(key.bytes())
                        || crate::components::app::dm_delegate::is_legacy_dm_delegate_key(
                            key.bytes(),
                        )
                    {
                        if let OutboundDelegateMsg::ApplicationMessage(app_msg) = v {
                            match from_reader::<DmDelegateResponseEnvelope, _>(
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
                            info!(
                                "Delegate response is an ApplicationMessage ({} bytes), processed flag: {}",
                                app_msg.payload.len(),
                                app_msg.processed
                            );

                            // Try to deserialize as a response
                            let deserialization_result = from_reader::<ChatDelegateResponseMsg, _>(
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
                                    ChatDelegateResponseMsg::StoreSigningKeyResponse {
                                        board_key,
                                        result,
                                    } => format!(
                                        "StoreSigningKeyResponse board={board_key:?} result={result:?}"
                                    ),
                                    ChatDelegateResponseMsg::GetPublicKeyResponse {
                                        board_key,
                                        public_key,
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

                                // Try to complete any pending request waiting for this response
                                let completed = complete_pending_response(response.clone());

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

                                        // Check if this is the startup boards load.
                                        // Save-merge reads must not re-run startup.
                                        if key.as_bytes() == BOARDS_STORAGE_KEY
                                            && !crate::components::app::chat_delegate::BOARDS_READ_FOR_MERGE
                                                .swap(false, std::sync::atomic::Ordering::SeqCst)
                                        {
                                            if let Some(boards_data) = value {
                                                // Decode with per-board recovery support
                                                match Boards::decode(&boards_data)
                                                    .ok_or_else(|| "Boards::decode returned None".to_string())
                                                {
                                                    Ok(loaded_boards) => {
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
                                                        // Older blobs kept the image index
                                                        // and the composer queues inside the
                                                        // board map. Note them after the merge
                                                        // so a save cannot read them from an
                                                        // empty map first.
                                                        let had_legacy_images =
                                                            !loaded_boards.owned_images.is_empty();
                                                        let had_legacy_pending =
                                                            loaded_boards.map.values().any(|board| {
                                                                !board.pending_uploads.is_empty()
                                                            });

                                                        // Collect board keys and signing keys before merge
                                                        // (must extract before loaded_boards is moved into defer)
                                                        let board_keys: Vec<_> = loaded_boards
                                                            .map
                                                            .keys()
                                                            .copied()
                                                            .collect();
                                                        let signing_keys: Vec<_> = loaded_boards
                                                            .map
                                                            .iter()
                                                            .map(|(key, board_data)| {
                                                                (
                                                                    *key,
                                                                    board_data.board_key(),
                                                                    board_data.self_sk.clone(),
                                                                )
                                                            })
                                                            .collect();
                                                        // Keep the states so each one can be put back on
                                                        // the node after a contract re-key.
                                                        let states_for_put: Vec<(
                                                            ed25519_dalek::VerifyingKey,
                                                            plaza_core::ChatBoardStateV1,
                                                        )> = loaded_boards
                                                            .map
                                                            .iter()
                                                            .map(|(key, board_data)| {
                                                                (*key, board_data.board_state.clone())
                                                            })
                                                            .collect();

                                                        // Merge the loaded boards with the current boards
                                                        let loaded_is_empty = loaded_boards.map.is_empty();
                                                        let current_is_empty = BOARDS.read().map.is_empty();
                                                        crate::util::defer(move || {
                                                            if loaded_is_empty && !current_is_empty {
                                                                info!("Ignoring an empty delegate board load over a non-empty map");
                                                                return;
                                                            }
                                                            BOARDS.with_mut(|current_boards| {
                                                            if let Err(e) = current_boards.merge(loaded_boards) {
                                                                error!("Failed to merge boards: {}", e);
                                                                crate::components::app::toasts::show_error(format!(
                                                                    "Load merge failed: {e}"
                                                                ));
                                                            } else {
                                                                info!("Successfully merged boards from delegate");

                                                                // Re-decrypt ALL secret versions for each board (secrets are #[serde(skip)]).
                                                                // The active profile may have no recipient blob after a join or a
                                                                // profile switch; the owner key and every stored profile are tried too,
                                                                // so a reload does not leave the board on "key missing".
                                                                let profiles = current_boards.profiles.clone();
                                                                for board_data in current_boards.map.values_mut() {
                                                                    if board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private {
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
                                                            crate::util::owned_images::note_legacy(
                                                                had_legacy_images,
                                                            );
                                                            crate::util::pending_uploads::note_legacy(
                                                                had_legacy_pending,
                                                            );
                                                            // Saves are refused until this is true, so set it only
                                                            // after the merge has placed the stored boards in BOARDS.
                                                            *BOARDS_LOADED.write() = true;
                                                            // Send any upgrade pointer now,
                                                            // before a reload can drop the
                                                            // non-persisted migration record.
                                                            wasm_bindgen_futures::spawn_local(async {
                                                                futures_timer::Delay::new(
                                                                    std::time::Duration::from_secs(2),
                                                                )
                                                                .await;
                                                                let _ = crate::components::app::freenet_api::board_synchronizer::send_upgrade_pointers().await;
                                                            });
                                                        });

                                                        // The board list is already usable; fetch the
                                                        // larger image index separately so startup does not
                                                        // wait for it.
                                                        wasm_bindgen_futures::spawn_local(async {
                                                            crate::components::app::chat_delegate::fire_load_owned_images_request().await;
                                                            crate::components::app::chat_delegate::fire_load_pending_uploads_request().await;
                                                        });

                                                        // Update document title after merge so board data exists
                                                        crate::util::defer(|| {
                                                            update_document_title();
                                                        });

                                                        // Migrate signing keys to delegate for each loaded board
                                                        // (uses pre-extracted signing_keys since BOARDS merge is deferred)
                                                        info!("Migrating signing keys to delegate for {} boards", signing_keys.len());
                                                        for (
                                                            board_key,
                                                            delegate_board_key,
                                                            signing_key,
                                                        ) in &signing_keys
                                                        {
                                                            {
                                                                // Spawn async migration task
                                                                let board_key_copy = *board_key;
                                                                let delegate_board_key =
                                                                    *delegate_board_key;
                                                                let signing_key =
                                                                    signing_key.clone();
                                                                wasm_bindgen_futures::spawn_local(
                                                                    async move {
                                                                        let migrated = crate::signing::migrate_signing_key(
                                                                        delegate_board_key,
                                                                        &signing_key,
                                                                    )
                                                                    .await;

                                                                        if migrated {
                                                                            // Must defer signal mutations from spawn_local to
                                                                            // avoid RefCell already borrowed panics in Dioxus runtime
                                                                            crate::util::defer(
                                                                                move || {
                                                                                    BOARDS.with_mut(|boards| {
                                                                                if let Some(board_data) = boards.map.get_mut(&board_key_copy) {
                                                                                    board_data.key_migrated_to_delegate = true;
                                                                                }
                                                                            });
                                                                                },
                                                                            );
                                                                        }
                                                                    },
                                                                );
                                                            }
                                                        }

                                                        // Mark all loaded boards as having completed initial sync
                                                        // and subscribe to receive updates
                                                        for board_key in &board_keys {
                                                            let board_key_copy = *board_key;
                                                            crate::util::defer(move || {
                                                                mark_initial_sync_complete(
                                                                    &board_key_copy,
                                                                );
                                                            });
                                                        }

                                                        // Subscribe to each loaded board's contract
                                                        info!(
                                                            "Subscribing to {} boards loaded from delegate",
                                                            board_keys.len()
                                                        );
                                                        for board_key in board_keys {
                                                            // Register the board in SYNC_INFO
                                                            crate::util::defer(move || {
                                                                SYNC_INFO
                                                                    .write()
                                                                    .register_new_board(board_key);
                                                                SYNC_INFO
                                                                    .write()
                                                                    .update_sync_status(
                                                                    &board_key,
                                                                    BoardSyncStatus::Subscribing,
                                                                );
                                                            });

                                                            // A board loaded from the delegate may have
                                                            // been created with an older contract build.
                                                            // Put the state back first: the node must
                                                            // cache the WASM and parameters before a
                                                            // subscribe can succeed.
                                                            if let Some((_, state)) = states_for_put
                                                                .iter()
                                                                .find(|(key, _)| key == &board_key)
                                                            {
                                                                match republish_board(board_key, state).await {
                                                                    Ok(()) => info!(
                                                                        "Re-published board state for {:?}",
                                                                        owner_vk_to_contract_key(&board_key).id()
                                                                    ),
                                                                    Err(e) => error!(
                                                                        "Failed to re-publish board {:?}: {}",
                                                                        owner_vk_to_contract_key(&board_key).id(),
                                                                        e
                                                                    ),
                                                                }
                                                            }

                                                            // Get contract key and subscribe
                                                            let contract_key =
                                                                owner_vk_to_contract_key(
                                                                    &board_key,
                                                                );
                                                            if let Err(e) = self
                                                                .board_synchronizer
                                                                .subscribe_to_contract(
                                                                    &contract_key,
                                                                )
                                                                .await
                                                            {
                                                                error!(
                                                                    "Failed to subscribe to loaded board {:?}: {}",
                                                                    contract_key.id(),
                                                                    e
                                                                );
                                                            } else {
                                                                info!(
                                                                    "Successfully sent subscribe request for loaded board {:?}",
                                                                    contract_key.id()
                                                                );
                                                                // Mark that subscriptions were initiated so timeout monitoring can be scheduled
                                                                flags.subscriptions_initiated =
                                                                    true;
                                                            }
                                                        }

                                                        // If this was from a legacy delegate, save to the new delegate
                                                        if is_legacy_delegate {
                                                            if !loaded_is_empty {
                                                                info!("Migrating board data from legacy delegate to new delegate");
                                                                wasm_bindgen_futures::spawn_local(
                                                                    async {
                                                                        match save_boards_to_delegate()
                                                                            .await
                                                                        {
                                                                            Ok(_) => {
                                                                                info!("Successfully migrated board data to new delegate");
                                                                                mark_legacy_migration_done();
                                                                                crate::components::app::chat_delegate::compact_older_legacy_delegates().await;
                                                                            }
                                                                            Err(e) => {
                                                                                error!("Failed to migrate board data to new delegate: {}", e);
                                                                                // Don't mark as done - will retry on next startup
                                                                            }
                                                                        }
                                                                    },
                                                                );
                                                            } else {
                                                                note_legacy_migration_response_empty();
                                                            }
                                                        } else if !loaded_is_empty {
                                                            // Current delegate returned non-empty boards - no migration needed
                                                            mark_legacy_migration_done();
                                                        }
                                                    }
                                                    Err(e) => {
                                                        error!(
                                                            "Failed to deserialize boards data: {}",
                                                            e
                                                        );
                                                    }
                                                }
                                            } else if is_legacy_delegate {
                                                info!("No boards data found in legacy delegate");
                                                note_legacy_migration_response_empty();
                                            } else {
                                                info!("No boards data found in delegate");
                                                // Nothing stored in current delegate yet: allow saving
                                                // new boards, but do NOT mark legacy migration done here
                                                // so legacy delegates can still be checked.
                                                *BOARDS_LOADED.write() = true;
                                            }
                                        } else if key.as_bytes()
                                            == crate::components::app::chat_delegate::OWNED_IMAGES_STORAGE_KEY
                                        {
                                            let loaded = value.and_then(|bytes| {
                                                match from_reader::<
                                                    Vec<crate::board_data::OwnedImage>,
                                                    _,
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
                                                let has_any = !BOARDS.read().owned_images.is_empty();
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
                                                    .read()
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
}

/// Put a board state to the node with the bundled contract. Used after a
/// contract re-key so a board loaded from the delegate has a contract the
/// node can update.
pub(crate) async fn republish_board(
    owner: ed25519_dalek::VerifyingKey,
    state: &plaza_core::ChatBoardStateV1,
) -> Result<(), String> {
    use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
    use freenet_stdlib::prelude::{
        ContractCode, ContractContainer, ContractWasmAPIVersion, Parameters, WrappedContract,
        WrappedState,
    };
    let parameters = ChatBoardParametersV1 { owner };
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        std::sync::Arc::new(ContractCode::from(crate::constants::BOARD_CONTRACT_WASM)),
        Parameters::from(crate::util::to_cbor_vec(&parameters)),
    )));
    let request = ContractRequest::Put {
        contract,
        state: WrappedState::new(crate::util::to_cbor_vec(state)),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    };
    crate::components::app::send_client_request(ClientRequest::ContractOp(request))
        .await
        .map_err(|error| error.to_string())
}
