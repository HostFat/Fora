use super::error::SynchronizerError;
use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::document_title::update_document_title;
use crate::components::app::freenet_api::constants::INVITATION_TIMEOUT_MS;
use crate::components::app::sync_info::{now_ms, BoardSyncStatus, SYNC_INFO};
use crate::components::app::{mark_needs_sync, BOARDS, PENDING_INVITES, WEB_API};
use crate::constants::{load_contract_code, WasmAsset};
use crate::invites::PendingBoardStatus;
use crate::util::{owner_vk_to_contract_key, to_cbor_vec};
use dioxus::logger::tracing::{error, info, warn};
use dioxus::prelude::*;
use freenet_scaffold::ComposableState;
use freenet_stdlib::{
    client_api::{ClientRequest, ContractRequest},
    prelude::{
        ContractContainer, ContractKey, ContractWasmAPIVersion, Parameters, UpdateData,
        WrappedContract, WrappedState,
    },
};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;
use std::sync::Arc;

/// Identifies contracts that have changed in order to send state updates to Freenet
#[derive(Clone, Default)]
pub struct BoardSynchronizer;

impl BoardSynchronizer {
    /// Applies a delta update to a board's state.
    ///
    /// Like update_board_state, deferred via setTimeout(0) on WASM to prevent
    /// re-entrant signal borrow issues. See update_board_state docs for details.
    pub(crate) fn apply_delta(&self, owner_vk: &KeySetId, delta: ChatBoardStateV1Delta) {
        let owner_vk = *owner_vk;
        crate::util::defer(move || {
            Self::apply_delta_inner(owner_vk, delta);
        });
    }

    /// Inner implementation of apply_delta, runs in a clean execution context on WASM.
    fn apply_delta_inner(owner_vk: KeySetId, delta: ChatBoardStateV1Delta) {
        // Set when the owner hands the board secret to a newly joined member,
        // so an update is sent without waiting for the next sync tick.
        let mut distributed_secrets = false;
        let mut applied_state: Option<ChatBoardStateV1> = None;
        let delta_for_baseline = delta.clone();

        BOARDS.with_mut(|boards| {
            if let Some(board_data) = boards.map.get_mut(&owner_vk) {
                let params = ChatBoardParametersV1 { owner: owner_vk };

                // Clone the state to avoid borrowing issues
                let state_clone = board_data.board_state.clone();

                match board_data
                    .board_state
                    .apply_delta(&state_clone, &params, &Some(delta))
                {
                    Ok(_) => {
                        applied_state = Some(board_data.board_state.clone());
                        board_data.decrypt_board_secrets();
                        board_data.decrypt_category_secrets();

                        // Keep cached self membership data up to date
                        board_data.capture_self_membership_data(&params);

                        // If we own a private board, hand the board secret to
                        // members who joined since the last distribution.
                        if board_data.is_private() && board_data.is_current_owner() {
                            if let Some(secrets_delta) =
                                board_data.generate_missing_member_secrets()
                            {
                                let state_before = board_data.board_state.clone();
                                let delta = ChatBoardStateV1Delta {
                                    secrets: Some(secrets_delta),
                                    ..Default::default()
                                };
                                match board_data.board_state.apply_delta(
                                    &state_before,
                                    &params,
                                    &Some(delta),
                                ) {
                                    Ok(_) => {
                                        info!("Distributed the board secret to new members");
                                        distributed_secrets = true;
                                    }
                                    Err(e) => {
                                        error!("Failed to distribute board secrets: {}", e)
                                    }
                                }
                            }
                        }

                        if board_data.is_current_owner()
                            && board_data.distribute_missing_board_secrets()
                        {
                            distributed_secrets = true;
                        }

                        if board_data.can_distribute_category_keys() {
                            if let Some(category_delta) =
                                board_data.generate_missing_category_secrets()
                            {
                                let state_before = board_data.board_state.clone();
                                let delta = ChatBoardStateV1Delta {
                                    category_secrets: Some(category_delta),
                                    ..Default::default()
                                };
                                match board_data.board_state.apply_delta(
                                    &state_before,
                                    &params,
                                    &Some(delta),
                                ) {
                                    Ok(_) => {
                                        info!("Distributed category secrets to new members");
                                        distributed_secrets = true;
                                    }
                                    Err(e) => {
                                        error!("Failed to distribute category secrets: {}", e)
                                    }
                                }
                            }
                        }

                        // Hybrid PQ sets for the board and restricted categories.
                        let mut pq_changed = board_data.generate_missing_pq_category_secrets();
                        if board_data.is_private() && board_data.is_current_owner() {
                            pq_changed |= board_data.generate_missing_pq_secrets();
                        }
                        if pq_changed {
                            info!("Distributed PQ secrets to new members");
                            distributed_secrets = true;
                        }

                        // Persist to delegate so state survives refresh
                        wasm_bindgen_futures::spawn_local(async {
                            if let Err(e) = save_boards_to_delegate().await {
                                error!("Failed to save boards to delegate after delta: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        error!("Failed to apply delta: {}", e);
                    }
                }
            } else {
                warn!("Board not found in boards map for apply_delta, ignoring delta");
            }
        });

        // Advance the last-synced baseline with the received remote delta so the
        // next ProcessBoards does not echo the received delta back to the network.
        // If local changes are still unacked, advance the previous baseline with the
        // remote delta so pending local changes are preserved for publishing.
        if let Some(new_state) = applied_state {
            SYNC_INFO.with_mut(|sync_info| {
                sync_info.register_new_board(owner_vk);
                if sync_info.has_unacked(&owner_vk) {
                    if let Some(mut baseline) = sync_info.last_synced_state(&owner_vk) {
                        let params = ChatBoardParametersV1 { owner: owner_vk };
                        let before = baseline.clone();
                        if baseline
                            .apply_delta(&before, &params, &Some(delta_for_baseline))
                            .is_ok()
                        {
                            sync_info.update_last_synced_state(&owner_vk, &baseline);
                            return;
                        }
                    }
                }
                sync_info.update_last_synced_state(&owner_vk, &new_state);
            });
        }

        // Update document title after BOARDS.with_mut completes
        update_document_title();

        // Push the secret distribution out immediately to `secret-contract`
        // shards (secrets never live on the slim root `fora-contract`).
        if distributed_secrets {
            if let Some(full_state) = BOARDS
                .peek()
                .map
                .get(&owner_vk)
                .map(|b| b.board_state.clone())
            {
                wasm_bindgen_futures::spawn_local(async move {
                    if let Err(e) =
                        crate::components::app::secret_contract::publish_board_secrets_from_state(
                            owner_vk,
                            &full_state,
                        )
                        .await
                    {
                        warn!("Failed to publish distributed secrets to secret-contract: {e}");
                    }
                });
            }
            mark_needs_sync(owner_vk);
        }
    }
}

impl BoardSynchronizer {
    pub fn new() -> Self {
        Self
    }

    /// Send updates to the network for any board that has changed locally
    /// Should be called after modification detected to Signal<Boards>
    pub async fn process_boards(&mut self) -> Result<(), SynchronizerError> {
        info!("Processing boards");

        // Check if WebAPI is available before processing invitations
        // This prevents updating status when we can't actually send requests
        let web_api_available = WEB_API.peek().is_some();

        // Reset stuck invitations that have been in Subscribing state too long
        if web_api_available {
            let stuck_invites: Vec<KeySetId> = {
                let pending = PENDING_INVITES.peek();
                let now = now_ms();
                pending
                    .map
                    .iter()
                    .filter(|(_, join)| {
                        matches!(join.status, PendingBoardStatus::Subscribing)
                            && join
                                .subscribing_since
                                .is_none_or(|since| now - since > INVITATION_TIMEOUT_MS as f64)
                    })
                    .map(|(vk, _)| *vk)
                    .collect()
            };
            for vk in stuck_invites {
                warn!(
                    "Invitation for {:?} stuck in Subscribing, resetting for retry",
                    MemberId::from(vk)
                );
                PENDING_INVITES.with_mut(|pending| {
                    if let Some(join) = pending.map.get_mut(&vk) {
                        join.status = PendingBoardStatus::PendingSubscription;
                        join.subscribing_since = None;
                        join.retry_count += 1;
                    }
                });
                SYNC_INFO
                    .write()
                    .update_sync_status(&vk, BoardSyncStatus::Disconnected);
            }
        }

        // First, check for pending invitations that need subscription
        // Collect keys that need subscription without holding the read lock
        let invites_to_subscribe: Vec<KeySetId> = if web_api_available {
            let pending_invites = PENDING_INVITES.peek();
            pending_invites
                .map
                .iter()
                .filter(|(_, join)| matches!(join.status, PendingBoardStatus::PendingSubscription))
                .map(|(key, _)| *key)
                .collect()
        } else {
            // WebAPI not available, skip invitation processing until connection established
            Vec::new()
        };

        if !invites_to_subscribe.is_empty() {
            info!(
                "Found {} pending invitations to subscribe to",
                invites_to_subscribe.len()
            );

            for owner_vk in invites_to_subscribe {
                info!(
                    "Subscribing to board for invitation: {:?}",
                    MemberId::from(owner_vk)
                );

                let contract_key = owner_vk_to_contract_key(&owner_vk);

                // Register the board in SYNC_INFO and update pending invite status atomically
                // This ensures the contract ID is associated with the owner_vk
                // when the response comes back, and prevents re-processing on retry
                info!(
                    "Registering board in SYNC_INFO for owner: {:?}, contract ID: {}",
                    MemberId::from(owner_vk),
                    contract_key.id()
                );

                // Use with_mut to scope the borrow properly and avoid AlreadyBorrowed errors
                SYNC_INFO.with_mut(|sync_info| {
                    sync_info.register_new_board(owner_vk);
                    sync_info.update_sync_status(&owner_vk, BoardSyncStatus::Subscribing);
                });

                // Update pending invite status to prevent re-processing on concurrent calls
                // and read the retry count to decide whether to request contract code
                let retry_count = PENDING_INVITES.with_mut(|pending| {
                    if let Some(join) = pending.map.get_mut(&owner_vk) {
                        join.status = PendingBoardStatus::Subscribing;
                        join.subscribing_since = Some(now_ms());
                        join.retry_count
                    } else {
                        0
                    }
                });

                // Always request contract code so the node caches the WASM locally.
                // Without cached WASM, subsequent Subscribe requests will be rejected
                // by the node (freenet-core#3601).
                let request_code = true;
                if retry_count >= 1 {
                    warn!("Retry #{} for {:?}", retry_count, MemberId::from(owner_vk));
                }

                let get_request = ContractRequest::Get {
                    key: *contract_key.id(),
                    return_contract_code: request_code,
                    // A pending invitation must fetch the contract even when
                    // this node does not cache it yet; a non-blocking,
                    // non-subscribing GET can return no response at all.
                    subscribe: true,
                    blocking_subscribe: true,
                };

                let client_request = ClientRequest::ContractOp(get_request);

                // WebAPI availability was checked at the start of this function
                if WEB_API.peek().is_some() {
                    match crate::components::app::send_client_request(client_request).await {
                        Ok(_) => {
                            info!("Sent GetRequest for board {:?}", MemberId::from(owner_vk));
                        }
                        Err(e) => {
                            error!(
                                "Error sending GetRequest to board {:?}: {}",
                                MemberId::from(owner_vk),
                                e
                            );
                            // Update pending invite status to error
                            PENDING_INVITES.with_mut(|pending| {
                                if let Some(join) = pending.map.get_mut(&owner_vk) {
                                    join.status = PendingBoardStatus::Error(e.to_string());
                                }
                            });
                        }
                    }
                } else {
                    // This shouldn't happen since we checked at the start, but handle gracefully
                    warn!("WebAPI became unavailable during processing, resetting status");
                    PENDING_INVITES.with_mut(|pending| {
                        if let Some(join) = pending.map.get_mut(&owner_vk) {
                            join.status = PendingBoardStatus::PendingSubscription;
                        }
                    });
                }
            }
        }

        info!("Checking for boards that need to be subscribed");

        // Fetch non-spectator placeholder boards (HD-vault restored / imported)
        // via GET (never PUT) so they retrieve their real signed state and
        // trigger legacy contract migration if needed.
        let placeholders_to_fetch = if web_api_available {
            SYNC_INFO.with_mut(|sync_info| sync_info.placeholder_boards_awaiting_fetch())
        } else {
            Vec::new()
        };

        for owner_vk in placeholders_to_fetch {
            let contract_key = owner_vk_to_contract_key(&owner_vk);
            info!(
                "Fetching placeholder board {:?} via GET (contract ID: {})",
                MemberId::from(owner_vk),
                contract_key.id()
            );
            let get_request = ContractRequest::Get {
                key: *contract_key.id(),
                return_contract_code: true,
                subscribe: true,
                blocking_subscribe: false,
            };
            if WEB_API.peek().is_some() {
                match crate::components::app::send_client_request(ClientRequest::ContractOp(
                    get_request,
                ))
                .await
                {
                    Ok(_) => {
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info
                                .update_sync_status(&owner_vk, BoardSyncStatus::Subscribing);
                        });
                    }
                    Err(e) => {
                        error!(
                            "Error sending GetRequest for placeholder board {:?}: {}",
                            MemberId::from(owner_vk),
                            e
                        );
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info.update_sync_status(
                                &owner_vk,
                                BoardSyncStatus::Error(e.to_string()),
                            );
                        });
                    }
                }
            }
        }

        // Only check boards_awaiting_subscription if WebAPI is available
        let boards_to_subscribe = if web_api_available {
            SYNC_INFO.with_mut(|sync_info| sync_info.boards_awaiting_subscription())
        } else {
            std::collections::HashMap::new()
        };

        if !boards_to_subscribe.is_empty() {
            let contract_code = match load_contract_code(WasmAsset::BoardContract).await {
                Ok(code) => code,
                Err(e) => {
                    error!("Failed to load board contract WASM for subscription: {e}");
                    SYNC_INFO.with_mut(|sync_info| {
                        for owner_vk in boards_to_subscribe.keys() {
                            sync_info.update_sync_status(
                                owner_vk,
                                BoardSyncStatus::Error(e.clone()),
                            );
                        }
                    });
                    return Ok(());
                }
            };
            for (owner_vk, state) in &boards_to_subscribe {
                info!("Subscribing to board: {:?}", MemberId::from(*owner_vk));

                let parameters = ChatBoardParametersV1 { owner: *owner_vk };
                let params_bytes = to_cbor_vec(&parameters);
                let parameters = Parameters::from(params_bytes);

                let contract_container = ContractContainer::from(ContractWasmAPIVersion::V1(
                    WrappedContract::new(Arc::clone(&contract_code), parameters),
                ));

                let wrapped_state = WrappedState::new(to_cbor_vec(state));

                // Create a put request without subscription (will subscribe after response)
                let contract_key = owner_vk_to_contract_key(owner_vk);
                let contract_id = contract_key.id();
                info!(
                    "Preparing PutRequest for board {:?} with contract ID: {}",
                    MemberId::from(*owner_vk),
                    contract_id
                );

                let put_request = ContractRequest::Put {
                    contract: contract_container,
                    state: wrapped_state,
                    related_contracts: Default::default(),
                    subscribe: false,
                    blocking_subscribe: false,
                };

                let client_request = ClientRequest::ContractOp(put_request);

                info!(
                    "Sending PutRequest for board {:?} with contract ID: {}",
                    MemberId::from(*owner_vk),
                    contract_id
                );

                // Capture local_revision BEFORE awaiting the send so edits made while
                // awaiting are not falsely attributed to this PUT.
                let sent_revision = SYNC_INFO.peek().local_revision_of(owner_vk);
                if WEB_API.peek().is_some() {
                    match crate::components::app::send_client_request(client_request).await {
                        Ok(_) => {
                            info!("Sent PutRequest for board {:?}", MemberId::from(*owner_vk));
                            SYNC_INFO.with_mut(|sync_info| {
                                sync_info.mark_sent_revision(owner_vk, sent_revision, state);
                                sync_info
                                    .update_sync_status(owner_vk, BoardSyncStatus::Subscribing);
                            });
                        }
                        Err(e) => {
                            // Don't fail the entire process if one board fails
                            error!(
                                "Error sending PutRequest to board {:?}: {}",
                                MemberId::from(*owner_vk),
                                e
                            );
                            // Update sync status to error using with_mut
                            SYNC_INFO.with_mut(|sync_info| {
                                sync_info.update_sync_status(
                                    owner_vk,
                                    BoardSyncStatus::Error(e.to_string()),
                                );
                            });
                        }
                    }
                } else {
                    // This shouldn't happen since we checked at the start
                    warn!("WebAPI became unavailable during processing");
                }
            }
        }

        // Send upgrade pointers for migrated boards (owner only)
        if web_api_available {
            let _ = send_upgrade_pointers_inner(true).await;
        }

        info!("Checking for boards to update");

        // The owner signs a new authority root after any member, role or ban
        // change. Signing before the delta comparison puts the root in the
        // outgoing delta; members receive the owner's root instead.
        // Check read-only first so idle ticks do not notify every BOARDS subscriber.
        let any_authority_refresh = BOARDS
            .peek()
            .map
            .values()
            .any(|board| board.needs_authority_root_refresh());
        if any_authority_refresh {
            BOARDS.with_mut(|boards| {
                for board in boards.map.values_mut() {
                    board.refresh_authority_root();
                }
            });
        }

        // Only check for boards needing updates if WebAPI is available
        let boards_to_sync = if web_api_available {
            SYNC_INFO.with_mut(|sync_info| sync_info.needs_to_send_update())
        } else {
            std::collections::HashMap::new()
        };

        info!(
            "Found {} boards that need synchronization",
            boards_to_sync.len()
        );

        for (board_vk, state) in &boards_to_sync {
            info!("Processing board: {:?}", MemberId::from(*board_vk));

            let contract_key = owner_vk_to_contract_key(board_vk);
            let parameters = ChatBoardParametersV1 { owner: *board_vk };
            // Capture revision + confirmed baseline BEFORE awaiting the send.
            let (sent_revision, last_synced) = {
                let sync_info = SYNC_INFO.peek();
                (
                    sync_info.local_revision_of(board_vk),
                    sync_info.last_synced_state(board_vk),
                )
            };
            let data = if let Some(last) = last_synced {
                let summary = last.summarize(&last, &parameters);
                match state.delta(&last, &parameters, &summary) {
                    Some(delta) => UpdateData::Delta(to_cbor_vec(&delta).into()),
                    None => {
                        info!("Board {:?} has no delta to send", MemberId::from(*board_vk));
                        // Nothing changed in the slim root contract state (e.g. a sharded-only
                        // update); confirm only the revision we inspected so concurrent edits stay pending.
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info.mark_sent_revision(board_vk, sent_revision, state);
                            sync_info.mark_acked(board_vk);
                        });
                        continue;
                    }
                }
            } else {
                // The first update establishes the contract with a full state.
                UpdateData::State(to_cbor_vec(state).into())
            };
            let update_request = ContractRequest::Update {
                key: contract_key,
                data,
            };

            let client_request = ClientRequest::ContractOp(update_request);

            if WEB_API.peek().is_some() {
                match crate::components::app::send_client_request(client_request).await {
                    Ok(_) => {
                        info!(
                            "Successfully sent update for board: {:?}",
                            MemberId::from(*board_vk)
                        );
                        // Record the in-flight snapshot and revision; `last_synced_state`
                        // will be promoted when the node confirms via `UpdateResponse`.
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info.mark_sent_revision(board_vk, sent_revision, state);
                        });
                    }
                    Err(e) => {
                        // Don't fail the entire process if one board fails
                        error!(
                            "Failed to send update for board {:?}: {}",
                            MemberId::from(*board_vk),
                            e
                        );
                        // The sync chip offers a retry for this board.
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info.update_sync_status(
                                board_vk,
                                BoardSyncStatus::Error(e.to_string()),
                            );
                        });
                    }
                }
            } else {
                // This shouldn't happen since we checked at the start
                warn!("WebAPI became unavailable during processing");
            }
        }

        // Also sync private/category/PQ secrets to `secret-contract` shards
        // for any subscribed non-spectator boards that hold secret records.
        if web_api_available {
            let secret_targets: Vec<(KeySetId, ChatBoardStateV1)> = {
                let boards = BOARDS.peek();
                let current_board_key = crate::components::app::CURRENT_BOARD.peek().owner_key;
                boards
                    .map
                    .iter()
                    .filter(|(vk, b)| {
                        !b.spectator
                            && (!boards.is_archived(**vk) || current_board_key == Some(**vk))
                            && (!b.board_state.secrets.encrypted_secrets.is_empty()
                                || !b.board_state.category_secrets.categories.is_empty()
                                || !b.board_state.pq_secrets.keys.is_empty()
                                || !b.board_state.pq_secrets.sets.is_empty())
                    })
                    .map(|(vk, b)| (*vk, b.board_state.clone()))
                    .collect()
            };
            for (vk, full_state) in secret_targets {
                if let Err(e) =
                    crate::components::app::secret_contract::publish_board_secrets_from_state(
                        vk,
                        &full_state,
                    )
                    .await
                {
                    warn!("Failed to sync secrets for board {:?}: {e}", MemberId::from(vk));
                }
            }
        }

        info!("Finished processing all boards");

        Ok(())
    }

    /// Updates the board state and last_sync_state, should be called after state update received from network.
    ///
    /// IMPORTANT: On WASM targets, the actual state mutation is deferred via setTimeout(0).
    /// This prevents re-entrant signal borrow panics: Dioxus fires subscriber notifications
    /// synchronously during Drop of the write guard, which causes `try_read()` in `use_memo`
    /// closures to fail. When `try_read()` fails, the memo doesn't subscribe to BOARDS and
    /// permanently stops re-evaluating — causing "messages not visible until you post" bugs.
    /// setTimeout(0) breaks out of the WASM call stack, ensuring the write happens in a
    /// clean execution context where no signal borrows are active.
    pub(crate) fn update_board_state(
        &self,
        board_owner_vk: &KeySetId,
        state: &ChatBoardStateV1,
    ) {
        let board_owner_vk = *board_owner_vk;
        let state = state.clone();
        crate::util::defer(move || {
            Self::update_board_state_inner(board_owner_vk, state);
        });
    }

    /// Inner implementation of update_board_state, runs in a clean execution context on WASM.
    fn update_board_state_inner(board_owner_vk: KeySetId, state: ChatBoardStateV1) {
        let board_owner_copy = board_owner_vk;
        // Set when the owner hands category keys to newly added members.
        let mut distributed_secrets = false;

        BOARDS.with_mut(|boards| {
            if let Some(board_data) = boards.map.get_mut(&board_owner_vk) {
                let params = ChatBoardParametersV1 {
                    owner: board_owner_vk,
                };
                // Replace unsigned placeholder states atomically (after verifying the
                // incoming state), and merge normal states into a scratch clone so a
                // failed merge never leaves `board_data.board_state` half-mutated.
                let apply_result: Result<ChatBoardStateV1, String> =
                    if board_data.is_placeholder_state() {
                        if crate::board_data::is_placeholder_board_state(&state, &board_owner_vk) {
                            Err(
                                "Ignoring uninitialized placeholder state in UpdateNotification"
                                    .to_string(),
                            )
                        } else {
                            state
                                .verify_with_section(&params, None)
                                .map(|()| state.clone())
                        }
                    } else {
                        let mut candidate = board_data.board_state.clone();
                        candidate
                            .merge(&board_data.board_state, &params, &state)
                            .map(|()| candidate)
                    };
                match apply_result {
                    Ok(next_state) => {
                        board_data.board_state = next_state;
                        board_data.decrypt_board_secrets();
                        board_data.decrypt_pq_board_secrets();
                        board_data.decrypt_category_secrets();

                        // Keep cached self membership data up to date
                        board_data.capture_self_membership_data(&params);

                        if board_data.is_current_owner()
                            && board_data.distribute_missing_board_secrets()
                        {
                            distributed_secrets = true;
                        }

                        if board_data.can_distribute_category_keys() {
                            if let Some(category_delta) =
                                board_data.generate_missing_category_secrets()
                            {
                                let state_before = board_data.board_state.clone();
                                if board_data
                                    .board_state
                                    .apply_delta(
                                        &state_before,
                                        &params,
                                        &Some(ChatBoardStateV1Delta {
                                            category_secrets: Some(category_delta),
                                            ..Default::default()
                                        }),
                                    )
                                    .is_ok()
                                {
                                    distributed_secrets = true;
                                }
                            }
                        }

                        // Hybrid PQ sets for the board and restricted categories.
                        let mut pq_changed = board_data.generate_missing_pq_category_secrets();
                        if board_data.is_private() && board_data.is_current_owner() {
                            pq_changed |= board_data.generate_missing_pq_secrets();
                        }
                        if pq_changed {
                            info!("Distributed PQ secrets to new members");
                            distributed_secrets = true;
                        }

                        // Register board in SYNC_INFO and update baseline to INCOMING contract state.
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info.register_new_board(board_owner_vk);
                            sync_info.update_last_synced_state(&board_owner_vk, &state);
                        });

                        // Persist to delegate so state survives refresh
                        wasm_bindgen_futures::spawn_local(async {
                            if let Err(e) = save_boards_to_delegate().await {
                                error!("Failed to save boards to delegate after state update: {}", e);
                            }
                        });
                    }
                    Err(e) => {
                        error!("Failed to merge board state: {}", e);
                    }
                }
            } else {
                warn!("Board not found in boards map for update_board_state. This can happen if we receive an update before the board is fully initialized.");
                SYNC_INFO.with_mut(|sync_info| {
                    sync_info.register_new_board(board_owner_vk);
                });

                info!("Registered board {:?} for GET request after receiving update without existing board data", MemberId::from(board_owner_vk));
            }
        });

        // Update document title after boards.with_mut completes (update_document_title calls BOARDS.read())
        update_document_title();

        if distributed_secrets {
            if let Some(full_state) = BOARDS
                .peek()
                .map
                .get(&board_owner_copy)
                .map(|b| b.board_state.clone())
            {
                wasm_bindgen_futures::spawn_local(async move {
                    if let Err(e) =
                        crate::components::app::secret_contract::publish_board_secrets_from_state(
                            board_owner_copy,
                            &full_state,
                        )
                        .await
                    {
                        warn!("Failed to publish board secrets to secret-contract: {e}");
                    }
                });
            }
            mark_needs_sync(board_owner_copy);
        }

        // Load the current member's secret shard (for private/restricted boards)
        // and the board-wide moderation feed (`section: None`, carrying image
        // retirements, warnings, and suspensions) once the root state lands.
        let load_info = BOARDS.peek().map.get(&board_owner_copy).map(|b| {
            (
                b.self_sk.member_id(),
                b.is_private() || !b.restricted_categories().is_empty(),
            )
        });
        if let Some((self_mid, needs_secrets)) = load_info {
            wasm_bindgen_futures::spawn_local(async move {
                if needs_secrets {
                    let _ = crate::components::app::secret_contract::load_own_secret_shard(
                        board_owner_copy,
                        self_mid,
                    )
                    .await;
                }
                let _ = crate::components::app::moderation_contract::load_moderation(
                    board_owner_copy,
                    None,
                )
                .await;
            });
        }
    }

    /// Refresh all board states by sending GET requests.
    /// This is used after PC suspension/wake to catch any updates that were missed
    /// while the page was hidden or the machine was suspended.
    pub async fn refresh_all_boards(&self) -> Result<(), SynchronizerError> {
        info!("Refreshing all boards to catch missed updates");

        // Check if WebAPI is available
        let web_api_available = WEB_API.peek().is_some();
        if !web_api_available {
            warn!("WebAPI not available, skipping board refresh");
            return Err(SynchronizerError::ApiNotInitialized);
        }

        // Collect all board owner keys that we're currently tracking
        let board_owners: Vec<KeySetId> = BOARDS.peek().map.keys().copied().collect();

        if board_owners.is_empty() {
            info!("No boards to refresh");
            return Ok(());
        }

        info!("Refreshing {} boards", board_owners.len());

        for owner_vk in board_owners {
            let contract_key = owner_vk_to_contract_key(&owner_vk);

            // Send a GET request to fetch the current state
            // This will trigger a response that merges any missed updates
            let get_request = ContractRequest::Get {
                key: *contract_key.id(),
                return_contract_code: true,
                subscribe: false, // Already subscribed, just need the state
                blocking_subscribe: false,
            };

            let client_request = ClientRequest::ContractOp(get_request);

            if WEB_API.peek().is_some() {
                match crate::components::app::send_client_request(client_request).await {
                    Ok(_) => {
                        info!(
                            "Sent refresh GET request for board {:?}",
                            MemberId::from(owner_vk)
                        );
                    }
                    Err(e) => {
                        // Don't fail the entire refresh if one board fails
                        error!(
                            "Error sending refresh GET for board {:?}: {}",
                            MemberId::from(owner_vk),
                            e
                        );
                    }
                }
            } else {
                warn!("WebAPI became unavailable during refresh");
                return Err(SynchronizerError::ApiNotInitialized);
            }
        }

        info!("Finished sending refresh requests for all boards");
        Ok(())
    }

    /// Fetch the current state of a contract via GET request.
    /// Used after successful subscribe to ensure we have the latest state,
    /// since delegate storage may contain stale data from a previous session.
    pub async fn get_contract_state(
        &self,
        contract_key: &ContractKey,
    ) -> Result<(), SynchronizerError> {
        info!("Fetching current state for contract: {}", contract_key.id());

        let get_request = ContractRequest::Get {
            key: *contract_key.id(),
            return_contract_code: true,
            subscribe: false,
            blocking_subscribe: false,
        };

        let client_request = ClientRequest::ContractOp(get_request);

        if WEB_API.peek().is_some() {
            match crate::components::app::send_client_request(client_request).await {
                Ok(_) => {
                    info!("Sent GET request for contract: {}", contract_key.id());
                    Ok(())
                }
                Err(e) => {
                    error!("Failed to send GET request for contract: {}", e);
                    Err(SynchronizerError::ClientApiError(e.to_string()))
                }
            }
        } else {
            warn!("WebAPI not available for GET request");
            Err(SynchronizerError::ApiNotInitialized)
        }
    }

    /// Subscribe to a contract after a successful GET or PUT operation
    pub async fn subscribe_to_contract(
        &self,
        contract_key: &ContractKey,
    ) -> Result<(), SynchronizerError> {
        info!("Subscribing to contract with key: {}", contract_key.id());

        let subscribe_request = ContractRequest::Subscribe {
            key: *contract_key.id(), // Subscribe uses ContractInstanceId
            summary: None,
        };

        let client_request = ClientRequest::ContractOp(subscribe_request);

        if WEB_API.peek().is_some() {
            match crate::components::app::send_client_request(client_request).await {
                Ok(_) => {
                    info!(
                        "Successfully sent subscription request for contract: {}",
                        contract_key.id()
                    );
                    Ok(())
                }
                Err(e) => {
                    error!("Failed to send subscription request: {}", e);
                    Err(SynchronizerError::SubscribeError(e.to_string()))
                }
            }
        } else {
            warn!("WebAPI not available, skipping subscription");
            Err(SynchronizerError::ApiNotInitialized)
        }
    }
}

#[derive(Default)]
struct UpgradePointerStats {
    queued: usize,
    sent: usize,
    skipped: usize,
    failed: usize,
}

async fn send_upgrade_pointers_inner(per_board_toasts: bool) -> UpgradePointerStats {
    use fora_core::board_state::upgrade::{AuthorizedUpgradeV1, UpgradeV1};

    if BOARDS.peek().migrated_boards.is_empty() {
        return UpgradePointerStats::default();
    }

    let migrated_boards: Vec<(KeySetId, ContractKey)> =
        BOARDS.with_mut(|boards| std::mem::take(&mut boards.migrated_boards));
    let mut stats = UpgradePointerStats {
        queued: migrated_boards.len(),
        sent: 0,
        skipped: 0,
        failed: 0,
    };

    let mut deferred_placeholders: Vec<(KeySetId, ContractKey)> = Vec::new();
    for (owner_vk, old_contract_key) in migrated_boards {
        let mut is_owner_placeholder = false;
        let snapshot = {
            let boards = BOARDS.peek();
            match boards.map.get(&owner_vk) {
                Some(board) if board.is_current_owner() && !board.is_placeholder_state() => {
                    let new_id = board.contract_key.id().as_bytes().to_vec();
                    let owner_id = board.owner_id();
                    let owner_key = board.owner_key().clone();
                    let ownership = board.board_state.ownership.clone();
                    let gov_algs = board
                        .board_state
                        .governance_sig_algs()
                        .unwrap_or_else(|_| fora_core::crypto::REQUIRED_GOVERNANCE.to_vec());
                    Some((new_id, owner_id, owner_key, ownership, gov_algs))
                }
                Some(board) if board.is_current_owner() && board.is_placeholder_state() => {
                    is_owner_placeholder = true;
                    None
                }
                _ => None,
            }
        };
        let Some((new_id, owner_id, owner_key, ownership, gov_algs)) = snapshot else {
            if is_owner_placeholder {
                // Re-queue so the pointer is sent once real board state syncs.
                deferred_placeholders.push((owner_vk, old_contract_key));
            }
            // Only the owner of a synced (non-placeholder) board can sign the
            // pointer. Other clients should not report this as a failure.
            stats.skipped += 1;
            continue;
        };

        info!(
            "Sending upgrade pointer for migrated board {:?} from old contract {} to new contract",
            MemberId::from(owner_vk),
            old_contract_key.id()
        );

        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(&new_id);
        let now_ms = fora_core::board_state::rate_limit::system_time_ms(
            crate::util::get_current_system_time(),
        );
        let upgrade = UpgradeV1 {
            owner_member_id: owner_id,
            version: 1,
            new_chatboard_address: blake3::Hash::from(id_bytes),
            new_revision: fora_core::CONTRACT_REVISION,
            created_at: now_ms,
        };
        let authorized = AuthorizedUpgradeV1::new_with_algs(upgrade, &owner_key, &gov_algs);
        // Send an `UpdateData::Delta` containing only the upgrade pointer (plus
        // any ownership chain needed to authenticate a post-transfer owner).
        // Sending a partial `ChatBoardStateV1 { ..Default::default() }` as
        // `UpdateData::State` embeds an unsigned default configuration that the
        // old contract rejects.
        let ownership_delta = if ownership.is_empty() {
            None
        } else {
            Some(fora_core::board_state::ownership::OwnershipDelta {
                transfers: ownership.transfers,
                deactivations: ownership.deactivations,
                succession_votes: ownership.succession_votes,
            })
        };
        let upgrade_delta = ChatBoardStateV1Delta {
            ownership: ownership_delta,
            upgrade: Some(authorized),
            ..Default::default()
        };
        let update_request = ContractRequest::Update {
            key: old_contract_key,
            data: UpdateData::Delta(to_cbor_vec(&upgrade_delta).into()),
        };

        match crate::components::app::send_client_request(ClientRequest::ContractOp(update_request))
            .await
        {
            Ok(_) => {
                info!(
                    "Sent upgrade pointer for board {:?} to old contract {}",
                    MemberId::from(owner_vk),
                    old_contract_key.id()
                );
                stats.sent += 1;
                if per_board_toasts {
                    crate::components::app::toasts::show(
                        "Upgrade pointer sent to the old contract.",
                    );
                }
            }
            Err(e) => {
                warn!(
                    "Failed to send upgrade pointer for board {:?}: {}",
                    MemberId::from(owner_vk),
                    e
                );
                BOARDS.with_mut(|boards| {
                    boards.migrated_boards.push((owner_vk, old_contract_key));
                });
                stats.failed += 1;
                if per_board_toasts {
                    crate::components::app::toasts::show_error(format!(
                        "Could not send the upgrade pointer: {e}"
                    ));
                }
            }
        }
    }

    if !deferred_placeholders.is_empty() {
        BOARDS.with_mut(|boards| {
            boards.migrated_boards.extend(deferred_placeholders);
        });
    }

    stats
}

/// Send upgrade pointers for boards whose contract key changed. Called right
/// after the board load, so the pointer does not wait for a sync tick or a
/// reload that would drop the non-persisted migration list.
pub async fn send_upgrade_pointers() -> usize {
    let stats = send_upgrade_pointers_inner(false).await;
    if stats.queued > 0 || stats.sent > 0 || stats.skipped > 0 || stats.failed > 0 {
        crate::components::app::toasts::show(format!(
            "Upgrade pointers: {} queued, {} sent, {} not owner, {} failed",
            stats.queued, stats.sent, stats.skipped, stats.failed
        ));
    }
    stats.sent
}
