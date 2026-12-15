use super::board_synchronizer::BoardSynchronizer;
use super::connection_manager::ConnectionManager;
use super::error::SynchronizerError;
use super::response_handler::ResponseHandler;
use crate::components::app::chat_delegate::set_up_chat_delegate;
use crate::components::app::sync_info::{BoardSyncStatus, SYNC_INFO};
use crate::components::app::{BOARDS, SYNC_STATUS, WEB_API};
use crate::util::{owner_vk_to_contract_key, sleep};
use dioxus::logger::tracing::{debug, error, info, warn};
use dioxus::prelude::*;
use freenet_stdlib::client_api::{ContractResponse, HostResponse};
use freenet_stdlib::prelude::OutboundDelegateMsg;
use futures::channel::mpsc::{unbounded, UnboundedReceiver, UnboundedSender};
use futures::StreamExt;
use fora_core::board_state::member::MemberId;
use fora_core::crypto::KeySetId;
use std::time::Duration;
use wasm_bindgen::prelude::Closure;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;

/// Extract the first valid 32-byte base58 contract instance ID token from a
/// Freenet text error message (resilient to colons, parentheses, quotes, commas).
fn extract_contract_id_from_error(err_str: &str) -> Option<&str> {
    for part in err_str.split(|c: char| {
        c.is_whitespace() || matches!(c, ':' | '=' | ',' | '(' | ')' | '[' | ']' | '"' | '\'')
    }) {
        let token = part.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if (32..=50).contains(&token.len())
            && bs58::decode(token)
                .into_vec()
                .ok()
                .is_some_and(|bytes| bytes.len() == 32)
        {
            return Some(token);
        }
    }
    None
}

/// Compute reconnection delay with exponential backoff and ±20% jitter.
/// `consecutive_failures` is the number of failed attempts so far (0-indexed).
fn reconnect_delay_ms(consecutive_failures: u32) -> u64 {
    use super::constants::{RECONNECT_INITIAL_MS, RECONNECT_MAX_MS};

    let base = RECONNECT_INITIAL_MS.saturating_mul(1u64 << consecutive_failures.min(20));
    let capped = base.min(RECONNECT_MAX_MS);

    // Add ±20% jitter using simple WASM-compatible pseudo-random
    let jitter_range = capped / 5; // 20%
    let jitter = if jitter_range > 0 {
        // Use js_sys::Math::random() for WASM-compatible randomness
        #[cfg(target_arch = "wasm32")]
        let rand_val = (js_sys::Math::random() * (2.0 * jitter_range as f64)) as u64;
        #[cfg(not(target_arch = "wasm32"))]
        let rand_val = jitter_range; // deterministic for tests
        rand_val
    } else {
        0
    };

    (capped - jitter_range + jitter).min(RECONNECT_MAX_MS)
}

/// Message types for communicating with the synchronizer
pub enum SynchronizerMessage {
    ProcessBoards,
    Connect,
    /// Scheduled backoff reconnect tagged with a generation counter so stale
    /// timers never tear down a newer healthy socket.
    ScheduledReconnect(u64),
    /// Sent when WebSocket connection is lost (closed or errored)
    ConnectionLost,
    /// Sent when page becomes visible after being hidden (e.g., after sleep/wake)
    PageBecameVisible,
    /// Sent to refresh all board states after reconnection (e.g., after sleep/wake)
    /// This fetches current state for all boards to catch any updates missed during suspension
    RefreshAllBoards,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    ApiResponse(Box<Result<HostResponse, SynchronizerError>>),
    AcceptInvitation,
}

/// Manages synchronization between local board state and Freenet network
pub struct FreenetSynchronizer {
    pub message_tx: UnboundedSender<SynchronizerMessage>,
    message_rx: Option<UnboundedReceiver<SynchronizerMessage>>,
    response_handler: ResponseHandler,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SynchronizerStatus {
    Disconnected,
    Connecting,
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    Connected,
    Error(String),
}

impl From<SynchronizerError> for SynchronizerStatus {
    fn from(error: SynchronizerError) -> Self {
        SynchronizerStatus::Error(error.to_string())
    }
}

impl FreenetSynchronizer {
    pub fn new() -> Self {
        let (message_tx, message_rx) = unbounded();
        let board_synchronizer = BoardSynchronizer::new();
        let response_handler = ResponseHandler::new(board_synchronizer);

        info!("Creating new FreenetSynchronizer instance");

        Self {
            message_tx,
            message_rx: Some(message_rx),
            response_handler,
        }
    }

    pub fn get_message_sender(&self) -> UnboundedSender<SynchronizerMessage> {
        self.message_tx.clone()
    }

    pub fn start(&mut self) {
        info!("Starting FreenetSynchronizer");
        if self.message_rx.is_none() {
            info!("FreenetSynchronizer is already running, ignoring start request");
            return;
        }

        let mut message_rx = self
            .message_rx
            .take()
            .expect("Message receiver already taken");
        let message_tx = self.message_tx.clone();

        info!("Setting up message processing loop");

        let mut connection_manager = ConnectionManager::new();
        let board_synchronizer_ref = self.response_handler.get_board_synchronizer();
        let mut response_handler =
            ResponseHandler::new_with_shared_synchronizer(board_synchronizer_ref);

        info!("Starting message processing loop");
        spawn_local(async move {
            // Set up Page Visibility API listener to detect sleep/wake cycles
            // When computer wakes from sleep, we need to check if connection is still alive
            let visibility_tx = message_tx.clone();
            if let Some(window) = web_sys::window() {
                if let Some(document) = window.document() {
                    let callback = Closure::<dyn Fn()>::new(move || {
                        if let Some(window) = web_sys::window() {
                            if let Some(document) = window.document() {
                                if document.visibility_state() == web_sys::VisibilityState::Visible
                                {
                                    info!("Page became visible, checking connection health");
                                    if let Err(e) = visibility_tx
                                        .unbounded_send(SynchronizerMessage::PageBecameVisible)
                                    {
                                        error!("Failed to send PageBecameVisible message: {}", e);
                                    }
                                }
                            }
                        }
                    });
                    if let Err(e) = document.add_event_listener_with_callback(
                        "visibilitychange",
                        callback.as_ref().unchecked_ref(),
                    ) {
                        error!("Failed to add visibility change listener: {:?}", e);
                    }
                    // Keep the closure alive for the lifetime of the app
                    callback.forget();
                    info!("Page Visibility listener installed for sleep/wake detection");
                }
            }

            info!("Sending initial Connect message");
            if let Err(e) = message_tx.unbounded_send(SynchronizerMessage::Connect) {
                error!("Failed to send Connect message: {}", e);
            }

            let mut consecutive_failures: u32 = 0;
            let mut reconnect_generation: u64 = 0;

            // Helper: compute delay from current failure count, bump generation, then schedule
            let schedule_reconnect = |consecutive_failures: &mut u32,
                                      reconnect_generation: &mut u64,
                                      tx: &UnboundedSender<SynchronizerMessage>| {
                let delay = reconnect_delay_ms(*consecutive_failures);
                *consecutive_failures = consecutive_failures.saturating_add(1);
                *reconnect_generation = reconnect_generation.wrapping_add(1);
                let generation = *reconnect_generation;
                warn!(
                    "Connection failed (attempt {}, gen {}), reconnecting in {}ms",
                    *consecutive_failures, generation, delay
                );
                let tx = tx.clone();
                spawn_local(async move {
                    sleep(Duration::from_millis(delay)).await;
                    if let Err(e) =
                        tx.unbounded_send(SynchronizerMessage::ScheduledReconnect(generation))
                    {
                        error!("Failed to send reconnect message: {}", e);
                    }
                });
            };

            // Single deduplicated retry timer so multiple board timeouts / errors
            // never spawn overlapping ProcessBoards loops.
            static REPUT_CHECK_SCHEDULED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            let schedule_reput_check = |delay_ms: u64, tx: &UnboundedSender<SynchronizerMessage>| {
                if !REPUT_CHECK_SCHEDULED.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    let tx = tx.clone();
                    spawn_local(async move {
                        sleep(Duration::from_millis(delay_ms)).await;
                        REPUT_CHECK_SCHEDULED.store(false, std::sync::atomic::Ordering::SeqCst);
                        let sync_info = crate::components::app::sync_info::SYNC_INFO.peek();
                        if sync_info.has_subscribing_boards()
                            || sync_info.has_disconnected_boards_ready()
                        {
                            info!("Scheduled board retry/timeout check elapsed ({delay_ms}ms), running ProcessBoards");
                            let _ = tx.unbounded_send(SynchronizerMessage::ProcessBoards);
                        }
                    });
                }
            };

            info!("Entering message loop");
            while let Some(msg) = message_rx.next().await {
                match msg {
                    SynchronizerMessage::ProcessBoards => {
                        info!("DEBUG: ProcessBoards message received in synchronizer");
                        info!("Processing boards request received");
                        if !connection_manager.is_connected() {
                            info!("Connection not ready, deferring board processing and attempting to connect");
                            if let Err(e) = message_tx.unbounded_send(SynchronizerMessage::Connect)
                            {
                                error!("Failed to send Connect message: {}", e);
                            }
                            continue;
                        }
                        info!("Connection is ready, processing boards");
                        if let Err(e) = response_handler
                            .get_board_synchronizer_mut()
                            .process_boards()
                            .await
                        {
                            error!("Error processing boards: {}", e);
                            // Check if this is a WebSocket error that needs reconnection
                            let error_lower = e.to_string().to_ascii_lowercase();
                            if error_lower.contains("websocket")
                                || error_lower.contains("not open")
                            {
                                warn!("WebSocket error during board processing, triggering reconnection");
                                if let Err(e) =
                                    message_tx.unbounded_send(SynchronizerMessage::ConnectionLost)
                                {
                                    error!("Failed to send ConnectionLost: {}", e);
                                }
                            }
                        } else {
                            info!("Successfully processed boards");
                            if let Some(delay_ms) = crate::components::app::sync_info::SYNC_INFO
                                .peek()
                                .next_reput_check_delay_ms()
                            {
                                schedule_reput_check(delay_ms, &message_tx);
                            }
                        }
                    }
                    SynchronizerMessage::ConnectionLost => {
                        // Clear the web API and reset sync state synchronously (start() already
                        // runs inside the Dioxus runtime) so no subsequent SynchronizerMessage
                        // observes stale Connected/Subscribed state before reconnect.
                        WEB_API.write().take();
                        crate::components::app::unsubscribe::clear_all();
                        *SYNC_STATUS.write() = SynchronizerStatus::Disconnected;

                        // Mark every tracked board as Disconnected so reconnect re-subscribes cleanly.
                        let mut board_keys: Vec<KeySetId> =
                            BOARDS.peek().map.keys().copied().collect();
                        for owner_vk in crate::components::app::PENDING_INVITES.peek().map.keys() {
                            if !board_keys.contains(owner_vk) {
                                board_keys.push(*owner_vk);
                            }
                        }
                        SYNC_INFO.with_mut(|sync_info| {
                            sync_info.reset_all_retries_on_reconnect();
                            for owner_vk in &board_keys {
                                sync_info.update_sync_status(
                                    owner_vk,
                                    BoardSyncStatus::Disconnected,
                                );
                            }
                        });
                        crate::components::app::put_guard::reset_on_disconnect();

                        // Reset all feature contract sync caches so reconnect re-subscribes
                        // and refreshes cleanly without hitting stale in-flight or cooldown guards.
                        crate::components::app::section_contract::reset_sync_state_on_disconnect();
                        crate::components::app::topic_contract::reset_sync_state_on_disconnect();
                        crate::components::app::activity_contract::reset_sync_state_on_disconnect();
                        crate::components::app::member_contract::reset_sync_state_on_disconnect();
                        crate::components::app::moderation_contract::reset_sync_state_on_disconnect();
                        crate::components::app::profile_contract::reset_sync_state_on_disconnect();
                        crate::components::app::secret_contract::reset_sync_state_on_disconnect();
                        crate::components::app::directory_contract::reset_sync_state_on_disconnect();
                        crate::components::app::fork_contract::reset_sync_state_on_disconnect();
                        crate::components::app::topic_meta_contract::reset_sync_state_on_disconnect();
                        crate::components::app::attestation_contract::reset_sync_state_on_disconnect();
                        crate::components::app::ephemeral_contract::reset_sync_state_on_disconnect();
                        crate::components::app::canary_contract::reset_sync_state_on_disconnect();
                        crate::components::app::pow_signal_contract::reset_sync_state_on_disconnect();
                        crate::components::app::freenet_bitcoin::reset_sync_state_on_disconnect();
                        crate::components::app::mod_overlay_contract::reset_sync_state_on_disconnect();
                        crate::components::app::dm_contract::reset_sync_state_on_disconnect();
                        crate::components::app::dm_inbox_contract::reset_sync_state_on_disconnect();
                        crate::components::app::vault_contract::reset_sync_state_on_disconnect();
                        crate::components::app::contract_migration::reset_on_disconnect();

                        // Immediately fail in-flight delegate & Viso waiters so callers do not
                        // stall until their timeout expires after a disconnect.
                        crate::components::app::chat_delegate::fail_all_pending(
                            "WebSocket disconnected",
                        );
                        crate::components::app::dm_delegate::fail_all_pending(
                            "WebSocket disconnected",
                        );
                        crate::components::app::ghostkey::fail_all_pending(
                            "WebSocket disconnected",
                        );
                        crate::components::app::viso_client::fail_all_pending(
                            "WebSocket disconnected",
                        );

                        schedule_reconnect(
                            &mut consecutive_failures,
                            &mut reconnect_generation,
                            &message_tx,
                        );
                    }
                    SynchronizerMessage::PageBecameVisible => {
                        // Page became visible after being hidden (e.g., after sleep/wake)
                        // Check whether the node received a newer UI bundle while suspended.
                        crate::components::app::web_update::spawn_version_check(false);
                        // Check if we're still connected, if not trigger reconnection
                        info!("Page visibility changed to visible, checking connection status");
                        if !connection_manager.is_connected() {
                            // Reset backoff — user is actively looking at the page
                            consecutive_failures = 0;
                            info!("Connection is not active after wake, triggering reconnection");
                            if let Err(e) = message_tx.unbounded_send(SynchronizerMessage::Connect)
                            {
                                error!("Failed to send Connect message after wake: {}", e);
                            }
                        } else {
                            // Connection appears active, but we may have missed updates during suspension.
                            // First verify connection with ProcessBoards, then refresh all boards to
                            // catch any updates that arrived while the page was hidden/PC was suspended.
                            info!("Connection appears active, refreshing all boards to catch missed updates");
                            if let Err(e) =
                                message_tx.unbounded_send(SynchronizerMessage::RefreshAllBoards)
                            {
                                error!("Failed to send RefreshAllBoards message after wake: {}", e);
                            }
                        }
                    }
                    SynchronizerMessage::RefreshAllBoards => {
                        // Refresh all board states by sending GET requests
                        // This catches any updates missed during PC suspension or page being hidden
                        info!("Refreshing all boards to catch missed updates");
                        if !connection_manager.is_connected() {
                            info!(
                                "Connection not ready, deferring refresh and attempting to connect"
                            );
                            if let Err(e) = message_tx.unbounded_send(SynchronizerMessage::Connect)
                            {
                                error!("Failed to send Connect message: {}", e);
                            }
                            continue;
                        }
                        if let Err(e) = response_handler
                            .get_board_synchronizer_mut()
                            .refresh_all_boards()
                            .await
                        {
                            error!("Error refreshing boards: {}", e);
                            // Check if this is a WebSocket error that needs reconnection
                            let error_lower = e.to_string().to_ascii_lowercase();
                            if error_lower.contains("websocket")
                                || error_lower.contains("not open")
                            {
                                warn!(
                                    "WebSocket error during board refresh, triggering reconnection"
                                );
                                if let Err(e) =
                                    message_tx.unbounded_send(SynchronizerMessage::ConnectionLost)
                                {
                                    error!("Failed to send ConnectionLost: {}", e);
                                }
                            }
                        } else {
                            info!("Successfully refreshed all boards");
                        }
                    }
                    SynchronizerMessage::Connect | SynchronizerMessage::ScheduledReconnect(_) => {
                        if let SynchronizerMessage::ScheduledReconnect(generation) = msg {
                            if generation != reconnect_generation {
                                info!(
                                    "Ignoring stale reconnect timer (gen {} != current {})",
                                    generation, reconnect_generation
                                );
                                continue;
                            }
                        }
                        if connection_manager.is_connected() && WEB_API.peek().is_some() {
                            info!("Already connected to Freenet, skipping duplicate Connect");
                            continue;
                        }
                        // Invalidate any previously scheduled backoff timers now that we're connecting
                        reconnect_generation = reconnect_generation.wrapping_add(1);
                        info!("Connecting to Freenet");
                        match connection_manager
                            .initialize_connection(message_tx.clone())
                            .await
                        {
                            Ok(()) => {
                                info!("Connection established successfully");
                                consecutive_failures = 0;
                                // Check if web API is available without holding the lock
                                // during process_boards() call
                                let api_available = WEB_API.peek().is_some();
                                if api_available {
                                    // Set up the chat delegate to load boards from storage
                                    if let Err(e) = set_up_chat_delegate().await {
                                        error!("Failed to set up chat delegate: {}", e);
                                    }
                                    if let Err(e) =
                                        crate::components::app::dm_delegate::set_up_dm_delegate()
                                            .await
                                    {
                                        error!("Failed to set up DM delegate: {}", e);
                                    }

                                    // Re-subscribe personal DM inboxes and known DM conversations
                                    // after a reconnect so live pushes resume immediately.
                                    crate::components::app::dm_inbox_contract::resubscribe_after_reconnect()
                                        .await;

                                    // Subscribe to the web-container contract so node updates
                                    // prompt an immediate page refresh.
                                    crate::components::app::web_update::subscribe_to_web_container()
                                        .await;

                                    info!("Processing boards after successful connection");
                                    if let Err(e) = response_handler
                                        .get_board_synchronizer_mut()
                                        .process_boards()
                                        .await
                                    {
                                        error!("Error processing boards after connection: {}", e);
                                    } else {
                                        info!("Successfully processed boards after connection");
                                    }

                                    // Re-subscribe / refresh the active board's sections, shards,
                                    // public directory (when viewing Explore), and personal vault
                                    // after reconnect so live pushes resume immediately.
                                    let active_board_plan = {
                                        let owner_opt =
                                            crate::components::app::CURRENT_BOARD.peek().owner_key;
                                        owner_opt.and_then(|owner| {
                                            let boards = BOARDS.peek();
                                            let board = boards.map.get(&owner)?;
                                            let self_profile_id = board.self_sk.member_id();
                                            let self_member_id = (self_profile_id
                                                != board.current_owner_id())
                                            .then_some(self_profile_id);
                                            let needs_secrets = board.is_private()
                                                || !board.restricted_categories().is_empty();
                                            let sectioned = board.board_state.mode
                                                == fora_core::board_state::BoardModeV1::SectionedTopicIndex;
                                            let section_ids = if sectioned {
                                                board
                                                    .board_state
                                                    .sections
                                                    .sections
                                                    .iter()
                                                    .filter(|entry| {
                                                        !entry.section.deleted
                                                            && !entry.section.is_group
                                                    })
                                                    .filter_map(|entry| {
                                                        entry
                                                            .section
                                                            .contract
                                                            .map(|_| entry.section.id)
                                                    })
                                                    .collect::<Vec<_>>()
                                            } else {
                                                Vec::new()
                                            };
                                            Some((
                                                owner,
                                                self_profile_id,
                                                self_member_id,
                                                needs_secrets,
                                                sectioned,
                                                section_ids,
                                            ))
                                        })
                                    };
                                    if let Some((
                                        owner,
                                        self_profile_id,
                                        self_member_id,
                                        needs_secrets,
                                        sectioned,
                                        sections,
                                    )) = active_board_plan
                                    {
                                        spawn_local(async move {
                                            if !sectioned {
                                                let _ = crate::components::app::activity_contract::load_activity(owner, None).await;
                                            }
                                            let profile_bucket = fora_core::board_state::profiles::profile_shard_bucket(&self_profile_id);
                                            let _ = crate::components::app::profile_contract::load_profile_shard(owner, profile_bucket).await;
                                            if let Some(member_id) = self_member_id {
                                                let member_bucket = fora_core::board_state::member_shards::member_shard_bucket(&member_id);
                                                let _ = crate::components::app::member_contract::load_member_shard(owner, member_bucket).await;
                                            }
                                            if needs_secrets {
                                                let _ = crate::components::app::secret_contract::load_own_secret_shard(owner, self_profile_id).await;
                                            }
                                            let _ = crate::components::app::moderation_contract::load_moderation(owner, None).await;
                                            for section in sections {
                                                let _ = crate::components::app::section_contract::load_section_board(owner, section).await;
                                                let _ = crate::components::app::activity_contract::load_activity(owner, Some(section)).await;
                                            }
                                        });
                                    }
                                    crate::components::app::topic_contract::resubscribe_active_topics();
                                    crate::util::avatar::retry_failed_avatars_on_connect();
                                    if crate::components::app::CURRENT_HASH
                                        .peek()
                                        .starts_with("#/explore")
                                    {
                                        spawn_local(async {
                                            let _ = crate::components::app::directory_contract::load_directory(false).await;
                                        });
                                    }
                                    if crate::util::hd_wallet::HD_STORE
                                        .peek()
                                        .as_ref()
                                        .is_some_and(|s| s.vault_sync_enabled)
                                    {
                                        spawn_local(async {
                                            let _ = crate::components::app::vault_contract::load_and_subscribe_vault().await;
                                        });
                                    }
                                } else {
                                    error!("API not available after successful connection");
                                }
                            }
                            Err(e) => {
                                error!("Failed to initialize connection: {}", e);
                                schedule_reconnect(
                                    &mut consecutive_failures,
                                    &mut reconnect_generation,
                                    &message_tx,
                                );
                            }
                        }
                    }
                    SynchronizerMessage::ApiResponse(response) => {
                        debug!("Received API response");
                        match *response {
                            Ok(host_response) => {
                                let is_not_found = matches!(
                                    &host_response,
                                    HostResponse::ContractResponse(ContractResponse::NotFound { .. })
                                );
                                if !is_not_found {
                                    debug!("Processing valid API response");
                                }

                                // Log more details based on response type
                                match &host_response {
                                    HostResponse::DelegateResponse { key, values } => {
                                        debug!(
                                            "Delegate response with key: {:?}, values count: {}",
                                            key,
                                            values.len()
                                        );
                                        for (i, v) in values.iter().enumerate() {
                                            match v {
                                                OutboundDelegateMsg::ApplicationMessage(
                                                    app_msg,
                                                ) => {
                                                    debug!("Value #{} is ApplicationMessage, processed: {}, payload size: {}",
                                                          i, app_msg.processed, app_msg.payload.len());
                                                }
                                                _ => debug!("Value #{} is: {:?}", i, v),
                                            }
                                        }
                                    }
                                    HostResponse::ContractResponse(ContractResponse::NotFound {
                                        instance_id,
                                    }) => {
                                        debug!("ContractResponse::NotFound({instance_id})");
                                    }
                                    _ => debug!("Other response type: {:?}", host_response),
                                }

                                match response_handler.handle_api_response(host_response).await {
                                    Ok(flags) => {
                                        if flags.has_more_disconnected {
                                            // Drain queued boards as soon as the deferred
                                            // Subscribed status update commits.
                                            let tx = message_tx.clone();
                                            crate::util::defer(move || {
                                                let _ = tx.unbounded_send(
                                                    SynchronizerMessage::ProcessBoards,
                                                );
                                            });
                                        }
                                        if let Some(delay_ms) = flags.reput_delay_ms {
                                            info!(
                                                "Scheduling backoff re-PUT after subscription failure (waiting {}ms)",
                                                delay_ms
                                            );
                                            schedule_reput_check(delay_ms + 500, &message_tx);
                                        } else if flags.subscriptions_initiated {
                                            let delay_ms = crate::components::app::sync_info::SYNC_INFO
                                                .peek()
                                                .next_reput_check_delay_ms()
                                                .unwrap_or(super::constants::REPUT_DELAY_MS + 1000);
                                            info!(
                                                "Scheduling subscription timeout check (waiting {}ms)",
                                                delay_ms
                                            );
                                            schedule_reput_check(delay_ms, &message_tx);
                                        }
                                    }
                                    Err(e) => {
                                        error!("Error handling API response: {}", e);
                                    }
                                }
                                debug!("Finished processing API response");
                            }
                            Err(e) => {
                                error!("Received error in API response: {}", e);

                                // "delegate X not found in store" errors from legacy migration
                                // requests should permanently mark migration as done. Only match
                                // errors referencing a known legacy delegate key so DM or current
                                // chat delegate errors do not suppress migration.
                                let err_str = e.to_string();
                                let err_lower = err_str.to_ascii_lowercase();
                                if err_lower.contains("delegate")
                                    && err_lower.contains("not found")
                                    && crate::components::app::chat_delegate::is_legacy_delegate_error(
                                        &err_str,
                                    )
                                {
                                    info!("Legacy delegate not found error - woke pending migration waiter");
                                }
                                if err_lower.contains("delegate")
                                    && err_lower.contains("not found")
                                    && crate::components::app::dm_delegate::fail_pending_for_legacy_dm_error(
                                        &err_str,
                                    )
                                {
                                    info!("Legacy DM delegate not found error - skipping unavailable generation");
                                }

                                // Detect degraded KEK mode on local nodes (freenet-core >= 0.2.172)
                                if crate::components::app::report_if_kek_degraded(&err_str) {
                                    warn!("Detected Freenet node degraded KEK mode: {err_str}");
                                }

                                // Special handling for "not supported" errors
                                if err_lower.contains("not supported") {
                                    warn!("Detected 'not supported' WebSocket operation. This may indicate an outdated Freenet node.");
                                    // Don't immediately reconnect for this specific error as it's likely to recur
                                    crate::util::defer(|| {
                                        *SYNC_STATUS.write() = SynchronizerStatus::Error(
                                            "WebSocket API operation not supported. Please update your Freenet node.".to_string()
                                        );
                                    });
                                    continue;
                                }

                                // If the error references our public directory contract (e.g. not
                                // found / GET failed before any forum is published), first try
                                // legacy carry-forward probing before clearing the Explore spinner.
                                let dir_contract_id =
                                    crate::components::app::directory_contract::directory_contract_id();
                                let dir_id = dir_contract_id.to_string();
                                if err_str.contains(&dir_id) {
                                    let dir_params = crate::util::to_cbor_vec(
                                        &crate::components::app::directory_contract::directory_params(),
                                    );
                                    if !crate::components::app::contract_migration::maybe_start_standalone_probe(
                                        crate::components::app::contract_migration::ContractKind::Directory,
                                        dir_contract_id,
                                        dir_params,
                                    )
                                    .await
                                    {
                                        info!(
                                            "Public directory contract {dir_id} error/not found on Freenet ({err_str}); clearing Explore loading state"
                                        );
                                        crate::util::defer(|| {
                                            crate::components::app::directory_contract::handle_directory_not_found();
                                        });
                                    }
                                    continue;
                                }

                                // If the error references the active personal encrypted vault
                                // contract (e.g. GET failed / not found before first publish),
                                // first try legacy carry-forward probing before waking any
                                // pending 24-word restore waiter.
                                if let Some((vault_id, vault_params)) =
                                    crate::components::app::vault_contract::active_vault_params_bytes()
                                {
                                    let vault_id_str = vault_id.to_string();
                                    if err_str.contains(&vault_id_str) {
                                        if !crate::components::app::contract_migration::maybe_start_standalone_probe(
                                            crate::components::app::contract_migration::ContractKind::Vault,
                                            vault_id,
                                            vault_params,
                                        )
                                        .await
                                        {
                                            info!(
                                                "Personal vault contract {vault_id_str} error/not found on Freenet ({err_str}); notifying pending restore waiter"
                                            );
                                            crate::components::app::vault_contract::notify_vault_get_not_found();
                                        }
                                        continue;
                                    }
                                }

                                // Log more details about the error
                                if err_lower.contains("contract") && err_lower.contains("not found") {
                                    if let Some(contract_id) =
                                        extract_contract_id_from_error(&err_str)
                                    {
                                        info!(
                                            "Contract not found error for contract ID: {}",
                                            contract_id
                                        );

                                        if crate::components::app::contract_migration::handle_host_error_not_found(
                                            contract_id,
                                        )
                                        .await
                                        {
                                            continue;
                                        }

                                        if let Some((dm_id, dm_params)) =
                                            crate::components::app::dm_contract::find_instance_by_id_str(
                                                contract_id,
                                            )
                                        {
                                            let _ = crate::components::app::contract_migration::maybe_start_standalone_probe(
                                                crate::components::app::contract_migration::ContractKind::Dm,
                                                dm_id,
                                                dm_params,
                                            )
                                            .await;
                                            continue;
                                        }

                                        if let Some((inbox_id, inbox_params)) =
                                            crate::components::app::dm_inbox_contract::find_instance_by_id_str(
                                                contract_id,
                                            )
                                        {
                                            let _ = crate::components::app::contract_migration::maybe_start_standalone_probe(
                                                crate::components::app::contract_migration::ContractKind::DmInbox,
                                                inbox_id,
                                                inbox_params,
                                            )
                                            .await;
                                            continue;
                                        }

                                        // Check if this contract ID exists in our boards
                                        // Collect board information first to avoid nested borrows
                                        let board_matches: Vec<(KeySetId, String)> = {
                                            let boards = BOARDS.peek();
                                            boards
                                                .map
                                                .keys()
                                                .map(|board_key| {
                                                    let contract_key =
                                                        owner_vk_to_contract_key(board_key);
                                                    let fora_contract_id = contract_key.id();
                                                    (*board_key, fora_contract_id.to_string())
                                                })
                                                .collect()
                                        };

                                        let mut found = false;
                                        let mut matching_boards = Vec::new();

                                        for (board_key, fora_contract_id) in &board_matches {
                                            if fora_contract_id == contract_id {
                                                info!("Contract ID {} matches board with owner key: {:?}", 
                                                      contract_id, MemberId::from(*board_key));
                                                found = true;
                                                matching_boards.push(*board_key);
                                            }
                                        }

                                        if found {
                                            // First attempt a lazy backward probe on known legacy
                                            // board contract generations before treating the board
                                            // as unavailable or looping retries.
                                            let mut unmigrated_boards = Vec::new();
                                            for board_key in matching_boards {
                                                let current_id =
                                                    *owner_vk_to_contract_key(&board_key).id();
                                                if crate::components::app::contract_migration::maybe_start_board_probe(
                                                    board_key,
                                                    current_id,
                                                )
                                                .await
                                                {
                                                    info!(
                                                        "Started legacy backward probe for board {:?} after text contract-not-found error",
                                                        MemberId::from(board_key)
                                                    );
                                                } else {
                                                    unmigrated_boards.push(board_key);
                                                }
                                            }

                                            // If a read-only preview board explicitly returned "contract not found"
                                            // and no legacy probe was started, mark it unavailable right away
                                            // and do not schedule an endless ProcessBoards retry loop for it.
                                            let mut spectator_not_found = Vec::new();
                                            let mut boards_to_reset = Vec::new();
                                            {
                                                let boards = BOARDS.peek();
                                                for bk in unmigrated_boards {
                                                    if boards
                                                        .map
                                                        .get(&bk)
                                                        .is_some_and(|bd| bd.spectator)
                                                    {
                                                        if boards
                                                            .map
                                                            .get(&bk)
                                                            .is_some_and(|bd| {
                                                                bd.is_awaiting_initial_sync()
                                                            })
                                                        {
                                                            spectator_not_found.push(bk);
                                                        }
                                                    } else {
                                                        boards_to_reset.push(bk);
                                                    }
                                                }
                                            }
                                            if !spectator_not_found.is_empty() {
                                                crate::util::defer(move || {
                                                    for bk in spectator_not_found {
                                                        crate::util::spectator::mark_spectator_unavailable(bk);
                                                    }
                                                });
                                            }

                                            if !boards_to_reset.is_empty() {
                                                // Use bounded exponential backoff instead of a fixed
                                                // 3s loop so missing/migrating contracts cannot
                                                // storm the local Freenet node with repeated PUTs.
                                                let mut min_delay: Option<u64> = None;
                                                SYNC_INFO.with_mut(|sync_info| {
                                                    for board_key in &boards_to_reset {
                                                        if let Some(delay_ms) = sync_info
                                                            .schedule_retry_with_backoff(
                                                                board_key,
                                                                super::constants::NOT_FOUND_RETRY_INITIAL_MS,
                                                            )
                                                        {
                                                            info!(
                                                                "Contract not found for board {:?} — scheduled backoff retry in {}ms",
                                                                MemberId::from(*board_key),
                                                                delay_ms
                                                            );
                                                            min_delay = Some(
                                                                min_delay.map_or(delay_ms, |d| d.min(delay_ms)),
                                                            );
                                                        } else {
                                                            warn!(
                                                                "Contract not found for board {:?} and retry cap reached — paused automatic re-PUT",
                                                                MemberId::from(*board_key)
                                                            );
                                                        }
                                                    }
                                                });
                                                if let Some(delay_ms) = min_delay {
                                                    schedule_reput_check(
                                                        delay_ms + 500,
                                                        &message_tx,
                                                    );
                                                }
                                            }
                                        } else if crate::components::app::vault_contract::evict_gap_probe_by_id_str(
                                            contract_id,
                                        ) {
                                            info!(
                                                "Evicted pending HD gap-limit probe for missing contract ID {}",
                                                contract_id
                                            );
                                        } else if crate::util::media_share::notify_media_page_contract_not_found(
                                            contract_id,
                                        ) {
                                            info!(
                                                "Canonical media page not found on network for contract ID {}",
                                                contract_id
                                            );
                                        } else if crate::util::images::fail_blob_not_found(
                                            contract_id,
                                        ) {
                                            info!(
                                                "Contract ID {} not found on Freenet; failed pending image blob GET",
                                                contract_id
                                            );
                                        } else if crate::components::app::viso_client::fail_persona_not_found(
                                            contract_id,
                                        ) {
                                            info!(
                                                "Contract ID {} not found on Freenet; failed pending Viso persona GET",
                                                contract_id
                                            );
                                        } else if crate::components::app::topic_contract::handle_contract_error(
                                            &err_str,
                                        ) {
                                            info!(
                                                "Handled topic contract not-found error for {}",
                                                contract_id
                                            );
                                        } else if crate::components::app::section_contract::handle_contract_error(
                                            &err_str,
                                        ) {
                                            info!(
                                                "Handled section contract not-found error for {}",
                                                contract_id
                                            );
                                        } else if crate::components::app::media_v2_contract::fail_pending_by_error(
                                            &err_str,
                                        ) || crate::components::app::file_contract::fail_pending_by_error(
                                            &err_str,
                                        ) || crate::components::app::imageboard_contract::fail_pending_by_error(
                                            &err_str,
                                        ) {
                                            info!(
                                                "Handled media/file/imageboard not-found error for {}",
                                                contract_id
                                            );
                                        } else {
                                            info!(
                                                "Contract ID {} not found in any of our boards",
                                                contract_id
                                            );
                                        }
                                    }
                                } else {
                                    // Surface non-"not found" board contract errors (e.g.
                                    // validation failures or operation errors) immediately on
                                    // the sync chip instead of leaving "Syncing…" spinning for 60s.
                                    let matching_boards: Vec<KeySetId> = {
                                        let boards = BOARDS.peek();
                                        boards
                                            .map
                                            .keys()
                                            .filter(|board_key| {
                                                let id = owner_vk_to_contract_key(board_key)
                                                    .id()
                                                    .to_string();
                                                err_str.contains(&id)
                                            })
                                            .copied()
                                            .collect()
                                    };
                                    if !matching_boards.is_empty() {
                                        let msg = err_str.clone();
                                        crate::util::defer(move || {
                                            let mut sync_info = SYNC_INFO.write();
                                            for board_key in matching_boards {
                                                sync_info.update_sync_status(
                                                    &board_key,
                                                    BoardSyncStatus::Error(msg.clone()),
                                                );
                                            }
                                        });
                                    } else if !crate::components::app::topic_contract::handle_contract_error(
                                        &err_str,
                                    ) && !crate::components::app::section_contract::handle_contract_error(
                                        &err_str,
                                    ) && !crate::components::app::media_v2_contract::fail_pending_by_error(
                                        &err_str,
                                    ) && !crate::components::app::file_contract::fail_pending_by_error(
                                        &err_str,
                                    ) {
                                        let _ = crate::components::app::imageboard_contract::fail_pending_by_error(
                                            &err_str,
                                        );
                                    }
                                }
                            }
                        }
                    }
                    SynchronizerMessage::AcceptInvitation => {
                        info!("Processing invitation acceptance");
                        // Instead of creating the board immediately, we'll process it through
                        // the regular board processing flow which will subscribe to the board
                        if let Err(e) = response_handler
                            .get_board_synchronizer_mut()
                            .process_boards()
                            .await
                        {
                            error!(
                                "Failed to process boards after invitation acceptance: {}",
                                e
                            );
                        }
                    }
                }
            }
            warn!("Synchronizer message loop ended");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::extract_contract_id_from_error;

    #[test]
    fn extract_contract_id_handles_punctuation_and_validates_bs58_len() {
        let valid = bs58::encode([7u8; 32]).into_string();
        assert_eq!(
            extract_contract_id_from_error(&format!("Contract {valid} not found")),
            Some(valid.as_str())
        );
        assert_eq!(
            extract_contract_id_from_error(&format!("error: contract({valid}), not found!")),
            Some(valid.as_str())
        );
        assert_eq!(
            extract_contract_id_from_error(&format!("host_error: id=\"{valid}\" not found")),
            Some(valid.as_str())
        );
        assert_eq!(
            extract_contract_id_from_error("contract not_a_valid_bs58_string_0OIl not found"),
            None
        );
    }
}
