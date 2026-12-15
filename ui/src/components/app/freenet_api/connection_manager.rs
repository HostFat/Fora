#[cfg(target_arch = "wasm32")]
mod imp {
    use crate::components::app::freenet_api::constants::*;
    use crate::components::app::freenet_api::error::SynchronizerError;
    use crate::components::app::freenet_api::freenet_synchronizer;
    use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerStatus;
    use crate::components::app::{AUTH_TOKEN, SYNC_STATUS, WEB_API};
    use crate::util::sleep;
    use dioxus::logger::tracing::{error, info, warn};
    use dioxus::prelude::ReadableExt;
    use freenet_stdlib::client_api::{ClientError, HostResponse, WebApi};
    use futures::channel::mpsc::UnboundedSender;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;
    use wasm_bindgen_futures::spawn_local;

    /// Error prefix sent by freenet-core when auth token is invalid/stale.
    /// This typically happens after a node restart when the in-memory token map is cleared.
    const AUTH_TOKEN_INVALID_ERROR: &str = "AUTH_TOKEN_INVALID";

    /// Guard to prevent multiple page reload tasks from being spawned.
    /// Once a reload is scheduled, subsequent AUTH_TOKEN_INVALID errors are ignored.
    static RELOAD_SCHEDULED: AtomicBool = AtomicBool::new(false);

    /// Monotonic connection generation counter so callbacks from a superseded or
    /// timed-out WebSocket can never overwrite `SYNC_STATUS` or emit `ConnectionLost`
    /// for a newer connection.
    static CONNECTION_GEN: AtomicU64 = AtomicU64::new(0);

    /// Manages the connection to the Freenet node
    pub struct ConnectionManager;

    impl ConnectionManager {
        pub fn new() -> Self {
            info!("Creating new ConnectionManager");
            Self
        }

        /// Check if the connection is established and ready
        pub fn is_connected(&self) -> bool {
            *SYNC_STATUS.read() == SynchronizerStatus::Connected
        }

        /// Initializes the connection to the Freenet node
        pub async fn initialize_connection(
            &mut self,
            message_tx: UnboundedSender<freenet_synchronizer::SynchronizerMessage>,
        ) -> Result<(), SynchronizerError> {
            let conn_id = CONNECTION_GEN.fetch_add(1, Ordering::SeqCst) + 1;

            // Get auth token to add as query parameter
            let auth_token = AUTH_TOKEN.read().clone();
            let base_url = get_websocket_url();
            let has_token = auth_token.is_some();
            let websocket_url = if let Some(token) = auth_token {
                if base_url.contains('?') {
                    format!("{}&authToken={}", base_url, token)
                } else {
                    format!("{}?authToken={}", base_url, token)
                }
            } else {
                base_url.clone()
            };

            info!(
                "Connecting to Freenet node at: {} (authToken={})",
                base_url,
                if has_token { "present" } else { "none" }
            );
            *SYNC_STATUS.write() = SynchronizerStatus::Connecting;

            let websocket = web_sys::WebSocket::new(&websocket_url).map_err(|e| {
                let error_msg = format!("Failed to create WebSocket: {:?}", e);
                error!("{}", error_msg);
                SynchronizerError::WebSocketError(error_msg)
            })?;

            // Create a simple oneshot channel for connection readiness
            let (ready_tx, ready_rx) = futures::channel::oneshot::channel();
            let message_tx_clone = message_tx.clone();

            info!("Starting WebAPI with callbacks");

            // Clone message_tx for the error handler to trigger reconnection
            let error_tx = message_tx.clone();

            let web_api = WebApi::start(
                websocket.clone(),
                move |result: Result<HostResponse, ClientError>| {
                    if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                        return;
                    }
                    // Check for AUTH_TOKEN_INVALID error - this means the node was restarted
                    // and we need to refresh the page to get a new valid token
                    if let Err(ref e) = result {
                        let error_str = e.to_string();
                        if error_str.contains(AUTH_TOKEN_INVALID_ERROR) {
                            // Guard against multiple reload tasks being spawned
                            if RELOAD_SCHEDULED.swap(true, Ordering::SeqCst) {
                                info!("Page reload already scheduled, ignoring duplicate AUTH_TOKEN_INVALID");
                                return;
                            }
                            warn!(
                                "Auth token is no longer valid (node may have restarted). \
                                 Scheduling page refresh to get a new token."
                            );
                            // Don't reload immediately - this would interrupt any pending
                            // async operations like delegate registration. Instead, schedule
                            // the reload with a small delay to allow current operations to
                            // complete or fail gracefully.
                            spawn_local(async move {
                                if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                                    return;
                                }
                                // Check localStorage to prevent reload loops: if we
                                // reloaded recently (within 10s) and still get
                                // AUTH_TOKEN_INVALID, the cache is likely serving stale
                                // HTML. Stop reloading and tell the user to refresh.
                                if let Some(window) = web_sys::window() {
                                    if let Ok(Some(storage)) = window.local_storage() {
                                        let now = js_sys::Date::now();
                                        if let Ok(Some(last)) =
                                            storage.get_item("fora_last_auth_reload")
                                        {
                                            if let Ok(ts) = last.parse::<f64>() {
                                                if now - ts < 10_000.0 {
                                                    warn!("Auth reload loop detected — stopping automatic reload");
                                                    crate::util::defer(move || {
                                                        if CONNECTION_GEN.load(Ordering::SeqCst)
                                                            != conn_id
                                                        {
                                                            return;
                                                        }
                                                        *SYNC_STATUS.write() =
                                                            freenet_synchronizer::SynchronizerStatus::Error(
                                                                "Connection lost. Please refresh the page.".to_string(),
                                                            );
                                                    });
                                                    return;
                                                }
                                            }
                                        }
                                        let _ = storage.set_item(
                                            "fora_last_auth_reload",
                                            &now.to_string(),
                                        );
                                    }
                                }

                                crate::util::defer(move || {
                                    if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                                        return;
                                    }
                                    *SYNC_STATUS.write() =
                                        freenet_synchronizer::SynchronizerStatus::Error(
                                            "Authentication expired. Refreshing page...".to_string(),
                                        );
                                });
                                // Wait for pending delegate registration to complete.
                                // This is needed because set_up_chat_delegate() might be
                                // running concurrently, and we need its WebSocket messages
                                // to be sent before we trigger a page reload.
                                // 500ms should be enough for the messages to be queued and
                                // sent over the WebSocket.
                                sleep(Duration::from_millis(500)).await;
                                if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                                    return;
                                }
                                // Reload through the Freenet shell (preserving __sandbox=1 on
                                // fallback) with a cache-busting param so the frame never hits
                                // X-Frame-Options: DENY inside the sandboxed iframe.
                                crate::util::reload_app(None);
                            });
                            return; // Don't process this error further
                        }
                    }

                    let mapped_result: Result<
                        freenet_stdlib::client_api::HostResponse,
                        SynchronizerError,
                    > = result.map_err(|e| SynchronizerError::WebSocketError(e.to_string()));
                    let tx = message_tx_clone.clone();
                    spawn_local(async move {
                        if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                            return;
                        }
                        if let Err(e) = tx.unbounded_send(
                            freenet_synchronizer::SynchronizerMessage::ApiResponse(Box::new(
                                mapped_result,
                            )),
                        ) {
                            error!("Failed to send API response: {}", e);
                        }
                    });
                },
                {
                    move |error| {
                        if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                            return;
                        }
                        let error_msg = format!("WebSocket error: {}", error);
                        error!("{}", error_msg);

                        let tx = error_tx.clone();
                        spawn_local(async move {
                            if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                                return;
                            }
                            crate::util::defer(move || {
                                if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                                    return;
                                }
                                *SYNC_STATUS.write() =
                                    freenet_synchronizer::SynchronizerStatus::Error(error_msg);
                            });

                            info!("WebSocket transport error, triggering reconnection");
                            if let Err(e) = tx.unbounded_send(
                                freenet_synchronizer::SynchronizerMessage::ConnectionLost,
                            ) {
                                error!("Failed to send ConnectionLost message: {}", e);
                            }
                        });
                    }
                },
                {
                    move || {
                        if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                            return;
                        }
                        info!("WebSocket connected successfully");
                        // Clear the reload-loop guard so a future node restart can
                        // trigger a fresh reload without being falsely detected as a loop.
                        if let Some(window) = web_sys::window() {
                            if let Ok(Some(storage)) = window.local_storage() {
                                let _ = storage.remove_item("fora_last_auth_reload");
                            }
                        }
                        crate::util::defer(move || {
                            if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                                return;
                            }
                            *SYNC_STATUS.write() =
                                freenet_synchronizer::SynchronizerStatus::Connected;
                        });
                        let _ = ready_tx.send(());
                    }
                },
            );

            info!(
                "Waiting for connection with timeout of {}ms",
                CONNECTION_TIMEOUT_MS
            );

            let timeout_future = sleep(Duration::from_millis(CONNECTION_TIMEOUT_MS));

            let result =
                futures::future::select(Box::pin(ready_rx), Box::pin(timeout_future)).await;

            match result {
                futures::future::Either::Left((Ok(_), _)) => {
                    if CONNECTION_GEN.load(Ordering::SeqCst) != conn_id {
                        info!(
                            "Ignoring superseded WebSocket connection (gen {})",
                            conn_id
                        );
                        let _ = websocket.close();
                        return Err(SynchronizerError::WebSocketError(
                            "WebSocket connection superseded".to_string(),
                        ));
                    }
                    info!("WebSocket connection established successfully");
                    crate::components::app::unsubscribe::clear_all();
                    *WEB_API.write() =
                        Some(std::rc::Rc::new(futures::lock::Mutex::new(web_api)));
                    *SYNC_STATUS.write() = SynchronizerStatus::Connected;
                    Ok(())
                }
                _ => {
                    // Advance CONNECTION_GEN if we are still the latest generation so a late
                    // `on_open` / `on_error` callback from this timed-out socket cannot flip
                    // `SYNC_STATUS` back to `Connected` or emit a stale `ConnectionLost`.
                    let still_current = CONNECTION_GEN
                        .compare_exchange(
                            conn_id,
                            conn_id.wrapping_add(1),
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        )
                        .is_ok();

                    let error = SynchronizerError::WebSocketError(
                        "WebSocket connection failed or timed out".to_string(),
                    );
                    error!("{}", error);
                    if still_current {
                        *SYNC_STATUS.write() =
                            freenet_synchronizer::SynchronizerStatus::Error(error.to_string());
                    }

                    let ready_state = websocket.ready_state();
                    if ready_state == web_sys::WebSocket::CONNECTING
                        || ready_state == web_sys::WebSocket::OPEN
                    {
                        info!("Closing WebSocket due to connection failure");
                        if let Err(e) = websocket.close() {
                            error!("Failed to close WebSocket: {:?}", e);
                        }
                    }

                    Err(error)
                }
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub use imp::ConnectionManager;

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use crate::components::app::freenet_api::error::SynchronizerError;
    use crate::components::app::freenet_api::freenet_synchronizer;
    use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerStatus;
    use crate::components::app::{SYNC_STATUS, WEB_API};
    use dioxus::logger::tracing::warn;
    use futures::channel::mpsc::UnboundedSender;

    #[derive(Default)]
    pub struct ConnectionManager;

    impl ConnectionManager {
        pub fn new() -> Self {
            Self
        }

        pub fn is_connected(&self) -> bool {
            false
        }

        pub async fn initialize_connection(
            &mut self,
            message_tx: UnboundedSender<freenet_synchronizer::SynchronizerMessage>,
        ) -> Result<(), SynchronizerError> {
            let _ = message_tx;
            warn!("ConnectionManager::initialize_connection is a no-op on non-wasm targets");
            *SYNC_STATUS.write() = SynchronizerStatus::Error(
                "Web API connection only available when targeting wasm32".into(),
            );
            WEB_API.write().take();
            Err(SynchronizerError::WebSocketNotSupported(
                "River UI connection only available when targeting wasm32".into(),
            ))
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use imp::ConnectionManager;
