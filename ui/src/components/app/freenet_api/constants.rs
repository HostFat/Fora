#![allow(dead_code)]

/// Fallback WebSocket URL for non-browser environments
const FALLBACK_WEBSOCKET_URL: &str =
    "ws://localhost:7509/v1/contract/command?encodingProtocol=native";

/// Get the WebSocket URL for connecting to the Freenet node.
/// Derives the URL from the current window.location, allowing River to work
/// on any host/port (not just localhost:7509).
#[cfg(target_arch = "wasm32")]
pub fn get_websocket_url() -> String {
    if let Some(window) = web_sys::window() {
        let location = window.location();
        let protocol = location.protocol().unwrap_or_default();
        let host = location.host().unwrap_or_default(); // includes port

        let ws_protocol = if protocol == "https:" { "wss:" } else { "ws:" };
        format!(
            "{}//{}/v1/contract/command?encodingProtocol=native",
            ws_protocol, host
        )
    } else {
        FALLBACK_WEBSOCKET_URL.to_string()
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub fn get_websocket_url() -> String {
    FALLBACK_WEBSOCKET_URL.to_string()
}

/// Default timeout for WebSocket connection in milliseconds
pub const CONNECTION_TIMEOUT_MS: u64 = 5000;

/// Delay after PUT before subscribing to a board in milliseconds
pub const POST_PUT_DELAY_MS: u64 = 3000;

/// Initial retry interval for reconnection attempts in milliseconds
pub const RECONNECT_INITIAL_MS: u64 = 3000;

/// Maximum retry interval for reconnection attempts in milliseconds
pub const RECONNECT_MAX_MS: u64 = 60_000;

/// Initial delay before re-PUTting a contract whose PUT/Subscribe has not been
/// confirmed yet. Must exceed Freenet's `OPERATION_TTL` (60s) so healthy
/// streaming PUTs are not duplicated while still in flight.
pub const REPUT_DELAY_MS: u64 = 90_000;

/// Maximum exponential backoff delay between re-PUT attempts for one board.
pub const REPUT_MAX_DELAY_MS: u64 = 300_000;

/// Initial backoff delay before retrying a board after a "contract not found"
/// error (scales exponentially up to `REPUT_MAX_DELAY_MS`).
pub const NOT_FOUND_RETRY_INITIAL_MS: u64 = 15_000;

/// Maximum consecutive automatic re-PUT attempts per board before pausing in
/// `BoardSyncStatus::Error` (cleared on reconnect, local edit, or manual retry).
pub const MAX_CONSECUTIVE_REPUTS: u32 = 5;

/// Cap simultaneous in-flight board `PUT`s so opening a tab with many boards
/// never saturates the local node's UDP streaming layer.
pub const MAX_CONCURRENT_BOARD_PUTS: usize = 2;

/// Timeout for pending invitation GET requests (ms).
/// Must be > Freenet's OPERATION_TTL (60s) to avoid premature retry.
pub const INVITATION_TIMEOUT_MS: u64 = 90_000;
