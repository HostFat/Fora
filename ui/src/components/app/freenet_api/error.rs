use freenet_stdlib::client_api;
use thiserror::Error;

/// Error types for the Freenet synchronizer
#[derive(Error, Debug, Clone)]
pub enum SynchronizerError {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    #[error("WebSocket connection error: {0}")]
    WebSocketError(String),

    #[cfg(not(target_arch = "wasm32"))]
    #[error("WebSocket operation not supported: {0}")]
    WebSocketNotSupported(String),

    #[error("API not initialized")]
    ApiNotInitialized,

    #[error("Failed to subscribe to contract: {0}")]
    SubscribeError(String),

    #[error("Client API error: {0}")]
    ClientApiError(String),

    #[error("Unknown error: {0}")]
    Unknown(String),
}

impl From<String> for SynchronizerError {
    fn from(error: String) -> Self {
        SynchronizerError::Unknown(error)
    }
}

impl From<&str> for SynchronizerError {
    fn from(error: &str) -> Self {
        SynchronizerError::Unknown(error.to_string())
    }
}

impl From<client_api::Error> for SynchronizerError {
    fn from(error: client_api::Error) -> Self {
        SynchronizerError::ClientApiError(error.to_string())
    }
}
