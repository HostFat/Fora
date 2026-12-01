#![allow(unexpected_cfgs)]

mod context;
mod handlers;
mod models;
mod utils;

use context::*;
use freenet_stdlib::prelude::{
    delegate, ApplicationMessage, DelegateContext, DelegateCtx, DelegateError, DelegateInterface,
    InboundDelegateMsg, MessageOrigin, OutboundDelegateMsg, Parameters,
};
use handlers::*;
use models::*;
use utils::*;

// Custom logging module to handle different environments
mod logging;

use plaza_core::chat_delegate::*;
use serde::{Deserialize, Serialize};

/// Abstraction over persistent delegate secret storage.
///
/// Production code uses `DelegateCtx` host functions; unit tests plug in an
/// in-memory store so origin isolation, signing, and `ExportAllRequest` can be
/// exercised end-to-end on native targets where `DelegateCtx` stubs return empty.
pub(crate) trait SecretStore {
    fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>>;
    fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool;
    fn remove_secret(&mut self, key: &[u8]) -> bool;
    fn list_secrets(&self, prefix: &[u8]) -> Vec<Vec<u8>>;

    /// Whether a `false` return from `set_secret` is a hard storage failure.
    /// In WASM host execution `set_secret` returns `true` on success; on native
    /// test targets `DelegateCtx::set_secret` is a no-op stub returning `false`.
    fn fail_on_write_error(&self) -> bool {
        cfg!(target_family = "wasm")
    }
}

impl SecretStore for DelegateCtx {
    fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
        DelegateCtx::get_secret(self, key)
    }

    fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
        DelegateCtx::set_secret(self, key, value)
    }

    fn remove_secret(&mut self, key: &[u8]) -> bool {
        DelegateCtx::remove_secret(self, key)
    }

    fn list_secrets(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        DelegateCtx::list_secrets(self, prefix)
    }
}

/// Chat delegate for storing and retrieving data in the Freenet secret storage.
///
/// This delegate provides a key-value store interface for chat applications,
/// using the host function API for direct secret access (no message round-trips).
pub struct ChatDelegate;

#[delegate]
impl DelegateInterface for ChatDelegate {
    fn process(
        ctx: &mut DelegateCtx,
        parameters: Parameters<'static>,
        origin: Option<MessageOrigin>,
        message: InboundDelegateMsg,
    ) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
        process_with_store(ctx, parameters, origin, message)
    }
}

pub(crate) fn process_with_store<S: SecretStore>(
    store: &mut S,
    _parameters: Parameters<'static>,
    origin: Option<MessageOrigin>,
    message: InboundDelegateMsg,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let message_type = match message {
        InboundDelegateMsg::ApplicationMessage(_) => "application message",
        InboundDelegateMsg::UserResponse(_) => "user response",
        InboundDelegateMsg::GetContractResponse(_) => "get contract response",
        InboundDelegateMsg::PutContractResponse(_) => "put contract response",
        InboundDelegateMsg::UpdateContractResponse(_) => "update contract response",
        InboundDelegateMsg::SubscribeContractResponse(_) => "subscribe contract response",
        InboundDelegateMsg::ContractNotification(_) => "contract notification",
        InboundDelegateMsg::DelegateMessage(_) => "delegate message",
        _ => "unknown message",
    };

    logging::info(&format!("Delegate received message of type {message_type}"));

    // Fail-closed: authenticate origin BEFORE inspecting or dispatching any message.
    let caller_origin: Origin = check_origin(origin, message_type)?;

    let result = match message {
        InboundDelegateMsg::ApplicationMessage(app_msg) => {
            if app_msg.processed {
                logging::info("Received already processed message");
                Err(DelegateError::Other(
                    "cannot process an already processed message".into(),
                ))
            } else {
                handle_application_message(store, app_msg, &caller_origin)
            }
        }
        _ => {
            logging::info(&format!("Received unexpected message: {message_type}"));
            Err(DelegateError::Other(format!(
                "unexpected message type: {message_type}"
            )))
        }
    };

    match &result {
        Ok(msgs) => logging::info(&format!("Process returning {} messages", msgs.len())),
        Err(e) => logging::info(&format!("Process returning error: {e}")),
    }

    result
}

/// Verify that the request carried an authenticated origin.
///
/// `MessageOrigin` is `#[non_exhaustive]` and gained a `Delegate(DelegateKey)`
/// variant for runtime-attested inter-delegate callers. This delegate is driven
/// only by the FreeTalk web app, so anything else is rejected.
fn check_origin(
    origin: Option<MessageOrigin>,
    message_type: &str,
) -> Result<Origin, DelegateError> {
    match origin {
        Some(MessageOrigin::WebApp(contract_id)) => Ok(Origin(contract_id.as_bytes().to_vec())),
        Some(MessageOrigin::Delegate(caller_key)) => {
            logging::info(&format!(
                "Rejecting inter-delegate call from caller {caller_key}"
            ));
            Err(DelegateError::Other(format!(
                "plaza-delegate does not accept inter-delegate calls (caller: {caller_key})"
            )))
        }
        None => {
            logging::info("Missing message origin");
            Err(DelegateError::Other(format!(
                "missing message origin for message type: {message_type:?}"
            )))
        }
        _ => {
            logging::info("Unknown MessageOrigin variant");
            Err(DelegateError::Other(
                "unknown MessageOrigin variant - \
                 plaza-delegate must be rebuilt against a newer freenet-stdlib"
                    .into(),
            ))
        }
    }
}
