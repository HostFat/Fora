//! Client for the Freenet `ghostkeys` platform delegate (`freenet/ghostkeys`).
//!
//! Dynamically resolves the delegate key from the GhostKeys vault webapp
//! (`delegate-key.json`) on each session — never hardcodes a delegate key —
//! and uses `HasIdentity` / `SignWithDefault` to bind a GhostKey certificate
//! to a Fora Ed25519 identity.

use crate::components::app::WEB_API;
use dioxus::prelude::ReadableExt;
use ed25519_dalek::Signature;
use freenet_stdlib::client_api::{ClientRequest, DelegateRequest};
#[cfg(target_arch = "wasm32")]
use freenet_stdlib::prelude::CodeHash;
use freenet_stdlib::prelude::{ApplicationMessage, DelegateKey, InboundDelegateMsg};
use futures::channel::oneshot;
use fora_core::board_state::identity_proof::{
    ghostkey_bind_message, GhostKeyProofV1, VerifiedGhostKey,
};
use fora_core::board_state::member::MemberId;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

/// Fixed web-container contract ID of the official Freenet GhostKeys vault.
pub const GHOSTKEY_VAULT_CONTRACT_ID: &str = "DLog47hEsrtuGT4N5XCeMBG45m4n1aWM89tBZXue2E1N";

/// Session-only cache of the dynamically resolved GhostKeys `DelegateKey`.
/// Never persisted across reloads so delegate re-keys stay transparent.
static GHOSTKEY_DELEGATE_KEY: LazyLock<Mutex<Option<DelegateKey>>> =
    LazyLock::new(|| Mutex::new(None));

static NEXT_GHOSTKEY_WAITER_ID: AtomicU64 = AtomicU64::new(1);

static PENDING_GHOSTKEY_REQUESTS: LazyLock<
    Mutex<VecDeque<(u64, oneshot::Sender<Result<GhostkeyResponse, String>>)>>,
> = LazyLock::new(|| Mutex::new(VecDeque::new()));

fn remove_pending_waiter(waiter_id: u64) {
    let mut q = PENDING_GHOSTKEY_REQUESTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    q.retain(|(id, _)| *id != waiter_id);
}

/// Wire-compatible subset of `ghostkey-common 0.3.0` requests.
#[derive(Serialize, Debug)]
enum GhostkeyRequest {
    HasIdentity,
    RequestAnyAccess,
    SignMessage {
        fingerprint: String,
        #[serde(with = "serde_bytes")]
        message: Vec<u8>,
    },
    SignWithDefault {
        #[serde(with = "serde_bytes")]
        message: Vec<u8>,
    },
}

/// Wire-compatible subset of `ghostkey-common 0.3.0` key metadata.
#[derive(Deserialize, Debug, Clone)]
#[allow(dead_code)]
pub struct GhostKeyInfo {
    pub fingerprint: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(rename = "delegate_info", default)]
    pub notary_info: String,
}

/// Wire-compatible subset of `ghostkey-common 0.3.0` responses.
#[derive(Deserialize, Debug)]
#[allow(dead_code)]
pub enum GhostkeyResponse {
    IdentityPresence {
        usable: usize,
        unusable: usize,
    },
    GhostKeyList {
        keys: Vec<GhostKeyInfo>,
    },
    SignResult {
        #[serde(with = "serde_bytes")]
        scoped_payload: Vec<u8>,
        #[serde(with = "serde_bytes")]
        signature: Vec<u8>,
        certificate_pem: String,
    },
    NoIdentityAvailable,
    AccessDenied {},
    PermissionDenied {
        fingerprint: String,
    },
    KeyNotFound {
        fingerprint: String,
    },
    Error {
        message: String,
    },
    #[serde(other)]
    Other,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct DelegateKeyJson {
    delegate_key_bytes: Vec<u8>,
    code_hash_bytes: Vec<u8>,
}

pub fn is_ghostkey_delegate_key(key_bytes: &[u8]) -> bool {
    GHOSTKEY_DELEGATE_KEY
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|k| k.bytes() == key_bytes))
        .unwrap_or(false)
}

/// Called by `response_handler.rs` whenever a `HostResponse::DelegateResponse`
/// arrives for the resolved GhostKeys delegate key.
pub fn complete_pending_response(payload: &[u8]) -> bool {
    loop {
        let sender = {
            let mut q = PENDING_GHOSTKEY_REQUESTS
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            q.pop_front().map(|(_, tx)| tx)
        };
        let Some(tx) = sender else {
            return false;
        };
        let parsed = ciborium::de::from_reader::<GhostkeyResponse, _>(payload)
            .map_err(|e| format!("Failed to decode GhostKey delegate response: {e}"));
        if tx.send(parsed).is_ok() {
            return true;
        }
    }
}

/// URL that sends a user without a GhostKey to obtain one and return to Fora.
pub fn ghostkey_create_url(return_path: &str) -> String {
    let app_id = crate::util::current_site_contract_id();
    let encoded_path = encode_uri_component(return_path);
    format!(
        "https://freenet.org/ghostkey/create/?return_to={app_id}&return_path={encoded_path}"
    )
}

fn encode_uri_component(input: &str) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::encode_uri_component(input)
            .as_string()
            .unwrap_or_else(|| input.to_string())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        input.to_string()
    }
}

/// Resolve the live GhostKeys delegate key from the vault webapp bundle.
pub async fn resolve_ghostkey_delegate_key() -> Result<DelegateKey, String> {
    if let Some(cached) = GHOSTKEY_DELEGATE_KEY
        .lock()
        .ok()
        .and_then(|g| g.clone())
    {
        return Ok(cached);
    }

    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        use wasm_bindgen_futures::JsFuture;

        let win = web_sys::window().ok_or("No browser window available")?;
        let url = format!("/v1/contract/web/{GHOSTKEY_VAULT_CONTRACT_ID}/delegate-key.json");
        let resp_val = JsFuture::from(win.fetch_with_str(&url))
            .await
            .map_err(|_| "GhostKeys vault is not available on this Freenet node.".to_string())?;
        let resp: web_sys::Response = resp_val
            .dyn_into()
            .map_err(|_| "Unexpected fetch response from GhostKeys vault.".to_string())?;
        if !resp.ok() {
            if resp.status() == 404 && crate::util::is_running_on_custom_domain() {
                return Err(crate::i18n::t(
                    "GhostKeys cannot be accessed directly from a custom domain because custom domains are isolated to one Freenet app. Open Fora on your local Freenet node or web.freenet.org to attach a GhostKey.",
                ));
            }
            return Err(format!(
                "GhostKeys vault unavailable (HTTP {}). Make sure GhostKeys is installed on your Freenet node.",
                resp.status()
            ));
        }
        let text_val = JsFuture::from(
            resp.text()
                .map_err(|_| "Failed to read GhostKeys delegate-key.json".to_string())?,
        )
        .await
        .map_err(|_| "Failed to read GhostKeys delegate-key.json".to_string())?;
        let text = text_val
            .as_string()
            .ok_or("GhostKeys delegate-key.json was not text")?;
        let parsed: DelegateKeyJson =
            freenet_stdlib::prelude::serde_json::from_str(&text)
                .map_err(|e| format!("Invalid GhostKeys delegate-key.json: {e}"))?;
        let key_arr: [u8; 32] = parsed
            .delegate_key_bytes
            .try_into()
            .map_err(|_| "Invalid delegate_key_bytes length in delegate-key.json")?;
        let code_arr: [u8; 32] = parsed
            .code_hash_bytes
            .try_into()
            .map_err(|_| "Invalid code_hash_bytes length in delegate-key.json")?;
        let dk = DelegateKey::new(key_arr, CodeHash::new(code_arr));
        if let Ok(mut guard) = GHOSTKEY_DELEGATE_KEY.lock() {
            *guard = Some(dk.clone());
        }
        Ok(dk)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        Err("GhostKeys delegate requires a browser Freenet node".to_string())
    }
}

async fn send_ghostkey_request(
    request: GhostkeyRequest,
    timeout_ms: u32,
) -> Result<GhostkeyResponse, String> {
    let key = resolve_ghostkey_delegate_key().await?;
    let mut payload = Vec::new();
    ciborium::ser::into_writer(&request, &mut payload)
        .map_err(|e| format!("Failed to encode GhostKey request: {e}"))?;

    let waiter_id = NEXT_GHOSTKEY_WAITER_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel();
    {
        let mut q = PENDING_GHOSTKEY_REQUESTS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        q.push_back((waiter_id, tx));
    }

    let req = ClientRequest::DelegateOp(DelegateRequest::ApplicationMessages {
        key,
        params: freenet_stdlib::prelude::Parameters::from(Vec::new()),
        inbound: vec![InboundDelegateMsg::ApplicationMessage(
            ApplicationMessage::new(payload),
        )],
    });

    let api = {
        let guard = WEB_API.read();
        match guard.clone() {
            Some(api) => api,
            None => {
                remove_pending_waiter(waiter_id);
                return Err("Not connected to Freenet node WebSocket.".to_string());
            }
        }
    };
    if let Err(e) = api.lock().await.send(req).await {
        remove_pending_waiter(waiter_id);
        return Err(format!("Failed to send GhostKey delegate request: {e}"));
    }

    #[cfg(target_arch = "wasm32")]
    {
        use futures::future::{select, Either};
        let timeout_fut = async {
            let promise = js_sys::Promise::new(&mut |resolve, _reject| {
                if let Some(win) = web_sys::window() {
                    let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(
                        &resolve,
                        timeout_ms as i32,
                    );
                }
            });
            let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
        };
        futures::pin_mut!(rx);
        futures::pin_mut!(timeout_fut);
        match select(rx, timeout_fut).await {
            Either::Left((Ok(res), _)) => res,
            Either::Left((Err(_), _)) => {
                remove_pending_waiter(waiter_id);
                Err("GhostKey delegate response channel closed.".to_string())
            }
            Either::Right((_, _)) => {
                remove_pending_waiter(waiter_id);
                Err("Timed out waiting for GhostKey delegate approval.".to_string())
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = timeout_ms;
        match rx.await {
            Ok(res) => res,
            Err(_) => {
                remove_pending_waiter(waiter_id);
                Err("GhostKey delegate response channel closed.".to_string())
            }
        }
    }
}

/// Non-prompting check: returns `(usable, unusable)` GhostKey counts.
pub async fn has_ghostkey_identity() -> Result<(usize, usize), String> {
    match send_ghostkey_request(GhostkeyRequest::HasIdentity, 8_000).await? {
        GhostkeyResponse::IdentityPresence { usable, unusable } => Ok((usable, unusable)),
        GhostkeyResponse::Error { message } => Err(message),
        other => Err(format!("Unexpected GhostKey HasIdentity response: {other:?}")),
    }
}

fn verify_sign_response(
    resp: GhostkeyResponse,
    member_id: &MemberId,
) -> Result<(GhostKeyProofV1, VerifiedGhostKey), String> {
    match resp {
        GhostkeyResponse::SignResult {
            scoped_payload,
            signature,
            certificate_pem,
        } => {
            let sig_arr: [u8; 64] = signature
                .try_into()
                .map_err(|_| "GhostKey returned invalid Ed25519 signature length".to_string())?;
            let proof = GhostKeyProofV1 {
                scoped_payload,
                signature: Signature::from_bytes(&sig_arr),
                certificate_pem,
            };
            let verified = proof.verify(member_id)?;
            Ok((proof, verified))
        }
        GhostkeyResponse::NoIdentityAvailable => Err(
            "No usable GhostKey found in your vault. Obtain or import a GhostKey first."
                .to_string(),
        ),
        GhostkeyResponse::AccessDenied {} => Err("GhostKey selection was cancelled.".to_string()),
        GhostkeyResponse::PermissionDenied { fingerprint } => Err(format!(
            "Permission denied for GhostKey {fingerprint}."
        )),
        GhostkeyResponse::KeyNotFound { fingerprint } => Err(format!(
            "GhostKey {fingerprint} was not found in your vault."
        )),
        GhostkeyResponse::Error { message } => Err(message),
        other => Err(format!("Unexpected GhostKey sign response: {other:?}")),
    }
}

/// Prompt the user via the GhostKeys vault picker (`RequestAnyAccess`) so they
/// can choose *which* GhostKey to use (even when they hold multiple keys or
/// have already granted access to another key), then sign the Fora binding for
/// `member_id` with that exact key (`SignMessage`).
///
/// Returns `(proof, verified, optional_vault_label)`.
pub async fn bind_ghostkey_with_picker(
    member_id: &MemberId,
) -> Result<(GhostKeyProofV1, VerifiedGhostKey, Option<String>), String> {
    let chosen = match send_ghostkey_request(GhostkeyRequest::RequestAnyAccess, 120_000).await? {
        GhostkeyResponse::GhostKeyList { keys } => keys
            .into_iter()
            .next()
            .ok_or_else(|| "No GhostKey was selected.".to_string())?,
        GhostkeyResponse::NoIdentityAvailable => {
            return Err(
                "No usable GhostKey found in your vault. Obtain or import a GhostKey first."
                    .to_string(),
            );
        }
        GhostkeyResponse::AccessDenied {} => {
            return Err("GhostKey selection was cancelled.".to_string());
        }
        GhostkeyResponse::PermissionDenied { fingerprint } => {
            return Err(format!("Permission denied for GhostKey {fingerprint}."));
        }
        GhostkeyResponse::Error { message } => return Err(message),
        other => {
            return Err(format!(
                "Unexpected GhostKey RequestAnyAccess response: {other:?}"
            ));
        }
    };

    let message = ghostkey_bind_message(member_id);
    let sign_resp = send_ghostkey_request(
        GhostkeyRequest::SignMessage {
            fingerprint: chosen.fingerprint.clone(),
            message,
        },
        120_000,
    )
    .await?;
    let (proof, verified) = verify_sign_response(sign_resp, member_id)?;
    let label = chosen
        .label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok((proof, verified, label))
}

/// Ask the user's GhostKeys delegate to sign a Fora binding for
/// `member_id` using `SignWithDefault`, then verify the returned proof locally.
#[allow(dead_code)]
pub async fn bind_ghostkey_for_member(
    member_id: &MemberId,
) -> Result<(GhostKeyProofV1, VerifiedGhostKey), String> {
    let message = ghostkey_bind_message(member_id);
    // Longer timeout because the user may be interacting with the Freenet permission prompt.
    let resp = send_ghostkey_request(GhostkeyRequest::SignWithDefault { message }, 120_000).await?;
    verify_sign_response(resp, member_id)
}

fn verify_directory_sign_response(
    resp: GhostkeyResponse,
    expected_payload: &[u8],
) -> Result<(fora_directory_core::DirectoryGhostKeyProofV1, fora_directory_core::VerifiedDirectoryGhostKey), String> {
    match resp {
        GhostkeyResponse::SignResult {
            scoped_payload,
            signature,
            certificate_pem,
        } => {
            let sig_arr: [u8; 64] = signature
                .try_into()
                .map_err(|_| "GhostKey returned invalid Ed25519 signature length".to_string())?;
            let proof = fora_directory_core::DirectoryGhostKeyProofV1 {
                scoped_payload,
                signature: Signature::from_bytes(&sig_arr),
                certificate_pem,
            };
            let verified = proof.verify_for_payload(expected_payload)?;
            Ok((proof, verified))
        }
        GhostkeyResponse::NoIdentityAvailable => Err(
            "No usable GhostKey found in your vault. Obtain or import a GhostKey first."
                .to_string(),
        ),
        GhostkeyResponse::AccessDenied {} => Err("GhostKey selection was cancelled.".to_string()),
        GhostkeyResponse::PermissionDenied { fingerprint } => Err(format!(
            "Permission denied for GhostKey {fingerprint}."
        )),
        GhostkeyResponse::KeyNotFound { fingerprint } => Err(format!(
            "GhostKey {fingerprint} was not found in your vault."
        )),
        GhostkeyResponse::Error { message } => Err(message),
        other => Err(format!("Unexpected GhostKey sign response: {other:?}")),
    }
}

/// Interactive GhostKey picker + signature for a Public Directory listing
/// (`fora-dir-gk-listing-v1`).
pub async fn sign_directory_listing_ghostkey_with_picker(
    namespace: &str,
    board_owner: &[u8; 32],
) -> Result<(fora_directory_core::DirectoryGhostKeyProofV1, fora_directory_core::VerifiedDirectoryGhostKey), String> {
    let chosen = match send_ghostkey_request(GhostkeyRequest::RequestAnyAccess, 120_000).await? {
        GhostkeyResponse::GhostKeyList { keys } => keys
            .into_iter()
            .next()
            .ok_or_else(|| "No GhostKey was selected.".to_string())?,
        GhostkeyResponse::NoIdentityAvailable => {
            return Err(
                "No usable GhostKey found in your vault. Obtain or import a GhostKey first."
                    .to_string(),
            );
        }
        GhostkeyResponse::AccessDenied {} => {
            return Err("GhostKey selection was cancelled.".to_string());
        }
        GhostkeyResponse::PermissionDenied { fingerprint } => {
            return Err(format!("Permission denied for GhostKey {fingerprint}."));
        }
        GhostkeyResponse::Error { message } => return Err(message),
        other => {
            return Err(format!(
                "Unexpected GhostKey RequestAnyAccess response: {other:?}"
            ));
        }
    };

    let expected_payload =
        fora_directory_core::ghostkey_listing_bind_message(namespace, board_owner);
    let sign_resp = send_ghostkey_request(
        GhostkeyRequest::SignMessage {
            fingerprint: chosen.fingerprint,
            message: expected_payload.clone(),
        },
        120_000,
    )
    .await?;
    verify_directory_sign_response(sign_resp, &expected_payload)
}

/// Non-blocking / short-timeout GhostKey signature for an opt-in background
/// directory activity ping (`fora-dir-gk-ping-v1`) pinned to a specific
/// identity's linked GhostKey fingerprint (so other aliases never leak it).
pub async fn sign_directory_ping_ghostkey_for_fingerprint(
    fingerprint: &str,
    namespace: &str,
    board_owner: &[u8; 32],
    day: u32,
    author_tag: &[u8; 16],
) -> Result<(fora_directory_core::DirectoryGhostKeyProofV1, fora_directory_core::VerifiedDirectoryGhostKey), String> {
    let expected_payload =
        fora_directory_core::ghostkey_ping_bind_message(namespace, board_owner, day, author_tag);
    let resp = send_ghostkey_request(
        GhostkeyRequest::SignMessage {
            fingerprint: fingerprint.to_string(),
            message: expected_payload.clone(),
        },
        6_000,
    )
    .await?;
    verify_directory_sign_response(resp, &expected_payload)
}

/// Non-blocking / short-timeout default GhostKey signature for an opt-in
/// background directory activity ping (`fora-dir-gk-ping-v1`).
#[allow(dead_code)]
pub async fn sign_directory_ping_ghostkey_default(
    namespace: &str,
    board_owner: &[u8; 32],
    day: u32,
    author_tag: &[u8; 16],
) -> Result<(fora_directory_core::DirectoryGhostKeyProofV1, fora_directory_core::VerifiedDirectoryGhostKey), String> {
    let expected_payload =
        fora_directory_core::ghostkey_ping_bind_message(namespace, board_owner, day, author_tag);
    let resp = send_ghostkey_request(
        GhostkeyRequest::SignWithDefault {
            message: expected_payload.clone(),
        },
        6_000,
    )
    .await?;
    verify_directory_sign_response(resp, &expected_payload)
}
