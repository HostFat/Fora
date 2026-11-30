//! Detects updates to the web-container contract serving this UI and shows a
//! blocking refresh modal so users switch to the new version immediately.

use crate::components::app::WEB_API;
use crate::components::icons::Ld;
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::LdRefreshCw;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::ContractInstanceId;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::{spawn_local, JsFuture};

const CURRENT_WEB_VERSION_STR: &str = env!("WEB_CONTAINER_VERSION");
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(5 * 60);

static FALLBACK_POLL_STARTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebUpdateNotice {
    pub available: bool,
    pub new_version: Option<u64>,
}

pub static WEB_UPDATE_AVAILABLE: GlobalSignal<WebUpdateNotice> =
    Global::new(WebUpdateNotice::default);

pub fn current_web_version() -> Option<u64> {
    CURRENT_WEB_VERSION_STR
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0)
}

/// Extract the web-container contract ID string from `/v1/contract/web/<id>/...`.
pub fn web_container_id_str() -> Option<String> {
    let path = web_sys::window()?.location().pathname().ok()?;
    let rest = path.split("/v1/contract/web/").nth(1)?;
    let id = rest.split('/').next()?.trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

/// Parsed `ContractInstanceId` of the web container serving this page, if any.
pub fn web_container_instance_id() -> Option<ContractInstanceId> {
    web_container_id_str()?.parse::<ContractInstanceId>().ok()
}

/// Returns true if `response` belongs to the web-container contract serving this page.
pub fn is_web_container_response(response: &ContractResponse) -> bool {
    let Some(wc_id) = web_container_instance_id() else {
        return false;
    };
    let key = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => key,
        _ => return false,
    };
    *key.id() == wc_id
}

/// Handle responses for the web-container contract so they never fall through
/// to the board contract handler.
pub async fn handle_contract_response(response: ContractResponse) {
    match response {
        ContractResponse::SubscribeResponse { key, subscribed } => {
            info!(
                "Web container contract {} subscribe response: subscribed={}",
                key.id(),
                subscribed
            );
            if !subscribed {
                schedule_periodic_fallback_check();
            }
        }
        ContractResponse::UpdateNotification { key, .. } => {
            info!(
                "Web container contract {} updated on node; checking new version",
                key.id()
            );
            spawn_version_check(true);
        }
        _ => {}
    }
}

/// Subscribe to updates for the web-container contract serving this page, and
/// also run an immediate lightweight version check (covers updates that arrived
/// while offline or while the tab was suspended).
pub async fn subscribe_to_web_container() {
    let Some(wc_id) = web_container_instance_id() else {
        return;
    };
    let request = ClientRequest::ContractOp(ContractRequest::Subscribe {
        key: wc_id,
        summary: None,
    });
    let api_rc = WEB_API.read().clone();
    if let Some(api_rc) = api_rc {
        let mut api = api_rc.lock().await;
        if let Err(err) = api.send(request).await {
            warn!("Failed to subscribe to web container contract {wc_id}: {err}");
        } else {
            info!("Subscribed to web container contract {wc_id} for live updates");
        }
    }
    spawn_version_check(false);
}

async fn fetch_remote_version() -> Option<u64> {
    let wc_id = web_container_id_str()?;
    let window = web_sys::window()?;
    let ts = js_sys::Date::now() as u64;
    let url = format!("/v1/contract/web/{wc_id}/version.txt?t={ts}");
    let resp_val = JsFuture::from(window.fetch_with_str(&url)).await.ok()?;
    let resp: web_sys::Response = resp_val.dyn_into().ok()?;
    if !resp.ok() {
        return None;
    }
    let text_promise = resp.text().ok()?;
    let text_val = JsFuture::from(text_promise).await.ok()?;
    let text = text_val.as_string()?;
    text.trim().parse::<u64>().ok().filter(|v| *v > 0)
}

fn mark_update_available(new_version: Option<u64>) {
    crate::util::defer(move || {
        let mut guard = WEB_UPDATE_AVAILABLE.write();
        guard.available = true;
        if new_version.is_some() {
            guard.new_version = new_version;
        }
    });
}

fn schedule_periodic_fallback_check() {
    if web_container_id_str().is_none() || WEB_UPDATE_AVAILABLE.peek().available {
        return;
    }
    if FALLBACK_POLL_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    info!(
        "Web container subscribe returned false; scheduling periodic version check every {}s",
        FALLBACK_POLL_INTERVAL.as_secs()
    );
    spawn_local(async {
        loop {
            crate::util::sleep(FALLBACK_POLL_INTERVAL).await;
            if WEB_UPDATE_AVAILABLE.peek().available {
                break;
            }
            spawn_version_check(false);
        }
        FALLBACK_POLL_STARTED.store(false, Ordering::SeqCst);
    });
}

/// Check the node's served `version.txt` against our compiled `WEB_CONTAINER_VERSION`.
/// When `from_update_notification` is true, also handles slight gateway extraction lag
/// and falls back to notifying even if `version.txt` is unavailable.
pub fn spawn_version_check(from_update_notification: bool) {
    if web_container_id_str().is_none() {
        return;
    }
    if WEB_UPDATE_AVAILABLE.peek().available {
        return;
    }
    spawn_local(async move {
        let local = current_web_version();
        let remote = fetch_remote_version().await;
        match (local, remote) {
            (Some(cur), Some(rem)) if rem > cur => {
                info!("Detected newer web container version: v{cur} -> v{rem}");
                mark_update_available(Some(rem));
            }
            (Some(cur), Some(_)) if from_update_notification => {
                // Gateway extraction may lag behind the WS notification.
                // Retry up to 3 times with increasing backoff (1s, 2.5s, 5s).
                for delay_ms in [1_000u64, 2_500, 5_000] {
                    crate::util::sleep(Duration::from_millis(delay_ms)).await;
                    if WEB_UPDATE_AVAILABLE.peek().available {
                        return;
                    }
                    if let Some(rem_retry) = fetch_remote_version().await {
                        if rem_retry > cur {
                            info!(
                                "Detected newer web container version after {delay_ms}ms retry: v{cur} -> v{rem_retry}"
                            );
                            mark_update_available(Some(rem_retry));
                            return;
                        }
                    }
                }
            }
            (_, None) if from_update_notification => {
                info!("Web container updated on node (version.txt unavailable); prompting refresh");
                mark_update_available(None);
            }
            (None, _) if from_update_notification => {
                info!("Web container updated on node; prompting refresh");
                mark_update_available(remote);
            }
            _ => {}
        }
    });
}

/// Full-screen blocking modal shown when the Freenet node has a newer version
/// of this web-container contract.
#[component]
pub fn WebUpdateModal() -> Element {
    let notice = WEB_UPDATE_AVAILABLE.read().clone();
    if !notice.available {
        return rsx! {};
    }
    let current = current_web_version();
    let version_detail = match (current, notice.new_version) {
        (Some(cur), Some(new_v)) => {
            format!("A new version of FreeTalk Plaza (v{new_v}) is available on your node (you are currently running v{cur}).")
        }
        (_, Some(new_v)) => {
            format!("A new version of FreeTalk Plaza (v{new_v}) is available on your node.")
        }
        _ => "A new version of FreeTalk Plaza is available on your node.".to_string(),
    };

    rsx! {
        div {
            class: "fixed inset-0 z-[100] bg-black/75 backdrop-blur-sm flex items-center justify-center p-4",
            role: "alertdialog",
            aria_modal: "true",
            aria_labelledby: "web-update-title",
            div { class: "bg-panel border border-border rounded-xl shadow-2xl max-w-md w-full p-6 text-center space-y-4",
                div { class: "mx-auto w-12 h-12 rounded-full bg-accent/15 text-accent flex items-center justify-center",
                    Ld { icon: LdRefreshCw, size: 24, class: "text-accent" }
                }
                div { class: "space-y-1.5",
                    h2 {
                        id: "web-update-title",
                        class: "text-lg font-semibold text-text",
                        "Update available"
                    }
                    p { class: "text-sm text-text-muted",
                        "{version_detail}"
                    }
                    p { class: "text-sm text-text-muted",
                        "Refresh the page to load the latest version and continue."
                    }
                }
                button {
                    r#type: "button",
                    class: "w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-sm font-semibold transition-colors",
                    onclick: move |_| {
                        if let Some(win) = web_sys::window() {
                            let loc = win.location();
                            let pathname = loc.pathname().unwrap_or_else(|_| "/".to_string());
                            let hash = loc.hash().unwrap_or_default();
                            let ts = js_sys::Date::now() as u64;
                            let url = format!("{pathname}?_reload={ts}{hash}");
                            if !crate::util::navigate_in_shell(&url) {
                                let _ = loc.set_href(&url);
                            }
                        }
                    },
                    Ld { icon: LdRefreshCw, size: 15 }
                    span { "Refresh page" }
                }
            }
        }
    }
}
