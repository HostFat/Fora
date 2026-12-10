//! Detects updates to the web-container contract serving this UI and shows a
//! non-blocking top banner (collapsible to a compact floating pill) so users
//! can save or copy work in progress before refreshing.

use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::send_client_request;
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdInfo, LdRefreshCw, LdX};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::ContractInstanceId;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

const CURRENT_WEB_VERSION_STR: &str = env!("WEB_CONTAINER_VERSION");
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(5 * 60);

static FALLBACK_POLL_STARTED: AtomicBool = AtomicBool::new(false);
static VERSION_CHECK_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static VERSION_CHECK_PENDING_NOTIFY: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebUpdateNotice {
    pub available: bool,
    pub new_version: Option<u64>,
    pub minimized: bool,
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

static CACHED_WEB_CONTAINER_PREFIX_AND_ID: std::sync::OnceLock<Option<(String, String)>> =
    std::sync::OnceLock::new();
static CACHED_WEB_CONTAINER_INSTANCE_ID: std::sync::OnceLock<Option<ContractInstanceId>> =
    std::sync::OnceLock::new();

fn parse_web_container_prefix_and_id(path: &str) -> Option<(String, String)> {
    for prefix in ["/v1/contract/web/", "/v2/contract/web/"] {
        if let Some(rest) = path.split(prefix).nth(1) {
            let id = rest.split('/').next()?.trim();
            if !id.is_empty() {
                return Some((prefix.to_string(), id.to_string()));
            }
        }
    }
    None
}

fn web_container_prefix_and_id() -> Option<(String, String)> {
    CACHED_WEB_CONTAINER_PREFIX_AND_ID
        .get_or_init(|| {
            let path = web_sys::window()?.location().pathname().ok()?;
            parse_web_container_prefix_and_id(&path)
        })
        .clone()
}

/// Extract the web-container contract ID string from `/v1/contract/web/<id>/...`
/// or `/v2/contract/web/<id>/...`. Cached after first lookup because the SPA
/// pathname does not change without reload.
pub fn web_container_id_str() -> Option<String> {
    web_container_prefix_and_id().map(|(_, id)| id)
}

/// Parsed `ContractInstanceId` of the web container serving this page, if any.
pub fn web_container_instance_id() -> Option<ContractInstanceId> {
    *CACHED_WEB_CONTAINER_INSTANCE_ID
        .get_or_init(|| web_container_id_str()?.parse::<ContractInstanceId>().ok())
}

/// True when we can check `version.txt` either on a gateway contract path or
/// on a custom domain serving a published web-container build.
fn can_check_remote_version() -> bool {
    web_container_id_str().is_some() || current_web_version().is_some()
}

fn version_txt_url(ts: u64) -> String {
    if let Some((prefix, wc_id)) = web_container_prefix_and_id() {
        format!("{prefix}{wc_id}/version.txt?t={ts}")
    } else {
        format!("/version.txt?t={ts}")
    }
}

/// Returns true if `response` belongs to the web-container contract serving this page.
pub fn is_web_container_response(response: &ContractResponse) -> bool {
    let Some(wc_id) = web_container_instance_id() else {
        return false;
    };
    let id = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => key.id(),
        ContractResponse::NotFound { instance_id } => instance_id,
        _ => return false,
    };
    *id == wc_id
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
/// while offline, while the tab was suspended, or on a custom domain).
pub async fn subscribe_to_web_container() {
    if let Some(wc_id) = web_container_instance_id() {
        let request = ClientRequest::ContractOp(ContractRequest::Subscribe {
            key: wc_id,
            summary: None,
        });
        if let Err(err) = send_client_request(request).await {
            warn!("Failed to subscribe to web container contract {wc_id}: {err}");
            schedule_periodic_fallback_check();
        } else {
            info!("Subscribed to web container contract {wc_id} for live updates");
        }
        spawn_version_check(false);
    } else if current_web_version().is_some() {
        // Custom domain (e.g. freefora.org): poll `/version.txt` periodically.
        spawn_version_check(false);
        schedule_periodic_fallback_check();
    }
}

async fn fetch_remote_version() -> Option<u64> {
    if !can_check_remote_version() {
        return None;
    }
    let window = web_sys::window()?;
    let ts = js_sys::Date::now() as u64;
    let url = version_txt_url(ts);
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
        let is_newer = match (guard.new_version, new_version) {
            (Some(prev), Some(next)) => next > prev,
            (None, Some(_)) => true,
            (_, None) => !guard.available,
        };
        guard.available = true;
        if let Some(next) = new_version {
            if guard.new_version.is_none_or(|prev| next > prev) {
                guard.new_version = Some(next);
            }
        }
        // If an even newer version arrives while minimized, surface the banner again.
        if is_newer {
            guard.minimized = false;
        }
    });
}

fn schedule_periodic_fallback_check() {
    if !can_check_remote_version() {
        return;
    }
    if FALLBACK_POLL_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    info!(
        "Scheduling periodic web version check every {}s",
        FALLBACK_POLL_INTERVAL.as_secs()
    );
    crate::util::safe_spawn_local(async {
        loop {
            crate::util::sleep(FALLBACK_POLL_INTERVAL).await;
            spawn_version_check(false);
        }
    });
}

fn known_highest_version() -> Option<u64> {
    let local = current_web_version();
    let noticed = WEB_UPDATE_AVAILABLE.peek().new_version;
    match (local, noticed) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

/// Check the node's served `version.txt` against our compiled `WEB_CONTAINER_VERSION`
/// (and any already-detected newer version, so a subsequent `N+1` release updates and
/// re-surfaces a minimized banner).
/// When `from_update_notification` is true, also handles slight gateway extraction lag
/// and falls back to notifying even if `version.txt` is unavailable.
pub fn spawn_version_check(from_update_notification: bool) {
    if !can_check_remote_version() {
        return;
    }
    if VERSION_CHECK_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        if from_update_notification {
            VERSION_CHECK_PENDING_NOTIFY.store(true, Ordering::SeqCst);
        }
        return;
    }
    crate::util::safe_spawn_local(async move {
        struct VersionCheckGuard;
        impl Drop for VersionCheckGuard {
            fn drop(&mut self) {
                VERSION_CHECK_IN_FLIGHT.store(false, Ordering::SeqCst);
            }
        }
        let _guard = VersionCheckGuard;
        let mut notify_mode = from_update_notification;
        loop {
            let baseline = known_highest_version();
            let remote = fetch_remote_version().await;
            match (baseline, remote) {
                (Some(cur), Some(rem)) if rem > cur => {
                    info!("Detected newer web container version: v{cur} -> v{rem}");
                    mark_update_available(Some(rem));
                }
                (Some(cur), Some(_)) if notify_mode => {
                    // Gateway extraction may lag behind the WS notification.
                    // Retry up to 3 times with increasing backoff (1s, 2.5s, 5s).
                    for delay_ms in [1_000u64, 2_500, 5_000] {
                        crate::util::sleep(Duration::from_millis(delay_ms)).await;
                        let latest_known = known_highest_version().unwrap_or(cur);
                        if latest_known > cur {
                            break;
                        }
                        if let Some(rem_retry) = fetch_remote_version().await {
                            if rem_retry > latest_known {
                                info!(
                                    "Detected newer web container version after {delay_ms}ms retry: v{latest_known} -> v{rem_retry}"
                                );
                                mark_update_available(Some(rem_retry));
                                break;
                            }
                        }
                    }
                }
                (_, None) if notify_mode => {
                    info!(
                        "Web container updated on node (version.txt unavailable); prompting refresh"
                    );
                    mark_update_available(None);
                }
                (None, _) if notify_mode => {
                    info!("Web container updated on node; prompting refresh");
                    mark_update_available(remote);
                }
                _ => {}
            }
            if VERSION_CHECK_PENDING_NOTIFY.swap(false, Ordering::SeqCst) {
                notify_mode = true;
                continue;
            }
            break;
        }
    });
}

/// Flush local delegate state briefly (bounded by a short timeout) and reload.
fn flush_and_reload(mut refreshing: Signal<bool>) {
    if *refreshing.peek() {
        return;
    }
    refreshing.set(true);
    crate::util::safe_spawn_local(async move {
        use futures::future::{select, Either};
        let save_fut = save_boards_to_delegate();
        let timeout_fut = crate::util::sleep(Duration::from_millis(1_500));
        futures::pin_mut!(save_fut);
        futures::pin_mut!(timeout_fut);
        if let Either::Right(_) = select(save_fut, timeout_fut).await {
            warn!("Timed out flushing boards before update reload; reloading anyway");
        }
        crate::util::reload_app(None);
    });
}

/// Non-blocking update banner shown when a newer version of Fora is live.
/// Never blocks typing or copying work in progress; can be minimized to a
/// compact floating pill until the user is ready to refresh.
#[component]
pub fn WebUpdateModal() -> Element {
    let refreshing = use_signal(|| false);
    let mut info_open = use_signal(|| false);
    let notice = WEB_UPDATE_AVAILABLE.read().clone();
    if !notice.available {
        return rsx! {};
    }

    let is_refreshing = *refreshing.read();
    let version_badge = notice
        .new_version
        .map(|v| format!("v{v}"))
        .unwrap_or_default();

    if notice.minimized {
        return rsx! {
            div { class: "fixed bottom-4 right-4 z-40",
                button {
                    r#type: "button",
                    class: "inline-flex items-center gap-2 px-3.5 py-2 rounded-full bg-warning-bg hover:bg-amber-500/25 border border-amber-500/55 text-warn-fg shadow-lg backdrop-blur-sm text-xs font-semibold transition-colors",
                    title: t("A newer version of Fora is available. Click to expand."),
                    onclick: move |_| {
                        WEB_UPDATE_AVAILABLE.write().minimized = false;
                    },
                    Ld { icon: LdRefreshCw, size: 13 }
                    span {
                        {if version_badge.is_empty() {
                            t("Update available")
                        } else {
                            tf("Update ({version})", &[("version", &version_badge)])
                        }}
                    }
                }
            }
        };
    }

    let short_title = if version_badge.is_empty() {
        t("New version")
    } else {
        tf("New version {version}", &[("version", &version_badge)])
    };
    let details = match (current_web_version(), notice.new_version) {
        (Some(cur), Some(new_v)) => tf(
            "A new version of Fora (v{new_v}) is available (running v{cur}). Save or copy any work in progress, then refresh — continuing without refreshing may fail.",
            &[("new_v", &new_v.to_string()), ("cur", &cur.to_string())],
        ),
        (_, Some(new_v)) => tf(
            "A new version of Fora (v{new_v}) is available. Save or copy any work in progress, then refresh — continuing without refreshing may fail.",
            &[("new_v", &new_v.to_string())],
        ),
        _ => t(
            "A new version of Fora is available. Save or copy any work in progress, then refresh — continuing without refreshing may fail.",
        ),
    };

    rsx! {
        div {
            class: "flex-shrink-0 bg-warning-bg border-b border-amber-500/45 px-3 sm:px-4 py-1.5 text-xs text-warn-fg",
            role: "status",
            aria_live: "polite",
            div { class: "max-w-6xl mx-auto flex flex-col gap-1.5",
                div { class: "flex items-center justify-between gap-2 flex-wrap",
                    div { class: "flex items-center gap-1.5 min-w-0",
                        Ld { icon: LdRefreshCw, size: 14, class: "text-amber-400 flex-shrink-0" }
                        span { class: "font-semibold truncate", "{short_title}" }
                        button {
                            r#type: "button",
                            class: "inline-flex items-center justify-center p-0.5 rounded text-warn-fg/85 hover:text-warn-fg hover:bg-amber-500/20 transition-colors flex-shrink-0",
                            title: t("Update details"),
                            aria_label: t("Update details"),
                            onclick: move |_| {
                                let cur = *info_open.peek();
                                info_open.set(!cur);
                            },
                            Ld { icon: LdInfo, size: 14 }
                        }
                    }
                    div { class: "flex items-center gap-1.5 flex-shrink-0",
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 text-black text-xs font-semibold transition-colors disabled:opacity-60",
                            disabled: is_refreshing,
                            onclick: move |_| flush_and_reload(refreshing),
                            Ld { icon: LdRefreshCw, size: 12 }
                            span {
                                {if is_refreshing {
                                    t("Refreshing…")
                                } else {
                                    t("Refresh now")
                                }}
                            }
                        }
                        button {
                            r#type: "button",
                            class: "inline-flex items-center justify-center p-1 rounded-md text-warn-fg/80 hover:text-warn-fg hover:bg-amber-500/20 transition-colors",
                            title: t("Minimize update notice"),
                            aria_label: t("Minimize update notice"),
                            onclick: move |_| {
                                WEB_UPDATE_AVAILABLE.write().minimized = true;
                            },
                            Ld { icon: LdX, size: 14 }
                        }
                    }
                }
                if *info_open.read() {
                    p { class: "text-[11px] text-warn-fg/90 leading-snug break-words",
                        "{details}"
                    }
                }
            }
        }
    }
}
