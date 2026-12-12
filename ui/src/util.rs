#![allow(dead_code)]

pub mod access;
pub mod avatar;
pub mod compact_codec;
pub mod crop_math;
pub mod drafts;
pub mod feedback;
pub mod hd_wallet;
pub mod highlight;
pub mod ecies;
pub mod image_meta;
pub mod image_processing;
pub mod image_retire;
pub mod backup;
pub mod forum_archive;
pub mod images;
pub mod links;
pub mod mail;
pub mod markdown;
pub mod media_dedup;
pub mod media_share;
pub mod mentions;
pub mod member_moderation;
pub mod membership;
pub mod message_actions;
pub mod messaging;
pub mod moderation_queue;
pub mod notifications;
pub mod open_join;
pub mod owned_images;
pub mod pending_uploads;
pub mod pow_miner;
pub mod pq;
pub mod reset;
pub mod retry;
pub mod site_mirror;
pub mod storage;
pub mod spectator;
pub mod thread_proof;
pub mod uploads;
pub mod viso;

use fora_core::board_state::member::MemberId;
use fora_core::crypto::KeySetId;
use freenet_stdlib::prelude::{ContractKey, Parameters};
use std::time::*;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(inline_js = "
export function get_current_time() {
    return Date.now();
}
export function format_time_local(timestamp_ms) {
    const date = new Date(timestamp_ms);
    return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
}
export function format_dm_list_time_local(timestamp_ms) {
    const date = new Date(timestamp_ms);
    const now = new Date();
    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    const startOfMsgDay = new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
    const diffDays = Math.round((startOfToday - startOfMsgDay) / 86400000);
    if (diffDays <= 0) {
        return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
    }
    if (diffDays < 7) {
        return date.toLocaleDateString('en-US', { weekday: 'short' });
    }
    const dd = String(date.getDate()).padStart(2, '0');
    const mm = String(date.getMonth() + 1).padStart(2, '0');
    const yyyy = date.getFullYear();
    return `${dd}/${mm}/${yyyy}`;
}
export function format_dm_message_time_local(timestamp_ms) {
    const date = new Date(timestamp_ms);
    const now = new Date();
    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    const startOfMsgDay = new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime();
    const diffDays = Math.round((startOfToday - startOfMsgDay) / 86400000);
    const time = date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
    if (diffDays <= 0) {
        return time;
    }
    if (diffDays < 7) {
        const day = date.toLocaleDateString(undefined, { weekday: 'short' });
        return `${day} ${time}`;
    }
    const dd = String(date.getDate()).padStart(2, '0');
    const mm = String(date.getMonth() + 1).padStart(2, '0');
    const yyyy = date.getFullYear();
    return `${dd}/${mm}/${yyyy} ${time}`;
}
export function format_full_datetime_local(timestamp_ms) {
    const date = new Date(timestamp_ms);
    return date.toLocaleString(undefined, {
        weekday: 'short',
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    });
}
export function js_copy_to_clipboard(text) {
    // Try execCommand('copy') first (works in sandboxed iframes without allow-clipboard-write),
    // then fall back to navigator.clipboard.writeText if execCommand fails or is unsupported.
    let copied = false;
    try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.top = '0';
        ta.style.left = '-9999px';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.focus({ preventScroll: true });
        ta.select();
        ta.setSelectionRange(0, text.length);
        copied = document.execCommand('copy');
        document.body.removeChild(ta);
    } catch (_) {
        copied = false;
    }
    if (!copied && navigator.clipboard && navigator.clipboard.writeText) {
        try {
            navigator.clipboard.writeText(text).catch(() => {});
        } catch (_) {}
    }
}
export function wrap_textarea_selection(id, before, after) {    const el = document.getElementById(id);
    if (!el) return '';
    const start = el.selectionStart === null ? el.value.length : el.selectionStart;
    const end = el.selectionEnd === null ? el.value.length : el.selectionEnd;
    const selected = el.value.slice(start, end);
    const value = el.value.slice(0, start) + before + selected + after + el.value.slice(end);
    el.value = value;
    const cursor = start + before.length + selected.length;
    el.focus();
    el.setSelectionRange(cursor, cursor);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return value;
}
export function textarea_mention_start(id, max_query) {
    const el = document.getElementById(id);
    if (!el) return -1;
    const caret = el.selectionStart === null ? el.value.length : el.selectionStart;
    const before = el.value.slice(0, caret);
    const at = before.lastIndexOf('@');
    if (at < 0) return -1;
    if (at > 0 && /[A-Za-z0-9_]/.test(before.slice(at - 1, at))) return -1;
    const query = before.slice(at + 1);
    if (query.length > max_query || query.includes('\\n')) return -1;
    // Already an explicit mention token, not an autocomplete query.
    if (query.startsWith('[') || query.includes('](')) return -1;
    return at;
}
export function textarea_mention_query(id) {
    const el = document.getElementById(id);
    if (!el) return '';
    const caret = el.selectionStart === null ? el.value.length : el.selectionStart;
    const before = el.value.slice(0, caret);
    const at = before.lastIndexOf('@');
    return at < 0 ? '' : before.slice(at + 1);
}
export function textarea_mention_end(id) {
    const el = document.getElementById(id);
    if (!el) return 0;
    return el.selectionStart === null ? el.value.length : el.selectionStart;
}
export function textarea_replace_range(id, start, end, text) {
    const el = document.getElementById(id);
    if (!el) return '';
    const value = el.value.slice(0, start) + text + el.value.slice(end);
    el.value = value;
    const caret = start + text.length;
    el.focus();
    el.setSelectionRange(caret, caret);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return value;
}
export function scroll_container_to_bottom(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.scrollTop = el.scrollHeight;
}
export function scroll_container_to_bottom_raf(id) {
    const el = document.getElementById(id);
    if (!el) return;
    el.__stickyBottom = true;
    el.scrollTop = el.scrollHeight;
    el.__lastClientHeight = el.clientHeight;
    requestAnimationFrame(() => {
        if (!el.isConnected || el.__stickyBottom === false) return;
        el.scrollTop = el.scrollHeight;
        el.__lastClientHeight = el.clientHeight;
        requestAnimationFrame(() => {
            if (!el.isConnected || el.__stickyBottom === false) return;
            el.scrollTop = el.scrollHeight;
            el.__lastClientHeight = el.clientHeight;
        });
    });
}
export function set_container_sticky_bottom(id, pinned) {
    const el = document.getElementById(id);
    if (!el) return;
    el.__stickyBottom = !!pinned;
    el.__lastClientHeight = el.clientHeight;
}
export function is_container_sticky_bottom(id, threshold) {
    const el = document.getElementById(id);
    if (!el) return true;
    if (typeof el.__stickyBottom === 'boolean') {
        return el.__stickyBottom;
    }
    return el.scrollHeight - el.scrollTop - el.clientHeight <= threshold;
}
export function keep_container_sticky_bottom_during_keyboard(id) {
    const el = document.getElementById(id);
    if (!el) return;
    const pinned = typeof el.__stickyBottom === 'boolean'
        ? el.__stickyBottom
        : (el.scrollHeight - el.scrollTop - el.clientHeight <= 96);
    if (!pinned) return;
    const snap = () => {
        if (!el.isConnected || el.__stickyBottom === false) return;
        el.scrollTop = el.scrollHeight;
        el.__lastClientHeight = el.clientHeight;
    };
    snap();
    requestAnimationFrame(snap);
    setTimeout(snap, 120);
    setTimeout(snap, 320);
}
export function install_sticky_bottom_scroll(id) {
    const el = document.getElementById(id);
    if (!el || el.__stickyBottomInstalled) return;
    if (typeof window.__foraStickyScrollCleanup === 'function') {
        try { window.__foraStickyScrollCleanup(); } catch (e) {}
        window.__foraStickyScrollCleanup = null;
    }
    el.__stickyBottomInstalled = true;
    if (typeof el.__stickyBottom !== 'boolean') {
        el.__stickyBottom = true;
    }
    el.__lastClientHeight = el.clientHeight;

    let cleaned = false;
    const snapIfPinned = () => {
        if (!el.isConnected) {
            cleanup();
            return;
        }
        if (el.__stickyBottom) {
            el.scrollTop = el.scrollHeight;
            requestAnimationFrame(() => {
                if (el.isConnected && el.__stickyBottom) {
                    el.scrollTop = el.scrollHeight;
                    el.__lastClientHeight = el.clientHeight;
                }
            });
        }
        el.__lastClientHeight = el.clientHeight;
    };

    const onScroll = () => {
        if (!el.isConnected) {
            cleanup();
            return;
        }
        const curH = el.clientHeight;
        const prevH = el.__lastClientHeight || curH;
        // If the scroll container just shrank (e.g. mobile soft keyboard opening),
        // do not treat the resulting scroll-height delta as the user scrolling up.
        if (curH < prevH) {
            el.__lastClientHeight = curH;
            if (el.__stickyBottom) {
                el.scrollTop = el.scrollHeight;
            }
            return;
        }
        el.__lastClientHeight = curH;
        el.__stickyBottom = (el.scrollHeight - el.scrollTop - curH) <= 80;
    };

    el.addEventListener('scroll', onScroll, { passive: true });

    let ro = null;
    if (typeof ResizeObserver !== 'undefined') {
        ro = new ResizeObserver(() => {
            snapIfPinned();
        });
        ro.observe(el);
    }

    const vv = window.visualViewport;
    if (vv) {
        vv.addEventListener('resize', snapIfPinned);
    }
    window.addEventListener('resize', snapIfPinned);

    const cleanup = () => {
        if (cleaned) return;
        cleaned = true;
        el.__stickyBottomInstalled = false;
        el.removeEventListener('scroll', onScroll);
        if (ro) {
            try { ro.disconnect(); } catch (e) {}
            ro = null;
        }
        if (vv) {
            vv.removeEventListener('resize', snapIfPinned);
        }
        window.removeEventListener('resize', snapIfPinned);
        if (window.__foraStickyScrollCleanup === cleanup) {
            window.__foraStickyScrollCleanup = null;
        }
    };
    window.__foraStickyScrollCleanup = cleanup;
}
export function install_shell_hash_bridge() {
    if (window.__fora_hash_bridge) return;
    window.__fora_hash_bridge = true;
    const targetOrigin = (() => {
        try {
            if (document.referrer) {
                const origin = new URL(document.referrer).origin;
                if (origin && origin !== 'null') return origin;
            }
        } catch (e) {}
        return '*';
    })();
    const safeHash = (raw) => {
        const h = raw || '#/';
        if (h.startsWith('#/invite/') || h.startsWith('#/join/') || h.startsWith('#/dm/join/')) {
            return '#/';
        }
        return h;
    };
    let lastHash = null;
    const send = (raw) => {
        try {
            if (!window.parent || window.parent === window) return;
            window.parent.postMessage(
                { __freenet_shell__: true, type: 'hash', hash: safeHash(raw) },
                targetOrigin
            );
        } catch (e) {}
    };
    const notify = () => {
        const raw = location.hash || '#/';
        if (raw === lastHash) return;
        lastHash = raw;
        send(raw);
        try {
            window.dispatchEvent(new Event('fora-route-change'));
        } catch (e) {}
    };
    const wrapHistory = (method) => {
        try {
            const orig = history[method];
            if (typeof orig !== 'function') return;
            history[method] = function (...args) {
                const ret = orig.apply(this, args);
                notify();
                return ret;
            };
        } catch (e) {}
    };
    wrapHistory('pushState');
    wrapHistory('replaceState');
    window.addEventListener('hashchange', notify);
    window.addEventListener('popstate', notify);
    notify();
}
export function js_parent_shell_origin() {
    try {
        if (document.referrer) {
            const origin = new URL(document.referrer).origin;
            if (origin && origin !== 'null') return origin;
        }
    } catch (e) {}
    return '*';
}
")]
extern "C" {
    fn get_current_time() -> f64;
    fn format_time_local(timestamp_ms: f64) -> String;
    fn format_dm_list_time_local(timestamp_ms: f64) -> String;
    fn format_dm_message_time_local(timestamp_ms: f64) -> String;
    fn format_full_datetime_local(timestamp_ms: f64) -> String;
    fn js_copy_to_clipboard(text: &str);
    fn wrap_textarea_selection(id: &str, before: &str, after: &str) -> String;
    fn textarea_mention_start(id: &str, max_query: u32) -> i32;
    fn textarea_mention_query(id: &str) -> String;
    fn textarea_mention_end(id: &str) -> u32;
    fn textarea_replace_range(id: &str, start: u32, end: u32, text: &str) -> String;
    fn scroll_container_to_bottom(id: &str);
    fn scroll_container_to_bottom_raf(id: &str);
    fn set_container_sticky_bottom(id: &str, pinned: bool);
    fn is_container_sticky_bottom(id: &str, threshold: i32) -> bool;
    fn keep_container_sticky_bottom_during_keyboard(id: &str);
    fn install_sticky_bottom_scroll(id: &str);
    fn install_shell_hash_bridge();
    fn js_parent_shell_origin() -> String;
}

/// Default live web-container contract id for Fora, used as fallback
/// when the current URL does not carry `/v1/contract/web/<id>/` or `/v2/contract/web/<id>/`.
pub const DEFAULT_SITE_CONTRACT_ID: &str = "BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW";

/// Extract the web-container contract id from a `/v1/contract/web/<id>` or
/// `/v2/contract/web/<id>` URL or pathname.
pub fn extract_site_contract_id_from_path(path: &str) -> Option<String> {
    for prefix in ["/v1/contract/web/", "/v2/contract/web/"] {
        if let Some(rest) = path.split(prefix).nth(1) {
            let id: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect();
            if !id.is_empty() {
                return Some(id);
            }
        }
    }
    None
}

/// Extract the web-container base path (`/v1/contract/web/<id>/` or
/// `/v2/contract/web/<id>/`) from a URL pathname, or return `"/"` outside a
/// Freenet web-container (e.g. local `dx serve` / Playwright).
pub fn site_base_path_from_pathname(pathname: &str) -> String {
    for prefix in ["/v1/contract/web/", "/v2/contract/web/"] {
        if let Some(pos) = pathname.find(prefix) {
            let base_prefix = &pathname[..pos + prefix.len()];
            let after = &pathname[pos + prefix.len()..];
            if let Some(id) = after.split('/').next().filter(|s| !s.is_empty()) {
                return format!("{base_prefix}{id}/");
            }
        }
    }
    "/".to_string()
}

/// Return the current container base path (`/v1/contract/web/<current-id>/`) or `"/"`.
pub fn current_site_base_path() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(pathname) = window.location().pathname() {
                return site_base_path_from_pathname(&pathname);
            }
        }
    }
    "/".to_string()
}

/// Build a container-relative static asset URL (e.g. `styles.css`, `fora_logo.svg`)
/// resolved against the active web-container ID rather than a compile-time
/// `--base-path`, so cloned mirrors never fetch CSS or icons from another site.
pub fn site_asset_url(rel_path: &str) -> String {
    let base = current_site_base_path();
    let clean = rel_path.trim_start_matches('/');
    let ver = env!("WEB_CONTAINER_VERSION");
    let tag = if !ver.is_empty() {
        ver
    } else {
        env!("GIT_COMMIT_HASH")
    };
    if tag.is_empty() {
        format!("{base}{clean}")
    } else {
        format!("{base}{clean}?v={tag}")
    }
}

/// Extract the web-container contract id from the current window/shell path,
/// falling back to `DEFAULT_SITE_CONTRACT_ID`.
pub fn current_site_contract_id() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            let candidates = [
                window
                    .top()
                    .ok()
                    .flatten()
                    .and_then(|top| top.location().pathname().ok()),
                window.location().pathname().ok(),
                window
                    .document()
                    .map(|doc| doc.referrer())
                    .filter(|r| !r.is_empty()),
            ];
            for path in candidates.into_iter().flatten() {
                if let Some(id) = extract_site_contract_id_from_path(&path) {
                    return id;
                }
            }
        }
    }
    DEFAULT_SITE_CONTRACT_ID.to_string()
}

/// Build a universal Freenet share link (`https://freenet.org/open/#<contract-id>/?route=<route>`)
/// with no hardcoded host or port and only a single `#`, so each recipient opens it
/// on their own local Freenet node (regardless of port) or via browser fallback without
/// any browser or protocol handler percent-encoding a second `#` into `%23`.
pub fn freenet_open_url(route: &str) -> String {
    let contract_id = current_site_contract_id();
    let normalized = if route.starts_with('/') {
        route.to_string()
    } else {
        format!("/{route}")
    };
    format!("https://freenet.org/open/#{contract_id}/?route={normalized}")
}

/// Primary public Freenet hosted web proxy origin (renamed from `try.freenet.org`
/// in `freenet-core` v0.2.172).
pub const PUBLIC_FREENET_PROXY_ORIGIN: &str = "https://web.freenet.org";

/// Return `true` when `hostname` (already lowercased, port stripped) is a private
/// LAN, Tailscale/CGNAT, IPv6 ULA/link-local, or local mDNS/home hostname rather
/// than a public Internet gateway.
fn is_private_or_lan_hostname(hostname: &str) -> bool {
    if hostname.is_empty()
        || hostname == "localhost"
        || hostname.ends_with(".localhost")
        || hostname.ends_with(".local")
        || hostname.ends_with(".lan")
        || hostname.ends_with(".home")
        || hostname.ends_with(".internal")
        || hostname.ends_with(".ts.net")
        || hostname == "::1"
        || hostname == "0.0.0.0"
        || (hostname.contains(':')
            && (hostname.starts_with("fe80:")
                || hostname.starts_with("fc")
                || hostname.starts_with("fd")))
    {
        return true;
    }
    if let Ok(ip) = hostname.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = ip.octets();
        return a == 127
            || a == 10
            || (a == 192 && b == 168)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 100 && (64..=127).contains(&b))
            || (a == 169 && b == 254);
    }
    false
}

/// Return `true` when `host` (with optional `:port`) represents a public remote
/// Freenet gateway (e.g. `web.freenet.org`) rather than a local loopback, LAN,
/// or Tailscale node.
pub fn is_remote_gateway_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let hostname = if let Some(bracketed) = trimmed.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    }
    .trim_end_matches('.')
    .to_ascii_lowercase();

    !is_private_or_lan_hostname(&hostname)
}

/// Return `true` when the browser is currently serving Fora from a remote/public
/// Freenet gateway (e.g. `web.freenet.org`) rather than a local Freenet node.
pub fn is_running_on_remote_gateway() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.location().host().ok())
            .is_some_and(|host| is_remote_gateway_host(&host))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Return `true` when `host` (with optional `:port`) represents a custom domain
/// rather than a local Freenet node or the public Freenet web proxy.
///
/// Per `freenet-core` v0.2.172 custom-domain isolation, a custom domain serves
/// only the single app named in its `_freenet` TXT record, so cross-app URLs
/// (Freenet Mail, Viso, GhostKeys) cannot be served from that origin.
pub fn is_custom_domain_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let hostname = if let Some(bracketed) = trimmed.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    }
    .trim_end_matches('.')
    .to_ascii_lowercase();

    if hostname.is_empty()
        || hostname == "localhost"
        || hostname.ends_with(".localhost")
        || hostname == "::1"
        || hostname == "0.0.0.0"
        || hostname.starts_with("127.")
        || hostname == "web.freenet.org"
        || hostname == "try.freenet.org"
    {
        return false;
    }
    true
}

/// Return `true` when the browser is currently serving Fora from a custom domain.
pub fn is_running_on_custom_domain() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        web_sys::window()
            .and_then(|w| w.location().host().ok())
            .is_some_and(|host| is_custom_domain_host(&host))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// Origin to use when linking or redirecting to another Freenet web-container
/// app (such as Freenet Mail or Viso). On a local node or `web.freenet.org`
/// / `try.freenet.org`, stays on the current origin; on a custom domain,
/// targets `https://web.freenet.org` directly because custom domains isolate a
/// single app.
pub fn external_app_origin_for_host(protocol: &str, host: &str) -> String {
    if is_custom_domain_host(host) {
        PUBLIC_FREENET_PROXY_ORIGIN.to_string()
    } else {
        format!("{protocol}//{host}")
    }
}

/// Detect `freenet-core` v0.2.172 degraded KEK mode errors (`SecretStoreError::KekMismatch`)
/// where the local node keeps running in read-only secret mode and refuses
/// writes to local delegate secrets.
pub fn is_kek_degraded_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("kekmismatch")
        || lower.contains("kek mismatch")
        || lower.contains("kek_mismatch")
        || (lower.contains("kek")
            && (lower.contains("degraded")
                || lower.contains("read-only")
                || lower.contains("refused")))
}

/// Minimal percent-decoder for query parameter values (e.g. `%2F` -> `/`).
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

/// Extract a deep-link route from a query string like `?__sandbox=1&route=/invite/...`.
pub fn extract_route_from_search(search: &str) -> Option<String> {
    for pair in search.trim_start_matches('?').split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == "route" && !value.is_empty() {
                let decoded = percent_decode(value);
                if decoded.starts_with('/') {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

/// Promote a `?route=/...` deep-link parameter forwarded by the Freenet shell
/// into `window.location.hash` before the Dioxus HashHistory router boots.
pub fn apply_search_route_to_hash() {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            let loc = window.location();
            let current_hash = loc.hash().unwrap_or_default();
            if current_hash.is_empty() || current_hash == "#" || current_hash == "#/" {
                if let Ok(search) = loc.search() {
                    if let Some(route) = extract_route_from_search(&search) {
                        let _ = loc.set_hash(&route);
                    }
                }
            }
        }
    }
}

/// Resolve the parent Freenet shell origin from `document.referrer` when
/// available, avoiding wildcard `postMessage` targets whenever possible.
pub fn parent_shell_origin() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        js_parent_shell_origin()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        "*".to_string()
    }
}

/// Keep the Freenet shell's address bar in sync with the app's route.
///
/// The app runs in a sandboxed iframe, so its hash is invisible to the browser
/// chrome. The shell listens for `{ __freenet_shell__: true, type: 'hash' }`
/// and mirrors the hash into its own URL with replaceState.
pub fn install_shell_hash_bridge_once() {
    #[cfg(target_arch = "wasm32")]
    {
        install_shell_hash_bridge();
    }
}

pub fn scroll_conversation_to_bottom(id: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        scroll_container_to_bottom(id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
    }
}

/// Force-scroll a conversation container to the bottom now and after paint,
/// marking it pinned to bottom for subsequent resizes (such as mobile keyboard open).
pub fn scroll_conversation_to_bottom_after_paint(id: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        scroll_container_to_bottom_raf(id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
    }
}

/// Explicitly set whether a scroll container should stay pinned to the bottom on resize.
pub fn set_conversation_sticky_bottom(id: &str, pinned: bool) {
    #[cfg(target_arch = "wasm32")]
    {
        set_container_sticky_bottom(id, pinned);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (id, pinned);
    }
}

/// Whether the scroll container is currently pinned to the bottom.
pub fn is_conversation_sticky_bottom(id: &str) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        is_container_sticky_bottom(id, 96)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
        true
    }
}

/// Install a sticky-bottom ResizeObserver + visualViewport listener on a scroll container
/// so shrinking the viewport (e.g. opening the mobile virtual keyboard) keeps the latest
/// messages visible above the composer when the user was at the bottom.
pub fn install_conversation_sticky_bottom(id: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        install_sticky_bottom_scroll(id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
    }
}

/// Keep a pinned scroll container snapped to the bottom across a mobile soft-keyboard animation.
pub fn keep_conversation_pinned_on_keyboard(id: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        keep_container_sticky_bottom_during_keyboard(id);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
    }
}

/// Build `(shell_url, fallback_url)` for reloading the app cleanly without
/// losing the Freenet gateway's `?__sandbox=1` flag.
///
/// Dioxus `HashHistory` strips `?__sandbox=1` from `window.location.search` via
/// `history.replaceState`, so a bare `location.reload()` or `set_href` without
/// `__sandbox=1` reloads the outer shell URL inside `<iframe id="app">`, which
/// the gateway serves with `X-Frame-Options: DENY` (`ERR_BLOCKED_BY_RESPONSE`).
pub fn build_reload_urls(
    pathname: &str,
    hash: &str,
    cache_bust: u64,
    is_framed: bool,
) -> (String, String) {
    let normalized_hash = if hash.is_empty() {
        String::new()
    } else if hash.starts_with('#') {
        hash.to_string()
    } else {
        format!("#{hash}")
    };
    let shell_url = format!("{pathname}?_reload={cache_bust}{normalized_hash}");
    let is_contract_web = pathname.starts_with("/v1/contract/web/")
        || pathname.starts_with("/v2/contract/web/");
    let fallback_url = if is_framed && is_contract_web {
        format!("{pathname}?__sandbox=1&_reload={cache_bust}{normalized_hash}")
    } else {
        shell_url.clone()
    };
    (shell_url, fallback_url)
}

/// Reload the app cleanly inside Freenet's sandboxed iframe (or standalone).
///
/// When `target_hash` is `None`, the current route hash is preserved.
/// Inside Freenet's shell iframe, this asks the parent shell to navigate the
/// frame (so old proxied WebSockets are closed and `__sandbox=1` is preserved).
/// If no parent shell handles the message within 450ms (e.g. an older gateway
/// shell), it falls back to setting `location.href` with `?__sandbox=1&_reload=...`,
/// which never triggers `X-Frame-Options: DENY`.
pub fn reload_app(target_hash: Option<&str>) {
    #[cfg(target_arch = "wasm32")]
    {
        let Some(window) = web_sys::window() else {
            return;
        };
        let loc = window.location();
        let pathname = loc.pathname().unwrap_or_else(|_| "/".to_string());
        let hash = match target_hash {
            Some(h) => h.to_string(),
            None => loc.hash().unwrap_or_default(),
        };
        let ts = js_sys::Date::now() as u64;
        let is_framed = window
            .parent()
            .ok()
            .flatten()
            .map(|p| !js_sys::Object::is(p.as_ref(), window.as_ref()))
            .unwrap_or(false);
        let (shell_url, fallback_url) = build_reload_urls(&pathname, &hash, ts, is_framed);

        if is_framed && navigate_in_shell(&shell_url) {
            // If an older Freenet shell ignores `type: 'navigate'`, fall back
            // to a direct sandboxed iframe reload after a brief grace period.
            // Modern shells immediately replace `iframe.src`, tearing down this
            // document before the timer fires.
            safe_spawn_local(async move {
                sleep(std::time::Duration::from_millis(450)).await;
                if let Some(win) = web_sys::window() {
                    let _ = win.location().set_href(&fallback_url);
                }
            });
        } else {
            let _ = loc.set_href(&fallback_url);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = target_hash;
    }
}

/// Compute viewport-clamped `(left, top)` coordinates for a `position: fixed`
/// popover anchored to a button's bounding box `(rect_left, rect_top, rect_bottom)`,
/// flipping vertically whenever there is not enough space on the preferred side.
pub fn compute_anchored_popover_coords(
    anchor_rect: (f64, f64, f64),
    viewport: (f64, f64),
    popover: (f64, f64),
    prefer_above: bool,
) -> (f64, f64) {
    let (rect_left, rect_top, rect_bottom) = anchor_rect;
    let (viewport_width, viewport_height) = viewport;
    let (popover_width, popover_height) = popover;
    let margin = 8.0;
    let gap = 6.0;
    let max_left = (viewport_width - popover_width - margin).max(margin);
    let left = rect_left.clamp(margin, max_left);

    let space_above = rect_top - margin;
    let space_below = viewport_height - rect_bottom - margin;
    let place_above = if prefer_above {
        space_above >= popover_height + gap || space_above >= space_below
    } else {
        !(space_below >= popover_height + gap || space_below >= space_above)
    };

    let max_top = (viewport_height - popover_height - margin).max(margin);
    let top = if place_above {
        (rect_top - popover_height - gap).clamp(margin, max_top)
    } else {
        (rect_bottom + gap).clamp(margin, max_top)
    };
    (left, top)
}

/// Build an inline CSS `position: fixed` style string positioning a popover
/// relative to the DOM element with id `anchor_id`, kept inside the viewport
/// so scrollable ancestors (`overflow-y-auto`) never clip it.
pub fn anchored_popover_style(
    anchor_id: &str,
    popover_width: f64,
    popover_height: f64,
    prefer_above: bool,
) -> String {
    anchored_popover_style_ex(anchor_id, popover_width, popover_height, prefer_above, false, 60)
}

/// Variant of [`anchored_popover_style`] with right-edge alignment and custom `z-index`.
pub fn anchored_popover_style_ex(
    anchor_id: &str,
    popover_width: f64,
    popover_height: f64,
    prefer_above: bool,
    align_right: bool,
    z_index: u32,
) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Some(el) = window
                .document()
                .and_then(|doc| doc.get_element_by_id(anchor_id))
            {
                let rect = el.get_bounding_client_rect();
                let vw = window
                    .inner_width()
                    .ok()
                    .and_then(|v| v.as_f64())
                    .unwrap_or(360.0);
                let vh = window
                    .inner_height()
                    .ok()
                    .and_then(|v| v.as_f64())
                    .unwrap_or(640.0);
                let anchor_left = if align_right {
                    rect.right() - popover_width
                } else {
                    rect.left()
                };
                let (left, top) = compute_anchored_popover_coords(
                    (anchor_left, rect.top(), rect.bottom()),
                    (vw, vh),
                    (popover_width, popover_height),
                    prefer_above,
                );
                return format!(
                    "position: fixed; left: {left:.0}px; top: {top:.0}px; z-index: {z_index};"
                );
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            anchor_id,
            popover_width,
            popover_height,
            prefer_above,
            align_right,
        );
    }
    format!(
        "position: fixed; left: 50%; top: 50%; transform: translate(-50%, -50%); z-index: {z_index};"
    )
}

pub fn navigate_in_shell(href: &str) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsValue;
        let Some(window) = web_sys::window() else {
            return false;
        };
        let Some(parent) = window.parent().ok().flatten() else {
            return false;
        };
        if js_sys::Object::is(parent.as_ref(), window.as_ref()) {
            return false;
        }
        let msg = js_sys::Object::new();
        let _ = js_sys::Reflect::set(
            &msg,
            &JsValue::from_str("__freenet_shell__"),
            &JsValue::TRUE,
        );
        let _ = js_sys::Reflect::set(
            &msg,
            &JsValue::from_str("type"),
            &JsValue::from_str("navigate"),
        );
        let _ = js_sys::Reflect::set(
            &msg,
            &JsValue::from_str("href"),
            &JsValue::from_str(href),
        );
        let target_origin = parent_shell_origin();
        parent.post_message(&msg, &target_origin).is_ok()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = href;
        false
    }
}

/// Wrap the current selection of a textarea with markdown markers.
/// Returns the new value so the caller can update its signal.
pub fn markdown_wrap(id: &str, before: &str, after: &str) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        wrap_textarea_selection(id, before, after)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (id, before, after);
        String::new()
    }
}

/// Copy text to clipboard. Works in sandboxed iframes where the Clipboard API is blocked.
pub fn copy_to_clipboard(text: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        js_copy_to_clipboard(text);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = text;
    }
}

pub fn get_current_system_time() -> SystemTime {
    #[cfg(target_arch = "wasm32")]
    {
        // Convert milliseconds since epoch to a Duration
        let millis = get_current_time();
        let duration_since_epoch = Duration::from_millis(millis as u64);
        UNIX_EPOCH + duration_since_epoch
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
    }
}

/// Format a UTC timestamp as a local time string (HH:MM format)
pub fn format_utc_as_local_time(timestamp_ms: i64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        format_time_local(timestamp_ms as f64)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use chrono::{Local, TimeZone, Utc};
        let Some(utc_time) = Utc.timestamp_millis_opt(timestamp_ms).single() else {
            return String::new();
        };
        utc_time.with_timezone(&Local).format("%H:%M").to_string()
    }
}

/// Format a UTC timestamp for the DM conversation list (Telegram style):
/// - Today: `HH:MM`
/// - Within the last 6 days: short weekday (`Sun`, `Sat`, `Wed`, …)
/// - Older: `DD/MM/YYYY`
pub fn format_dm_list_time(timestamp_ms: i64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        format_dm_list_time_local(timestamp_ms as f64)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use chrono::{Local, TimeZone, Utc};
        let Some(utc_time) = Utc.timestamp_millis_opt(timestamp_ms).single() else {
            return String::new();
        };
        let local_dt = utc_time.with_timezone(&Local);
        let today = Local::now().date_naive();
        let diff_days = (today - local_dt.date_naive()).num_days();
        if diff_days <= 0 {
            local_dt.format("%H:%M").to_string()
        } else if diff_days < 7 {
            local_dt.format("%a").to_string()
        } else {
            local_dt.format("%d/%m/%Y").to_string()
        }
    }
}

/// Format a UTC timestamp for DM message bubbles:
/// - Today: `HH:MM`
/// - Within the last 6 days: abbreviated weekday + time (`Mon 22:43`, `Sun 09:15`, …)
/// - Older: `DD/MM/YYYY HH:MM`
pub fn format_dm_message_time(timestamp_ms: i64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        format_dm_message_time_local(timestamp_ms as f64)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use chrono::{Local, TimeZone, Utc};
        let Some(utc_time) = Utc.timestamp_millis_opt(timestamp_ms).single() else {
            return String::new();
        };
        let local_dt = utc_time.with_timezone(&Local);
        let today = Local::now().date_naive();
        let diff_days = (today - local_dt.date_naive()).num_days();
        if diff_days <= 0 {
            local_dt.format("%H:%M").to_string()
        } else if diff_days < 7 {
            local_dt.format("%a %H:%M").to_string()
        } else {
            local_dt.format("%d/%m/%Y %H:%M").to_string()
        }
    }
}

/// Format a UTC timestamp as a full local datetime string for tooltips
pub fn format_utc_as_full_datetime(timestamp_ms: i64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        format_full_datetime_local(timestamp_ms as f64)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use chrono::{Local, TimeZone, Utc};
        let Some(utc_time) = Utc.timestamp_millis_opt(timestamp_ms).single() else {
            return String::new();
        };
        utc_time
            .with_timezone(&Local)
            .format("%a, %b %d, %Y %H:%M:%S")
            .to_string()
    }
}

#[cfg(target_arch = "wasm32")]
struct WasmSleepFuture {
    rx: futures::channel::oneshot::Receiver<()>,
    timeout_id: Option<i32>,
    _cb: Option<wasm_bindgen::closure::Closure<dyn FnMut()>>,
}

#[cfg(target_arch = "wasm32")]
impl std::future::Future for WasmSleepFuture {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        match std::pin::Pin::new(&mut self.rx).poll(cx) {
            std::task::Poll::Ready(_) => {
                self.timeout_id = None;
                self._cb = None;
                std::task::Poll::Ready(())
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

#[cfg(target_arch = "wasm32")]
impl Drop for WasmSleepFuture {
    fn drop(&mut self) {
        if let Some(id) = self.timeout_id.take() {
            if let Some(window) = web_sys::window() {
                window.clear_timeout_with_handle(id);
            }
        }
        self._cb = None;
    }
}

/// A WASM-compatible sleep function that works in both browser and native environments.
/// Dropping the returned future early cancels the underlying `setTimeout` handle.
pub async fn sleep(duration: Duration) {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        let (tx, rx) = futures::channel::oneshot::channel();
        let mut tx_opt = Some(tx);
        let cb = Closure::wrap(Box::new(move || {
            if let Some(tx) = tx_opt.take() {
                let _ = tx.send(());
            }
        }) as Box<dyn FnMut()>);
        let millis = duration.as_millis().min(i32::MAX as u128) as i32;
        let timeout_id = web_sys::window().and_then(|window| {
            window
                .set_timeout_with_callback_and_timeout_and_arguments_0(
                    cb.as_ref().unchecked_ref(),
                    millis,
                )
                .ok()
        });
        if timeout_id.is_none() {
            return;
        }
        WasmSleepFuture {
            rx,
            timeout_id,
            _cb: Some(cb),
        }
        .await;
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        // Use futures_timer for non-WASM environments to maintain compatibility
        let _ = futures_timer::Delay::new(duration).await;
    }
}

#[cfg(feature = "example-data")]
mod name_gen;
#[cfg(feature = "example-data")]
pub use name_gen::random_full_name;

use crate::constants::{contract_key_for, WasmAsset};
use fora_core::board_state::ChatBoardParametersV1;

pub fn to_cbor_vec<T: serde::Serialize>(value: &T) -> Vec<u8> {
    fora_core::util::encode_cbor(value).expect("CBOR serialization should not fail")
}

pub fn try_from_cbor_slice<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, String> {
    fora_core::util::decode_cbor(data).map_err(|e| format!("CBOR decode error: {e}"))
}

pub fn owner_vk_to_contract_key(owner_vk: &KeySetId) -> ContractKey {
    let params = ChatBoardParametersV1 { owner: *owner_vk };
    let params_bytes = to_cbor_vec(&params);
    let parameters = Parameters::from(params_bytes);
    // Use the full ContractKey constructor that includes the code hash
    contract_key_for(WasmAsset::BoardContract, parameters)
}

/// Defer a closure's execution via setTimeout(0), breaking out of the current WASM call stack.
///
/// IMPORTANT: Signal mutations (BOARDS.with_mut(), BOARDS.write(), CURRENT_BOARD.write(), etc.)
/// must always be wrapped in defer() when called from spawn_local tasks or synchronous event
/// handlers (onclick, etc.). This defers execution to a clean context where no Dioxus RefCell
/// borrows are active, preventing "RefCell already borrowed" panics in dioxus-core diff/node.rs.
///
/// IMPORTANT: The deferred closure runs with the Dioxus runtime pushed via
/// `runtime.in_scope(ScopeId::ROOT, f)`, so GlobalSignal access (which calls
/// `Runtime::current()`) won't panic. The runtime is captured from `CAPTURED_RUNTIME`
/// which must be initialized at app startup via `capture_runtime()`.
///
/// # Example
/// ```ignore
/// onclick: move |_| {
///     crate::util::defer(move || {
///         BOARDS.write().map.remove(&key);
///     });
/// };
/// ```
#[cfg(target_arch = "wasm32")]
pub fn defer<F>(f: F)
where
    F: FnOnce() + 'static,
{
    use wasm_bindgen::prelude::*;
    let runtime = CAPTURED_RUNTIME.with(|rt| rt.borrow().clone());
    let cb = Closure::once_into_js(move || {
        if let Some(rt) = runtime {
            // Push the Dioxus runtime AND a root scope so both Runtime::current()
            // and current_scope_id() work from setTimeout callbacks
            rt.in_scope(dioxus::dioxus_core::ScopeId::ROOT, f);
        } else {
            // No captured runtime — run without guard (may panic on signal access)
            f();
        }
    });
    if let Some(window) = web_sys::window() {
        let _ = window.set_timeout_with_callback(&cb.into());
    }
}

/// Non-WASM fallback: just run the closure directly
#[cfg(not(target_arch = "wasm32"))]
pub fn defer<F>(f: F)
where
    F: FnOnce() + 'static,
{
    f();
}

// Thread-local storage for the captured Dioxus runtime.
// In WASM (single-threaded), this is effectively a global.
thread_local! {
    static CAPTURED_RUNTIME: std::cell::RefCell<Option<std::rc::Rc<dioxus::dioxus_core::Runtime>>> =
        const { std::cell::RefCell::new(None) };
}

/// Capture the current Dioxus runtime for use in `defer()` and `safe_spawn_local()`.
///
/// Must be called once from inside a Dioxus component or effect (where the runtime
/// is on the stack). After this, `defer()` callbacks will push the runtime via
/// `RuntimeGuard` so that `GlobalSignal` access works from `setTimeout` callbacks.
pub fn capture_runtime() {
    let rt = dioxus::dioxus_core::Runtime::current();
    CAPTURED_RUNTIME.with(|cell| {
        *cell.borrow_mut() = Some(rt);
    });
}

/// Run `f` inside the captured Dioxus `Runtime` (and `ScopeId::ROOT`) if no
/// Dioxus runtime is currently active on the call stack (for example inside
/// `safe_spawn_local`, `setTimeout`, or post-`.await` tasks).
pub fn with_runtime<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(target_arch = "wasm32")]
    {
        if dioxus::dioxus_core::Runtime::try_current().is_some() {
            return f();
        }
        let runtime = CAPTURED_RUNTIME.with(|rt| rt.borrow().clone());
        if let Some(rt) = runtime {
            return rt.in_scope(dioxus::dioxus_core::ScopeId::ROOT, f);
        }
    }
    f()
}

#[cfg(target_arch = "wasm32")]
struct RuntimeFuture<F> {
    inner: std::pin::Pin<Box<F>>,
}

#[cfg(target_arch = "wasm32")]
impl<F: std::future::Future<Output = ()>> std::future::Future for RuntimeFuture<F> {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        with_runtime(|| self.inner.as_mut().poll(cx))
    }
}

/// Spawn a future via setTimeout(0), breaking out of the current WASM call stack.
///
/// IMPORTANT: spawn_local runs within wasm-bindgen-futures' task scheduler,
/// which may hold a RefCell borrow when polling tasks. If the future reads/writes
/// signals that are currently borrowed, this causes a RefCell re-entrant panic
/// (especially on Firefox mobile).
///
/// This helper uses setTimeout(0) to schedule the spawn in a completely clean
/// execution context and polls the future inside `with_runtime(...)` so
/// `GlobalSignal` access works reliably across every `.await` resumption point.
#[cfg(target_arch = "wasm32")]
pub fn safe_spawn_local<F>(f: F)
where
    F: std::future::Future<Output = ()> + 'static,
{
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::spawn_local;

    let wrapped = RuntimeFuture { inner: Box::pin(f) };
    let cb = Closure::once_into_js(move || {
        spawn_local(wrapped);
    });
    if let Some(window) = web_sys::window() {
        let _ = window.set_timeout_with_callback(&cb.into());
    }
}

/// Non-WASM fallback: just run the future with spawn_local directly
#[cfg(not(target_arch = "wasm32"))]
pub fn safe_spawn_local<F>(_f: F)
where
    F: std::future::Future<Output = ()> + 'static,
{
    // In non-WASM we don't have a task scheduler, so this is a no-op
    // (Could use tokio::spawn in a real server context)
}

/// Format a member ID as `first4...last4` (e.g. `ab12...9f0e`) for compact display.
pub fn format_short_member_id(id: &str) -> String {
    let chars: Vec<char> = id.chars().collect();
    if chars.len() <= 11 {
        return id.to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}...{suffix}")
}

pub type InvitedMemberSummary = (MemberId, String, bool, bool);
pub type InviteProvenanceSummary = (Option<String>, Vec<InvitedMemberSummary>);

/// Invite provenance and accountability summary for one member on a board:
/// - `how_joined`: human-readable description of who invited them (personal invite or invite link + creator)
/// - `invited_members`: `(member_id, nickname, is_banned, is_suspended)` for members they personally invited
///   or who joined using an invite link they created.
pub fn invite_provenance_summary(
    board: &crate::board_data::BoardData,
    target: MemberId,
) -> InviteProvenanceSummary {
    let params = fora_core::board_state::ChatBoardParametersV1 {
        owner: board.owner_vk,
    };
    let founding_owner = MemberId::from(&board.owner_vk);
    let current_owner = board.current_owner_id();
    let display_name = |id: MemberId| -> String {
        if id == founding_owner {
            if let Some(nick) = board.display_nickname(id) {
                return nick;
            }
            return "Forum Owner".to_string();
        }
        board
            .display_nickname(id)
            .unwrap_or_else(|| format_short_member_id(&id.to_string()))
    };

    let member_entry = board
        .board_state
        .members
        .members
        .iter()
        .find(|m| m.member.id() == target);

    let how_joined = if target == founding_owner || target == current_owner {
        None
    } else if let Some(m) = member_entry {
        if let Some(proof) = m.member.join_proof.as_ref() {
            if let Some(token) = board
                .board_state
                .invites
                .tokens
                .iter()
                .find(|t| t.token.id == proof.token_id)
            {
                let creator = display_name(token.signer_id(&params));
                let label = token.token.label.trim();
                if label.is_empty() {
                    Some(format!("Joined via invite link (created by {creator})"))
                } else {
                    Some(format!(
                        "Joined via invite link \"{label}\" (created by {creator})"
                    ))
                }
            } else {
                Some("Joined via invite link".to_string())
            }
        } else if m.member.invited_by != target {
            Some(format!(
                "Invited by {} (personal invite)",
                display_name(m.member.invited_by)
            ))
        } else {
            None
        }
    } else {
        None
    };

    let banned_ids: std::collections::HashSet<MemberId> = board
        .board_state
        .bans
        .0
        .iter()
        .map(|b| b.ban.banned_user)
        .collect();
    let now_ms = chrono::Utc::now().timestamp_millis();

    let token_signers: std::collections::HashMap<fora_core::board_state::invites::TokenId, MemberId> =
        board
            .board_state
            .invites
            .tokens
            .iter()
            .map(|t| (t.token.id, t.signer_id(&params)))
            .collect();

    let mut invited_members = Vec::new();
    for m in board.board_state.members.members.iter() {
        let mid = m.member.id();
        if mid == target {
            continue;
        }
        let via_personal = m.member.join_proof.is_none() && m.member.invited_by == target;
        let via_link = m
            .member
            .join_proof
            .as_ref()
            .and_then(|p| token_signers.get(&p.token_id))
            .is_some_and(|signer| *signer == target);
        if via_personal || via_link {
            let is_banned = banned_ids.contains(&mid);
            let is_suspended = board
                .board_state
                .suspensions
                .active_until(mid, now_ms)
                .is_some();
            invited_members.push((mid, display_name(mid), is_banned, is_suspended));
        }
    }

    (how_joined, invited_members)
}

/// Generate a consistent HSL color string from a MemberId.
/// Uses the hash value to determine hue, with fixed saturation and lightness
/// for good visibility on dark backgrounds.
pub fn member_id_to_color(member_id: &MemberId) -> String {
    // Use the first bytes of the BLAKE3 id to generate a hue (0-360).
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&member_id.as_bytes()[..8]);
    let hue = (u64::from_le_bytes(raw) % 360) as u16;
    // Use moderate saturation and lightness for visibility
    format!("hsl({}, 65%, 55%)", hue)
}

#[cfg(test)]
mod share_url_tests {
    use super::*;

    #[test]
    fn freenet_open_url_uses_single_hash_and_route_query() {
        let url = freenet_open_url("/invite/abc123");
        assert!(url.starts_with("https://freenet.org/open/#"));
        assert!(url.ends_with("/?route=/invite/abc123"));
        assert_eq!(url.matches('#').count(), 1);
    }

    #[test]
    fn custom_domain_host_detection_and_external_origin() {
        assert!(!is_custom_domain_host("127.0.0.1:7509"));
        assert!(!is_custom_domain_host("localhost:7509"));
        assert!(!is_custom_domain_host("[::1]:7509"));
        assert!(!is_custom_domain_host("web.freenet.org"));
        assert!(!is_custom_domain_host("try.freenet.org"));
        assert!(is_custom_domain_host("fora.example.org"));
        assert!(is_custom_domain_host("www.fora.example.org:443"));
        assert!(!is_remote_gateway_host("127.0.0.1:7509"));
        assert!(!is_remote_gateway_host("localhost:7509"));
        assert!(!is_remote_gateway_host("[::1]:7509"));
        assert!(!is_remote_gateway_host("192.168.1.42:7509"));
        assert!(!is_remote_gateway_host("10.0.0.5:7509"));
        assert!(!is_remote_gateway_host("172.16.4.8:7509"));
        assert!(!is_remote_gateway_host("100.88.12.3:7509"));
        assert!(!is_remote_gateway_host("mybox.ts.net:7509"));
        assert!(!is_remote_gateway_host("freenet.local:7509"));
        assert!(is_remote_gateway_host("web.freenet.org"));
        assert!(is_remote_gateway_host("try.freenet.org"));
        assert!(is_remote_gateway_host("fora.example.org"));
        assert!(is_remote_gateway_host("fdroid.org"));
        assert!(!is_remote_gateway_host("[fd00::1]:7509"));

        assert_eq!(
            external_app_origin_for_host("http:", "127.0.0.1:7509"),
            "http://127.0.0.1:7509"
        );
        assert_eq!(
            external_app_origin_for_host("https:", "web.freenet.org"),
            "https://web.freenet.org"
        );
        assert_eq!(
            external_app_origin_for_host("https:", "fora.example.org"),
            "https://web.freenet.org"
        );
    }

    #[test]
    fn detects_kek_degraded_errors() {
        assert!(is_kek_degraded_error("SecretStoreError::KekMismatch"));
        assert!(is_kek_degraded_error("delegate write refused: KEK mismatch"));
        assert!(is_kek_degraded_error("node secrets KEK degraded mode"));
        assert!(!is_kek_degraded_error("delegate request timed out"));
    }

    #[test]
    fn extract_route_from_search_decodes_sandbox_query() {
        assert_eq!(
            extract_route_from_search("?__sandbox=1&route=/invite/Gx9TiF"),
            Some("/invite/Gx9TiF".to_string())
        );
        assert_eq!(
            extract_route_from_search("?__sandbox=1&route=%2Fjoin%2Ftok123&x=1"),
            Some("/join/tok123".to_string())
        );
        assert_eq!(extract_route_from_search("?__sandbox=1"), None);
        assert_eq!(extract_route_from_search("?route=evil"), None);
    }

    #[test]
    fn build_reload_urls_preserves_sandbox_when_framed_on_contract_path() {
        let (shell, fallback) = build_reload_urls(
            "/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/",
            "#/forum/abc",
            1700000000,
            true,
        );
        assert_eq!(
            shell,
            "/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/?_reload=1700000000#/forum/abc"
        );
        assert_eq!(
            fallback,
            "/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/?__sandbox=1&_reload=1700000000#/forum/abc"
        );
    }

    #[test]
    fn build_reload_urls_omits_sandbox_when_top_level_or_non_contract() {
        let (shell, fallback) = build_reload_urls(
            "/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/",
            "/join/tok",
            42,
            false,
        );
        assert_eq!(
            shell,
            "/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/?_reload=42#/join/tok"
        );
        assert_eq!(fallback, shell);

        let (dev_shell, dev_fallback) = build_reload_urls("/", "", 99, true);
        assert_eq!(dev_shell, "/?_reload=99");
        assert_eq!(dev_fallback, "/?_reload=99");
    }

    #[test]
    fn anchored_popover_flips_below_when_near_top_and_clamps_horizontally() {
        // Button near top-right of a 360x640 mobile viewport: should flip below and clamp left.
        let (left, top) = compute_anchored_popover_coords(
            (300.0, 90.0, 118.0),
            (360.0, 640.0),
            (164.0, 168.0),
            true,
        );
        assert_eq!(left, 360.0 - 164.0 - 8.0);
        assert_eq!(top, 118.0 + 6.0);

        // Button near bottom of viewport: should open above.
        let (left2, top2) = compute_anchored_popover_coords(
            (40.0, 560.0, 588.0),
            (360.0, 640.0),
            (164.0, 168.0),
            true,
        );
        assert_eq!(left2, 40.0);
        assert_eq!(top2, 560.0 - 168.0 - 6.0);
    }

    #[test]
    fn format_dm_message_time_varies_by_age() {
        use chrono::{Duration, Local};

        let now = Local::now();
        let today = format_dm_message_time(now.timestamp_millis());
        assert_eq!(today.len(), 5, "same-day timestamp should be HH:MM, got {today}");
        assert_eq!(&today[2..3], ":");

        let three_days_ago = now - Duration::days(3);
        let same_week = format_dm_message_time(three_days_ago.timestamp_millis());
        assert_eq!(
            same_week,
            three_days_ago.format("%a %H:%M").to_string(),
            "within 6 days should show abbreviated weekday + HH:MM"
        );

        let ten_days_ago = now - Duration::days(10);
        let older = format_dm_message_time(ten_days_ago.timestamp_millis());
        assert_eq!(
            older,
            ten_days_ago.format("%d/%m/%Y %H:%M").to_string(),
            "7+ days ago should show DD/MM/YYYY HH:MM"
        );
    }

    #[test]
    fn extract_site_contract_id_supports_v1_and_v2() {
        assert_eq!(
            extract_site_contract_id_from_path("/v1/contract/web/AbCd1234/"),
            Some("AbCd1234".to_string())
        );
        assert_eq!(
            extract_site_contract_id_from_path("https://web.freenet.org/v2/contract/web/XyZ987/#/forum/1"),
            Some("XyZ987".to_string())
        );
        assert_eq!(extract_site_contract_id_from_path("/"), None);
    }

    #[test]
    fn format_utc_helpers_do_not_panic_on_out_of_range_millis() {
        assert_eq!(format_utc_as_local_time(i64::MAX), "");
        assert_eq!(format_utc_as_full_datetime(i64::MIN), "");
    }
}
