//! Normalization and node-aware resolution for owner-configured board links
//! (`chat_url` and `website_url`).
//!
//! Freenet app links (such as a River chat room) are normalized and stored in
//! canonical portable form:
//!
//! `freenet:<contract_id>[/<path_and_query>]`
//!
//! When rendered inside Fora, `freenet:...` links resolve directly against the
//! current Freenet node origin (`{origin}/v1/contract/web/<contract_id>/...`),
//! skipping `freenet.org` completely on both local nodes and `web.freenet.org`.

use fora_core::board_state::configuration::Configuration;

/// Maximum length for normalized board link URLs (matches contract validation).
const MAX_URL_LEN: usize = Configuration::MAX_CHAT_URL_LEN;

/// Canonical Freenet link to the official Fora community chat room on River.
pub const FORA_PROJECT_CHAT_URL: &str =
    "freenet:raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?room=D7CBEs6oDj44ZYbiR1SW7XEoVsNkuz1CNpoVyu4Dn1SE";

/// Resolve the official Fora community chat link adaptively against the active
/// Freenet node or gateway (local node, LAN/self-hosted gateway, or `web.freenet.org`).
pub fn fora_project_chat_href() -> String {
    resolve_board_link_href(FORA_PROJECT_CHAT_URL).unwrap_or_else(|| {
        "https://freenet.org/open#raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?room=D7CBEs6oDj44ZYbiR1SW7XEoVsNkuz1CNpoVyu4Dn1SE"
            .to_string()
    })
}

fn has_forbidden_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn is_valid_contract_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    matches!(bs58::decode(id).into_vec(), Ok(bytes) if bytes.len() == 32)
}

fn extract_freenet_target(raw: &str) -> Option<&str> {
    if let Some(rest) = raw.strip_prefix("freenet://") {
        return Some(rest);
    }
    if let Some(rest) = raw.strip_prefix("freenet:") {
        return Some(rest);
    }
    if let Some(rest) = raw
        .strip_prefix("https://freenet.org/open/#")
        .or_else(|| raw.strip_prefix("https://freenet.org/open#"))
    {
        return Some(rest);
    }
    if let Some(rest) = raw
        .strip_prefix("https://web.freenet.org/v1/contract/web/")
        .or_else(|| raw.strip_prefix("https://web.freenet.org/v2/contract/web/"))
    {
        return Some(rest);
    }
    if let Some(after_scheme) = raw.strip_prefix("http://") {
        let (host_port, path) = after_scheme.split_once('/')?;
        let host = host_port.split(':').next().unwrap_or("");
        if host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") {
            if let Some(rest) = path
                .strip_prefix("v1/contract/web/")
                .or_else(|| path.strip_prefix("v2/contract/web/"))
            {
                return Some(rest);
            }
        }
    }
    None
}

fn looks_like_freenet_input(raw: &str) -> bool {
    raw.starts_with("freenet:")
        || raw.starts_with("https://freenet.org/open")
        || raw.starts_with("https://web.freenet.org/")
        || raw.starts_with("http://127.0.0.1")
        || raw.starts_with("http://localhost")
}

/// Parse and normalize a Freenet app/chat link into canonical `freenet:<id>[/<rest>]` form.
///
/// Accepts:
/// - `https://freenet.org/open#<contract_id>/...` (or `/open/#...`)
/// - `https://web.freenet.org/v1/contract/web/<contract_id>/...`
/// - `http://127.0.0.1[:port]/v1/contract/web/<contract_id>/...` (or `localhost`)
/// - `freenet:<contract_id>/...`
pub fn normalize_freenet_chat_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a Freenet chat link (e.g. https://freenet.org/open#... or freenet:...).");
    }
    if has_forbidden_chars(trimmed) {
        return Err("Link must not contain spaces or control characters.");
    }
    let Some(target) = extract_freenet_target(trimmed) else {
        return Err(
            "Only Freenet links are allowed (freenet.org/open#..., web.freenet.org/v1/contract/web/..., or freenet:...).",
        );
    };
    let target = target.trim_start_matches('/');
    let split_idx = target.find(['/', '?', '#']).unwrap_or(target.len());
    let (contract_id, rest) = target.split_at(split_idx);
    if !is_valid_contract_id(contract_id) {
        return Err("Invalid Freenet contract ID in link.");
    }
    if rest.contains('\\') || rest.split('/').any(|seg| seg == "..") {
        return Err("Invalid path in Freenet link.");
    }
    let normalized = if rest.is_empty() {
        format!("freenet:{contract_id}")
    } else if rest.starts_with('/') {
        format!("freenet:{contract_id}{rest}")
    } else {
        format!("freenet:{contract_id}/{rest}")
    };
    if normalized.len() > MAX_URL_LEN {
        return Err("Link is too long (max 512 bytes).");
    }
    Ok(normalized)
}

/// Parse and normalize an official forum website URL.
///
/// Accepts both Freenet links (normalized to `freenet:<id>/...`) and standard
/// `https://...` website URLs.
pub fn normalize_website_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter an https:// URL or a Freenet link.");
    }
    if has_forbidden_chars(trimmed) {
        return Err("Website URL must not contain spaces or control characters.");
    }
    if looks_like_freenet_input(trimmed) {
        return normalize_freenet_chat_url(trimmed);
    }
    let Some(after_https) = trimmed.strip_prefix("https://") else {
        return Err("Website URL must start with https:// or be a Freenet link.");
    };
    let authority_end = after_https.find(['/', '?', '#']).unwrap_or(after_https.len());
    let authority = &after_https[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err("Enter a valid https:// website domain.");
    }
    let host = authority.split(':').next().unwrap_or("");
    if host.is_empty()
        || !host.contains('.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return Err("Enter a valid https:// website domain.");
    }
    if trimmed.len() > Configuration::MAX_WEBSITE_URL_LEN {
        return Err("Website URL is too long (max 512 bytes).");
    }
    Ok(trimmed.to_string())
}

/// Resolve a stored `chat_url` or `website_url` into a clickable browser `href`
/// using the provided Freenet node origin for `freenet:...` targets.
pub fn resolve_board_link_href_with_origin(stored: &str, freenet_origin: &str) -> Option<String> {
    let trimmed = stored.trim();
    if trimmed.is_empty() || has_forbidden_chars(trimmed) {
        return None;
    }
    if let Ok(canonical) = normalize_freenet_chat_url(trimmed) {
        let target = canonical.strip_prefix("freenet:")?;
        let split_idx = target.find(['/', '?', '#']).unwrap_or(target.len());
        let (contract_id, rest) = target.split_at(split_idx);
        let suffix = if rest.is_empty() {
            "/"
        } else if rest.starts_with('/') {
            rest
        } else {
            return Some(format!(
                "{}/v1/contract/web/{contract_id}/{rest}",
                freenet_origin.trim_end_matches('/')
            ));
        };
        return Some(format!(
            "{}/v1/contract/web/{contract_id}{suffix}",
            freenet_origin.trim_end_matches('/')
        ));
    }
    if trimmed.starts_with("https://") {
        return normalize_website_url(trimmed).ok();
    }
    None
}

/// Resolve a stored `chat_url` or `website_url` into a clickable browser `href`,
/// routing `freenet:...` directly through the current Freenet node (skipping
/// `freenet.org` completely).
pub fn resolve_board_link_href(stored: &str) -> Option<String> {
    let origin = current_freenet_origin();
    resolve_board_link_href_with_origin(stored, &origin)
}

/// Choose the Freenet node origin for cross-app links (`freenet:...`) from the
/// active browser location.
///
/// Whenever the current origin is serving `/v1/contract/web/...` (or `/v2/...`),
/// stay on that exact node or gateway — preserving local nodes, LAN/Tailscale
/// nodes (e.g. `192.168.x.x:7509`), `web.freenet.org`, and self-hosted gateways.
/// Single-app custom domains fall back to `external_app_origin_for_host`.
pub fn freenet_origin_for_location(protocol: &str, host: &str, pathname: &str) -> String {
    if !host.is_empty()
        && (pathname.starts_with("/v1/contract/web/")
            || pathname.starts_with("/v2/contract/web/"))
    {
        return format!("{protocol}//{host}");
    }
    crate::util::external_app_origin_for_host(protocol, host)
}

fn current_freenet_origin() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            let scheme = window
                .location()
                .protocol()
                .unwrap_or_else(|_| "http:".to_string());
            let host = window
                .location()
                .host()
                .unwrap_or_else(|_| "127.0.0.1:7509".to_string());
            let pathname = window.location().pathname().unwrap_or_default();
            return freenet_origin_for_location(&scheme, &host, &pathname);
        }
    }
    "http://127.0.0.1:7509".to_string()
}

/// Short, clean display label for a stored website URL (e.g. `freefora.org` or
/// `freenet:raAqMh…7RLv`).
pub fn format_website_label(stored: &str) -> String {
    let trimmed = stored.trim();
    if let Some(rest) = trimmed.strip_prefix("freenet:") {
        let id = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        if id.len() > 12 {
            let prefix: String = id.chars().take(6).collect();
            let suffix: String = id.chars().rev().take(4).collect::<String>().chars().rev().collect();
            return format!("freenet:{prefix}…{suffix}");
        }
        return format!("freenet:{id}");
    }
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let stripped = stripped.strip_prefix("www.").unwrap_or(stripped);
    let cleaned = stripped.trim_end_matches('/');
    if cleaned.chars().count() > 36 {
        let short: String = cleaned.chars().take(35).collect();
        format!("{short}…")
    } else {
        cleaned.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RIVER_ID: &str = "raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv";
    const RIVER_ROOM: &str = "D7CBEs6oDj44ZYbiR1SW7XEoVsNkuz1CNpoVyu4Dn1SE";

    #[test]
    fn normalizes_all_freenet_chat_link_variants() {
        let expected = format!("freenet:{RIVER_ID}/?room={RIVER_ROOM}");
        let inputs = [
            format!("https://freenet.org/open#{RIVER_ID}/?room={RIVER_ROOM}"),
            format!("https://freenet.org/open/#{RIVER_ID}/?room={RIVER_ROOM}"),
            format!("https://web.freenet.org/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}"),
            format!("http://127.0.0.1:7509/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}"),
            format!("http://localhost:8080/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}"),
            format!("freenet:{RIVER_ID}/?room={RIVER_ROOM}"),
            format!("freenet://{RIVER_ID}/?room={RIVER_ROOM}"),
        ];
        for input in inputs {
            assert_eq!(
                normalize_freenet_chat_url(&input).unwrap(),
                expected,
                "failed for input: {input}"
            );
        }
    }

    #[test]
    fn rejects_non_freenet_and_unsafe_chat_urls() {
        assert!(normalize_freenet_chat_url("https://discord.gg/abc").is_err());
        assert!(normalize_freenet_chat_url("javascript:alert(1)").is_err());
        assert!(normalize_freenet_chat_url("freenet:not-a-valid-key").is_err());
        assert!(normalize_freenet_chat_url(&format!("freenet:{RIVER_ID}/../secret")).is_err());
    }

    #[test]
    fn normalizes_website_urls_both_https_and_freenet() {
        assert_eq!(
            normalize_website_url("https://freefora.org").unwrap(),
            "https://freefora.org"
        );
        assert_eq!(
            normalize_website_url(&format!("https://freenet.org/open#{RIVER_ID}/")).unwrap(),
            format!("freenet:{RIVER_ID}/")
        );
        assert!(normalize_website_url("http://example.com").is_err());
        assert!(normalize_website_url("javascript:alert(1)").is_err());
        assert!(normalize_website_url("https://user:pass@example.com").is_err());
    }

    #[test]
    fn resolves_freenet_links_directly_against_active_node_origin() {
        let canonical = format!("freenet:{RIVER_ID}/?room={RIVER_ROOM}");
        assert_eq!(
            resolve_board_link_href_with_origin(&canonical, "http://127.0.0.1:7509").unwrap(),
            format!("http://127.0.0.1:7509/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}")
        );
        assert_eq!(
            resolve_board_link_href_with_origin(&canonical, "https://web.freenet.org").unwrap(),
            format!("https://web.freenet.org/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}")
        );
        assert_eq!(
            resolve_board_link_href_with_origin("https://freefora.org", "http://127.0.0.1:7509")
                .unwrap(),
            "https://freefora.org"
        );
    }

    #[test]
    fn formats_website_labels_cleanly() {
        assert_eq!(format_website_label("https://freefora.org/"), "freefora.org");
        assert_eq!(
            format_website_label("https://www.freefora.org/cli"),
            "freefora.org/cli"
        );
        assert_eq!(
            format_website_label(&format!("freenet:{RIVER_ID}/?room={RIVER_ROOM}")),
            "freenet:raAqMh…7RLv"
        );
    }

    #[test]
    fn freenet_origin_stays_on_lan_and_self_hosted_gateways() {
        assert_eq!(
            freenet_origin_for_location("http:", "127.0.0.1:7509", "/v1/contract/web/BvbQ/"),
            "http://127.0.0.1:7509"
        );
        assert_eq!(
            freenet_origin_for_location("http:", "192.168.1.42:7509", "/v1/contract/web/BvbQ/"),
            "http://192.168.1.42:7509"
        );
        assert_eq!(
            freenet_origin_for_location("https:", "gw.example.org", "/v1/contract/web/BvbQ/"),
            "https://gw.example.org"
        );
        assert_eq!(
            freenet_origin_for_location("https:", "web.freenet.org", "/v1/contract/web/BvbQ/"),
            "https://web.freenet.org"
        );
        assert_eq!(
            freenet_origin_for_location("https:", "fora.example.org", "/"),
            "https://web.freenet.org"
        );
    }

    #[test]
    fn fora_project_chat_resolves_adaptively() {
        assert_eq!(
            resolve_board_link_href_with_origin(FORA_PROJECT_CHAT_URL, "http://127.0.0.1:7509")
                .unwrap(),
            format!("http://127.0.0.1:7509/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}")
        );
        assert_eq!(
            resolve_board_link_href_with_origin(FORA_PROJECT_CHAT_URL, "http://192.168.1.42:7509")
                .unwrap(),
            format!("http://192.168.1.42:7509/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}")
        );
        assert_eq!(
            resolve_board_link_href_with_origin(FORA_PROJECT_CHAT_URL, "https://web.freenet.org")
                .unwrap(),
            format!("https://web.freenet.org/v1/contract/web/{RIVER_ID}/?room={RIVER_ROOM}")
        );
    }
}
