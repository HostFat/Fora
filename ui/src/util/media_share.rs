//! Standalone immutable Freenet media page builder, publisher, and private share history.
//!
//! Publishes a single image, animated GIF, or short video as an independent,
//! immutable Freenet web-container (`index.html` + `i.<ext>`) using a fresh
//! ephemeral Ed25519 burn-key and the existing `web.contract.wasm` (zero new
//! Freenet contracts required).
//!
//! Privacy boundary:
//! - Direct uploads, `Unlisted` imageboards, and `Private` E2E forums NEVER
//!   include a back-link, board name, board ID, or any private metadata inside
//!   the published standalone page.
//! - Share history (`MEDIA_SHARES`) is strictly private to the user, persisted
//!   in `chat_delegate` (`media_shares_v1`) and synced E2E-encrypted inside the
//!   user's Personal Vault (`VaultPayloadV1.media_shares`).

#[cfg(test)]
use crate::util::site_mirror::assemble_single_block_tar_xz;
use crate::util::site_mirror::escape_html_text;
use dioxus::prelude::*;
use freenet_stdlib::client_api::ContractResponse;
use freenet_stdlib::prelude::{serde_json, ContractInstanceId, ContractKey, Parameters};
use futures::channel::oneshot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

/// Maximum file size for direct static image uploads on `#/media` (5 MiB).
pub const MAX_DIRECT_IMAGE_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum file size for direct GIF / video uploads on `#/media` (15 MiB).
pub const MAX_DIRECT_ANIMATED_OR_VIDEO_BYTES: u64 = 15 * 1024 * 1024;
/// Maximum file size when publishing a standalone copy of an already-hosted Fora media file (20 MiB).
pub const MAX_RESHARE_MEDIA_BYTES: u64 = 20 * 1024 * 1024;
/// Maximum number of records retained in local share history (oldest evicted first).
pub const MAX_SHARE_HISTORY_RECORDS: usize = 250;

#[cfg(target_arch = "wasm32")]
const LOCAL_STORAGE_KEY: &str = "fora-media-shares-v1";

static MEDIA_SHARES_LOADED: AtomicBool = AtomicBool::new(false);

/// One standalone Freenet media page published by this user.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMediaShareRecord {
    pub contract_id: String,
    #[serde(default)]
    pub sha256_hex: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub mime: String,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub nsfw: bool,
    #[serde(default)]
    pub created_at_ms: i64,
    /// Optional compact WebP thumbnail (base64, <= ~16 KiB) kept device-local
    /// so `#/media` renders crisp thumbnails immediately without re-fetching.
    /// Omitted from Vault sync to keep Vault payloads compact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumb_webp_b64: Option<String>,
    /// Optional public Fora hash route (e.g. `"/ib/<id>/thread/<tid>"`) ONLY
    /// when shared from a public imageboard or public forum with back-link enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_label: Option<String>,
}

/// Persisted private history store (saved in `chat_delegate` under `media_shares_v1`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMediaSharesStore {
    #[serde(default)]
    pub shares: Vec<LocalMediaShareRecord>,
    /// Removal tombstones (`contract_id -> removed_at_ms`) so removing an entry
    /// from "My Shares" syncs cleanly across devices via Vault.
    #[serde(default)]
    pub removed_contracts: BTreeMap<String, i64>,
}

/// Compact Vault-synced subset of [`LocalMediaSharesStore`] (no local thumbnails).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMediaSharesV1 {
    #[serde(default)]
    pub shares: Vec<LocalMediaShareRecord>,
    #[serde(default)]
    pub removed_contracts: BTreeMap<String, i64>,
}

pub static MEDIA_SHARES: GlobalSignal<LocalMediaSharesStore> = Global::new(load_media_shares_local);

/// Pending standalone share modal request (used when sharing from an Imageboard
/// card/lightbox or from `#/media`, especially when privacy confirmation is needed
/// for an Unlisted imageboard or Private E2E forum).
#[derive(Clone, Debug, PartialEq)]
pub struct PendingStandaloneShare {
    pub sha256_hex: String,
    pub filename: String,
    pub mime: String,
    pub total_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub default_title: String,
    pub default_nsfw: bool,
    pub thumb_webp_b64: Option<String>,
    /// True if sourced from a Private E2E forum or Unlisted imageboard:
    /// requires explicit privacy confirmation and NEVER embeds a back-link.
    pub is_private_or_unlisted: bool,
    /// Human label for the privacy warning (e.g. `"Unlisted imageboard"` or `"Private forum"`).
    pub privacy_source_kind: String,
    /// Public back-link route (ignored when `is_private_or_unlisted == true`).
    pub public_source_route: Option<String>,
    pub public_source_label: Option<String>,
    /// How to fetch raw bytes if not already cached in memory.
    pub payload_source: StandalonePayloadSource,
}

#[derive(Clone, Debug, PartialEq)]
pub enum StandalonePayloadSource {
    /// Already-loaded raw bytes (e.g. from lightbox or cache).
    ReadyBytes(Vec<u8>),
    /// Imageboard Media v2 reference (fetches via `download_media_v2` if not cached).
    ImageboardMediaV2(fora_imageboard_core::MediaRefV2),
    /// Forum `fora-file-contract` attachment (fetches & decrypts via `download_file_attachment`).
    ForumFile {
        board_owner: fora_core::crypto::KeySetId,
        att: fora_file_core::FileAttachmentRefV1,
    },
    /// Legacy Forum `fora-blob` image reference (fetches via `util::images::request_image`).
    ForumImage {
        img: fora_core::board_state::images::ImageRef,
    },
}

pub static PENDING_STANDALONE_SHARE: GlobalSignal<Option<PendingStandaloneShare>> =
    Global::new(|| None);

pub fn open_standalone_share_modal(req: PendingStandaloneShare) {
    *PENDING_STANDALONE_SHARE.write() = Some(req);
}

pub fn close_standalone_share_modal() {
    *PENDING_STANDALONE_SHARE.write() = None;
}

/// Request to publish one media item as an immutable standalone web-container.
#[derive(Clone, Debug)]
pub struct StandalonePublishRequest {
    pub bytes: Vec<u8>,
    pub filename: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub title: String,
    pub nsfw: bool,
    pub thumb_webp_b64: Option<String>,
    /// Optional public Fora hash route (MUST be `None` for direct uploads,
    /// Unlisted imageboards, and Private E2E forums).
    pub public_source_route: Option<String>,
    pub public_source_label: Option<String>,
    /// If true, returns an existing matching share from `MEDIA_SHARES` instead
    /// of publishing a duplicate container.
    pub allow_dedup: bool,
    /// Maximum allowed byte length for this publish path.
    pub max_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct StandalonePublishResult {
    pub record: LocalMediaShareRecord,
    pub local_url: String,
    pub open_url: String,
    pub reused: bool,
}

// ---------------------------------------------------------------------------
// Asset naming, MIME formatting & URL helpers
// ---------------------------------------------------------------------------

/// Safe canonical asset filename inside the standalone web-container (`i.<ext>`).
pub fn standalone_asset_filename(mime: &str, original_filename: &str) -> &'static str {
    let base_mime = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base_mime.as_str() {
        "image/webp" => "i.webp",
        "image/png" => "i.png",
        "image/jpeg" | "image/jpg" => "i.jpg",
        "image/gif" => "i.gif",
        "image/avif" => "i.avif",
        "video/webm" => "i.webm",
        "video/mp4" | "video/x-m4v" => "i.mp4",
        "video/ogg" => "i.ogv",
        "video/quicktime" => "i.mov",
        _ => {
            let lower = original_filename.to_ascii_lowercase();
            if lower.ends_with(".webp") {
                "i.webp"
            } else if lower.ends_with(".png") {
                "i.png"
            } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
                "i.jpg"
            } else if lower.ends_with(".gif") {
                "i.gif"
            } else if lower.ends_with(".avif") {
                "i.avif"
            } else if lower.ends_with(".webm") {
                "i.webm"
            } else if lower.ends_with(".mp4") || lower.ends_with(".m4v") {
                "i.mp4"
            } else if lower.ends_with(".ogv") {
                "i.ogv"
            } else if lower.ends_with(".mov") {
                "i.mov"
            } else {
                "i.bin"
            }
        }
    }
}

pub fn format_badge_for_media(mime: &str, filename: &str) -> &'static str {
    match standalone_asset_filename(mime, filename) {
        "i.webp" => "WEBP",
        "i.png" => "PNG",
        "i.jpg" => "JPEG",
        "i.gif" => "GIF",
        "i.avif" => "AVIF",
        "i.webm" => "WEBM",
        "i.mp4" => "MP4",
        "i.ogv" => "OGV",
        "i.mov" => "MOV",
        _ => "MEDIA",
    }
}

pub fn is_video_mime_or_name(mime: &str, filename: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("video/")
        || matches!(
            standalone_asset_filename(mime, filename),
            "i.webm" | "i.mp4" | "i.ogv" | "i.mov"
        )
}

pub fn format_human_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

pub fn short_contract_id(id: &str) -> String {
    if id.len() <= 18 {
        id.to_string()
    } else {
        format!("{}…{}", &id[..10], &id[id.len() - 6..])
    }
}

pub fn sanitize_download_filename(filename: &str, asset_name: &str) -> String {
    let ext = asset_name.rsplit('.').next().unwrap_or("bin");
    let cleaned: String = filename
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        .take(80)
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        format!("fora-media.{ext}")
    } else if trimmed.contains('.') {
        trimmed.to_string()
    } else {
        format!("{trimmed}.{ext}")
    }
}

/// Extract the currently running Fora UI container ID from `window.location.pathname`
/// (e.g. `"/v1/contract/web/<id>/"` -> `Some("<id>")`) so standalone pages link
/// back to whichever Fora deployment or independent mirror published them.
#[cfg(target_arch = "wasm32")]
pub fn current_fora_container_id() -> Option<String> {
    let pathname = web_sys::window()?.location().pathname().ok()?;
    extract_container_id_from_pathname(&pathname)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn current_fora_container_id() -> Option<String> {
    None
}

pub fn extract_container_id_from_pathname(pathname: &str) -> Option<String> {
    for prefix in ["/v1/contract/web/", "/v2/contract/web/"] {
        if let Some(pos) = pathname.find(prefix) {
            let rest = &pathname[pos + prefix.len()..];
            let id = rest.split('/').next().unwrap_or("").trim();
            if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Some(id.to_string());
            }
        }
    }
    None
}

/// Local gateway URL for opening a standalone media container in a new tab.
#[cfg(target_arch = "wasm32")]
pub fn standalone_page_local_url(contract_id: &str) -> String {
    format!(
        "{}{contract_id}/",
        crate::util::site_mirror::web_container_url_prefix()
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub fn standalone_page_local_url(contract_id: &str) -> String {
    format!("/v1/contract/web/{contract_id}/")
}

/// Full shareable URL (uses local gateway origin when running on a local/remote
/// HTTP(S) gateway, or `https://freenet.org/open/#<id>/` inside opaque-origin sandboxes).
#[cfg(target_arch = "wasm32")]
pub fn standalone_page_share_url(contract_id: &str) -> String {
    if let Some(win) = web_sys::window() {
        if let Ok(origin) = win.location().origin() {
            if !origin.is_empty() && origin != "null" {
                return format!(
                    "{origin}{}{contract_id}/",
                    crate::util::site_mirror::web_container_url_prefix()
                );
            }
        }
        // Inside Freenet's sandboxed iframe (`origin == "null"`), try `document.referrer`
        // so copied links work immediately on the user's node (or fall back to freenet.org/open).
        if let Some(doc) = win.document() {
            let referrer = doc.referrer();
            if let Some(ref_origin) = extract_http_origin(&referrer) {
                return format!(
                    "{ref_origin}{}{contract_id}/",
                    crate::util::site_mirror::web_container_url_prefix()
                );
            }
        }
    }
    standalone_page_open_url(contract_id)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn standalone_page_share_url(contract_id: &str) -> String {
    standalone_page_open_url(contract_id)
}

pub fn standalone_page_open_url(contract_id: &str) -> String {
    format!("https://freenet.org/open/#{contract_id}/")
}

/// Percent-encode a single UTF-8 query parameter value (`t`, `r`, or `l`).
fn encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Build an optional `?t=...&r=...&l=...` query string for a canonical media page URL.
/// Returns empty string if no title or valid public Fora route is provided.
/// NEVER includes private/unlisted routes (callers must pass `None` for private sources).
pub fn build_context_query(
    title: &str,
    public_source_route: Option<&str>,
    public_source_label: Option<&str>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let clean_title: String = title.trim().chars().take(120).collect();
    if !clean_title.is_empty() {
        parts.push(format!("t={}", encode_query_component(&clean_title)));
    }
    if let Some(raw_route) = public_source_route {
        let r = raw_route.trim().trim_start_matches('#');
        if r.starts_with("/ib/") || r.starts_with("/forum/") {
            parts.push(format!("r={}", encode_query_component(r)));
            if let Some(raw_label) = public_source_label {
                let clean_label: String = raw_label.trim().chars().take(80).collect();
                if !clean_label.is_empty() {
                    parts.push(format!("l={}", encode_query_component(&clean_label)));
                }
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

pub fn standalone_page_local_url_with_context(
    contract_id: &str,
    title: &str,
    public_source_route: Option<&str>,
    public_source_label: Option<&str>,
) -> String {
    let qs = build_context_query(title, public_source_route, public_source_label);
    format!("{}{qs}", standalone_page_local_url(contract_id))
}

pub fn standalone_page_share_url_with_context(
    contract_id: &str,
    title: &str,
    public_source_route: Option<&str>,
    public_source_label: Option<&str>,
) -> String {
    let qs = build_context_query(title, public_source_route, public_source_label);
    format!("{}{qs}", standalone_page_share_url(contract_id))
}

pub fn standalone_page_open_url_with_context(
    contract_id: &str,
    title: &str,
    public_source_route: Option<&str>,
    public_source_label: Option<&str>,
) -> String {
    let qs = build_context_query(title, public_source_route, public_source_label);
    format!("{}{qs}", standalone_page_open_url(contract_id))
}

/// Parse a 64-char hex SHA-256 string into `[u8; 32]`.
pub fn parse_sha256_hex_32(hex: &str) -> Option<[u8; 32]> {
    let h = hex.trim();
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Synchronously derive the canonical content-addressed `ContractKey` for `(sha256, nsfw)`.
pub fn canonical_media_page_key(sha256: [u8; 32], nsfw: bool) -> ContractKey {
    let params = fora_media_page_core::MediaPageParamsV1::new(sha256, nsfw);
    crate::constants::contract_key_for(
        crate::constants::WasmAsset::MediaPageContract,
        Parameters::from(params.to_bytes().to_vec()),
    )
}

/// Synchronously derive the base58 canonical `ContractInstanceId` string for `(sha256, nsfw)`.
pub fn canonical_media_page_contract_id(sha256: [u8; 32], nsfw: bool) -> String {
    canonical_media_page_key(sha256, nsfw).id().to_string()
}

// ---------------------------------------------------------------------------
// Canonical media page contract waiters + session discovery cache
// ---------------------------------------------------------------------------

static PENDING_MEDIA_PAGE_PUTS: LazyLock<
    Mutex<HashMap<ContractInstanceId, oneshot::Sender<Result<(), String>>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

static PENDING_MEDIA_PAGE_GETS: LazyLock<
    Mutex<HashMap<ContractInstanceId, Vec<oneshot::Sender<Result<bool, String>>>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Session-scoped cache of canonical media pages discovered on Freenet (published by any user),
/// keyed by `(sha256, nsfw)` -> `contract_id`.
pub static DISCOVERED_CANONICAL_PAGES: GlobalSignal<HashMap<([u8; 32], bool), String>> =
    Global::new(HashMap::new);

pub fn lookup_discovered_canonical_page(sha256: [u8; 32], nsfw: bool) -> Option<String> {
    DISCOVERED_CANONICAL_PAGES
        .read()
        .get(&(sha256, nsfw))
        .cloned()
}

pub fn lookup_discovered_canonical_page_hex(sha256_hex: &str, nsfw: bool) -> Option<String> {
    let sha = parse_sha256_hex_32(sha256_hex)?;
    lookup_discovered_canonical_page(sha, nsfw)
}

pub fn record_discovered_canonical_page(sha256: [u8; 32], nsfw: bool, contract_id: String) {
    let already = DISCOVERED_CANONICAL_PAGES
        .peek()
        .get(&(sha256, nsfw))
        .is_some_and(|c| c == &contract_id);
    if !already {
        DISCOVERED_CANONICAL_PAGES
            .write()
            .insert((sha256, nsfw), contract_id);
    }
}

/// Route `PutResponse` and `GetResponse` for `fora-media-page-contract` to pending waiters.
pub fn handle_media_page_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::PutResponse { key } => {
            if let Ok(mut map) = PENDING_MEDIA_PAGE_PUTS.lock() {
                if let Some(tx) = map.remove(key.id()) {
                    let _ = tx.send(Ok(()));
                    return true;
                }
            }
        }
        ContractResponse::GetResponse { key, state, .. } => {
            if let Ok(mut map) = PENDING_MEDIA_PAGE_GETS.lock() {
                if let Some(waiters) = map.remove(key.id()) {
                    let found = !state.as_ref().is_empty();
                    for tx in waiters {
                        let _ = tx.send(Ok(found));
                    }
                    return true;
                }
            }
        }
        _ => {}
    }
    false
}

/// Fast-fail pending canonical media page probes when the Freenet node reports
/// `contract not found` so callers don't wait for the 4-second timeout.
pub fn notify_media_page_contract_not_found(contract_id_str: &str) -> bool {
    if let Ok(mut map) = PENDING_MEDIA_PAGE_GETS.lock() {
        let matched = map
            .keys()
            .find(|id| id.to_string() == contract_id_str)
            .copied();
        if let Some(id) = matched {
            if let Some(waiters) = map.remove(&id) {
                for tx in waiters {
                    let _ = tx.send(Ok(false));
                }
                return true;
            }
        }
    }
    false
}

/// Lightweight, non-subscribing `GET` probe checking whether a canonical content-addressed
/// media page for `(sha256, nsfw)` already exists on Freenet (published by any user).
///
/// Privacy rule: callers MUST NEVER invoke this automatically in the background for files
/// whose only known source is a private forum or unlisted imageboard.
#[cfg(target_arch = "wasm32")]
pub async fn probe_canonical_media_page(sha256: [u8; 32], nsfw: bool) -> Option<String> {
    if let Some(cached) = DISCOVERED_CANONICAL_PAGES.peek().get(&(sha256, nsfw)).cloned() {
        return Some(cached);
    }
    if cfg!(feature = "no-sync") {
        return None;
    }
    let key = canonical_media_page_key(sha256, nsfw);
    let instance_id = *key.id();
    let contract_id = instance_id.to_string();

    let (tx, rx) = oneshot::channel();
    let need_send = if let Ok(mut map) = PENDING_MEDIA_PAGE_GETS.lock() {
        let entry = map.entry(instance_id).or_default();
        let first = entry.is_empty();
        entry.push(tx);
        first
    } else {
        return None;
    };

    if need_send {
        let req = freenet_stdlib::client_api::ClientRequest::ContractOp(
            freenet_stdlib::client_api::ContractRequest::Get {
                key: instance_id,
                return_contract_code: false,
                subscribe: false,
                blocking_subscribe: false,
            },
        );
        if crate::components::app::send_client_request(req).await.is_err() {
            if let Ok(mut map) = PENDING_MEDIA_PAGE_GETS.lock() {
                map.remove(&instance_id);
            }
            return None;
        }
    }

    use futures::future::{select, Either};
    let timeout = futures_timer::Delay::new(std::time::Duration::from_secs(4));
    futures::pin_mut!(rx);
    futures::pin_mut!(timeout);
    match select(rx, timeout).await {
        Either::Left((Ok(Ok(true)), _)) => {
            record_discovered_canonical_page(sha256, nsfw, contract_id.clone());
            Some(contract_id)
        }
        _ => {
            if let Ok(mut map) = PENDING_MEDIA_PAGE_GETS.lock() {
                map.remove(&instance_id);
            }
            None
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn probe_canonical_media_page(_sha256: [u8; 32], _nsfw: bool) -> Option<String> {
    None
}

pub fn standalone_asset_local_url(contract_id: &str, mime: &str, filename: &str) -> String {
    let asset = standalone_asset_filename(mime, filename);
    format!("{}{asset}", standalone_page_local_url(contract_id))
}

fn extract_http_origin(url: &str) -> Option<String> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http://", r)
    } else {
        return None;
    };
    let host = rest.split('/').next().unwrap_or("").trim();
    if host.is_empty() {
        return None;
    }
    Some(format!("{scheme}{host}"))
}

// ---------------------------------------------------------------------------
// Standalone HTML page renderer (~3.5 KB self-contained, zero external deps)
// ---------------------------------------------------------------------------

pub struct StandaloneHtmlParams<'a> {
    pub contract_id: &'a str,
    pub asset_name: &'a str,
    pub download_filename: &'a str,
    pub mime: &'a str,
    pub sha256_hex: &'a str,
    pub total_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub title: &'a str,
    pub nsfw: bool,
    /// Currently active Fora UI container ID (for mirror-independent links back to Fora).
    pub fora_container_id: Option<&'a str>,
    /// Public board/thread hash route (e.g. `"/ib/<id>/thread/<tid>"`) — ONLY set
    /// for public sources where the user kept the back-link enabled.
    pub public_source_route: Option<&'a str>,
    pub public_source_label: Option<&'a str>,
}

/// Render the self-contained `index.html` embedded inside the immutable standalone
/// Freenet web-container.
pub fn render_standalone_media_html(p: &StandaloneHtmlParams<'_>) -> String {
    let is_vid = is_video_mime_or_name(p.mime, p.download_filename);
    let badge = format_badge_for_media(p.mime, p.download_filename);
    let size_label = format_human_bytes(p.total_bytes);
    let short_cid = short_contract_id(p.contract_id);
    let short_sha = if p.sha256_hex.len() >= 12 {
        format!("{}…", &p.sha256_hex[..12])
    } else {
        p.sha256_hex.to_string()
    };
    let clean_title = p.title.trim();
    let doc_title = if clean_title.is_empty() {
        format!("Fora Media · {short_cid}")
    } else {
        format!("{clean_title} · Fora")
    };
    let esc_doc_title = escape_html_text(&doc_title);
    let esc_title = escape_html_text(clean_title);
    let esc_cid = escape_html_text(p.contract_id);
    let esc_short_cid = escape_html_text(&short_cid);
    let esc_sha = escape_html_text(p.sha256_hex);
    let esc_short_sha = escape_html_text(&short_sha);
    let esc_dl_name = escape_html_text(p.download_filename);
    let esc_asset = escape_html_text(p.asset_name);

    let initial_dims = if p.width > 0 && p.height > 0 {
        format!("{}×{}", p.width, p.height)
    } else {
        String::new()
    };

    // Build footer link(s) to Fora (mirror-independent when `fora_container_id` is known).
    let fora_base_href = p
        .fora_container_id
        .map(|cid| format!("/v1/contract/web/{cid}/"))
        .unwrap_or_else(|| "https://freefora.org/".to_string());

    let footer_link_html = match (p.public_source_route, p.public_source_label) {
        (Some(route), Some(label)) if !route.trim().is_empty() && !label.trim().is_empty() => {
            let clean_route = route.trim().trim_start_matches('#');
            let href = if p.fora_container_id.is_some() {
                format!("{fora_base_href}#{clean_route}")
            } else {
                fora_base_href.clone()
            };
            let esc_href = escape_html_text(&href);
            let esc_label = escape_html_text(label.trim());
            let esc_home = escape_html_text(&format!("{fora_base_href}#/"));
            format!(
                r#"<div class="fora-links"><a class="brand" href="{esc_href}" target="_top" rel="noopener">Open in Fora · {esc_label}</a><span class="sep">·</span><a class="brand-sub" href="{esc_home}" target="_top" rel="noopener">Fora on Freenet</a></div>"#
            )
        }
        _ => {
            let href = if p.fora_container_id.is_some() {
                format!("{fora_base_href}#/")
            } else {
                fora_base_href.clone()
            };
            let esc_href = escape_html_text(&href);
            format!(
                r#"<div class="fora-links"><a class="brand" href="{esc_href}" target="_top" rel="noopener">Fora — decentralized forums &amp; imageboards on Freenet</a></div>"#
            )
        }
    };

    let title_block_html = if clean_title.is_empty() {
        String::new()
    } else {
        format!(r#"<h1 class="caption">{esc_title}</h1>"#)
    };

    let media_tag_html = if is_vid {
        format!(
            r#"<video id="media-el" class="media vid{nsfw_cls}" src="{esc_asset}" controls playsinline preload="metadata"></video>"#,
            nsfw_cls = if p.nsfw { " blurred" } else { "" }
        )
    } else {
        format!(
            r#"<img id="media-el" class="media img{nsfw_cls}" src="{esc_asset}" alt="{esc_dl_name}" title="Click to toggle 100% zoom">"#,
            nsfw_cls = if p.nsfw { " blurred" } else { "" }
        )
    };

    let nsfw_curtain_html = if p.nsfw {
        r#"<div id="nsfw-curtain" class="nsfw-curtain"><span class="nsfw-pill">NSFW</span><p>This media is marked sensitive (NSFW).</p><button type="button" id="nsfw-reveal" class="btn accent">Show media</button></div>"#
    } else {
        ""
    };

    // Safely JSON-encode strings embedded into inline script.
    let js_cid = serde_json::to_string(p.contract_id).unwrap_or_else(|_| "\"\"".to_string());
    let js_sha = serde_json::to_string(p.sha256_hex).unwrap_or_else(|_| "\"\"".to_string());
    let js_title = serde_json::to_string(&doc_title).unwrap_or_else(|_| "\"Fora Media\"".to_string());

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{esc_doc_title}</title>
<style>
:root{{--bg:#0d0e11;--panel:#15171c;--border:#272a33;--text:#eceff4;--muted:#9aa1b0;--accent:#4da3ff;--accent-h:#6bb4ff;--green:#22c55e;--btn:#1c1f26;--btn-h:#262a34}}
@media(prefers-color-scheme:light){{:root{{--bg:#f4f5f7;--panel:#ffffff;--border:#dcdfe6;--text:#181a1f;--muted:#5c6370;--accent:#006be6;--accent-h:#0057bd;--green:#16a34a;--btn:#eef0f4;--btn-h:#e2e5ec}}}}
*{{box-sizing:border-box}}
html,body{{margin:0;padding:0;min-height:100%;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
body{{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:18px 14px 28px;gap:14px}}
.caption{{margin:0;font-size:15px;font-weight:600;max-width:92vw;text-align:center;word-break:break-word;color:var(--text)}}
.stage{{position:relative;display:flex;align-items:center;justify-content:center;max-width:96vw;border-radius:10px;overflow:hidden;background:#000;box-shadow:0 12px 36px rgba(0,0,0,.35)}}
.stage.zoomed{{overflow:auto;max-width:98vw;max-height:86vh;display:block}}
.media{{display:block;max-width:96vw;max-height:80vh;width:auto;height:auto;object-fit:contain}}
.media.img{{cursor:zoom-in}}
.stage.zoomed .media.img{{max-width:none;max-height:none;cursor:zoom-out}}
.media.blurred{{filter:blur(28px);transform:scale(1.06);pointer-events:none;user-select:none}}
.nsfw-curtain{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;background:rgba(10,11,14,.72);color:#fff;padding:20px;text-align:center}}
.nsfw-curtain p{{margin:0;font-size:13px;opacity:.9}}
.nsfw-pill{{padding:3px 10px;border-radius:999px;background:#dc2626;color:#fff;font-size:11px;font-weight:700;letter-spacing:.05em}}
.bar{{display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:8px 12px;padding:8px 12px;border-radius:10px;background:var(--panel);border:1px solid var(--border);font-size:12px;color:var(--muted);max-width:96vw}}
.live{{display:inline-flex;align-items:center;gap:6px;color:var(--text);font-weight:500}}
.dot{{width:8px;height:8px;border-radius:50%;background:var(--green);box-shadow:0 0 0 3px rgba(34,197,94,.2)}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}}
.pill{{padding:2px 7px;border-radius:6px;background:var(--btn);border:1px solid var(--border);color:var(--text);font-size:11px;font-weight:600}}
.id-btn{{cursor:pointer;padding:3px 8px;border-radius:6px;background:var(--btn);border:1px solid var(--border);color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;transition:background .15s,color .15s}}
.id-btn:hover{{background:var(--btn-h);color:var(--text)}}
.actions{{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}}
.btn{{cursor:pointer;display:inline-flex;align-items:center;gap:5px;padding:5px 11px;border-radius:7px;background:var(--btn);border:1px solid var(--border);color:var(--text);font-size:12px;font-weight:500;text-decoration:none;transition:background .15s,border-color .15s}}
.btn:hover{{background:var(--btn-h);border-color:var(--accent)}}
.btn.accent{{background:var(--accent);border-color:var(--accent);color:#fff}}
.btn.accent:hover{{background:var(--accent-h)}}
.fora-links{{display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:8px;font-size:12.5px}}
.brand{{color:var(--accent);text-decoration:underline;text-underline-offset:4px}}
.brand:hover{{color:var(--accent-h)}}
.brand-sub{{color:var(--muted);text-decoration:none}}
.brand-sub:hover{{color:var(--text);text-decoration:underline}}
.sep{{color:var(--muted);opacity:.6}}
</style>
</head>
<body>
{title_block_html}
<div id="stage" class="stage">
{media_tag_html}
{nsfw_curtain_html}
</div>
<div class="bar">
  <span class="live"><span class="dot"></span>Served from Freenet</span>
  <span id="dims" class="mono">{initial_dims}</span>
  <span class="mono">{size_label}</span>
  <span class="pill">{badge}</span>
  <button type="button" id="cid-btn" class="id-btn" title="Contract ID: {esc_cid} (click to copy)">{esc_short_cid}</button>
  <button type="button" id="sha-btn" class="id-btn" title="SHA-256: {esc_sha} (click to copy)">SHA-256 {esc_short_sha}</button>
  <span class="actions">
    <button type="button" id="copy-link" class="btn">Copy link</button>
    <a class="btn" href="{esc_asset}" download="{esc_dl_name}">Save</a>
    <a class="btn" href="{esc_asset}" target="_blank" rel="noopener">Raw</a>
  </span>
</div>
{footer_link_html}
<script>
(function(){{
  var CID={js_cid},SHA={js_sha},TITLE={js_title};
  try{{if(window.parent&&window.parent!==window){{window.parent.postMessage({{__freenet_shell__:true,type:"title",title:TITLE}},"*");}}}}catch(_){{}}
  function copyText(txt,btn,doneLabel){{
    var prev=btn.textContent;
    function flash(){{btn.textContent=doneLabel||"Copied";setTimeout(function(){{btn.textContent=prev;}},1400);}}
    if(navigator.clipboard&&navigator.clipboard.writeText){{
      navigator.clipboard.writeText(txt).then(flash,function(){{fallbackCopy(txt,flash);}});
    }}else{{fallbackCopy(txt,flash);}}
  }}
  function fallbackCopy(txt,cb){{
    try{{
      var ta=document.createElement("textarea");
      ta.value=txt;ta.style.position="fixed";ta.style.opacity="0";
      document.body.appendChild(ta);ta.focus();ta.select();
      document.execCommand("copy");document.body.removeChild(ta);cb();
    }}catch(_){{}}
  }}
  function pageUrl(){{
    try{{
      if(location.origin&&location.origin!=="null"){{
        var p=location.pathname||("/v1/contract/web/"+CID+"/");
        return location.origin+p;
      }}
      if(document.referrer){{
        var m=document.referrer.match(/^(https?:\/\/[^\/]+)/i);
        if(m)return m[1]+"/v1/contract/web/"+CID+"/";
      }}
    }}catch(_){{}}
    return "https://freenet.org/open/#"+CID+"/";
  }}
  var copyBtn=document.getElementById("copy-link");
  if(copyBtn)copyBtn.addEventListener("click",function(){{copyText(pageUrl(),copyBtn,"Copied!");}});
  var cidBtn=document.getElementById("cid-btn");
  if(cidBtn)cidBtn.addEventListener("click",function(){{copyText(CID,cidBtn,"ID copied");}});
  var shaBtn=document.getElementById("sha-btn");
  if(shaBtn)shaBtn.addEventListener("click",function(){{copyText(SHA,shaBtn,"SHA copied");}});
  var el=document.getElementById("media-el"),dims=document.getElementById("dims"),stage=document.getElementById("stage");
  if(el&&el.tagName==="IMG"){{
    el.addEventListener("load",function(){{if(dims&&el.naturalWidth&&el.naturalHeight)dims.textContent=el.naturalWidth+"\u00d7"+el.naturalHeight;}});
    el.addEventListener("click",function(){{if(!el.classList.contains("blurred")&&stage)stage.classList.toggle("zoomed");}});
  }}else if(el&&el.tagName==="VIDEO"){{
    el.addEventListener("loadedmetadata",function(){{
      var parts=[];
      if(el.videoWidth&&el.videoHeight)parts.push(el.videoWidth+"\u00d7"+el.videoHeight);
      if(isFinite(el.duration)&&el.duration>0){{
        var s=Math.round(el.duration),m=Math.floor(s/60),r=s%60;
        parts.push(m+":"+(r<10?"0":"")+r);
      }}
      if(dims&&parts.length)dims.textContent=parts.join(" · ");
    }});
  }}
  var nsfwBtn=document.getElementById("nsfw-reveal"),curtain=document.getElementById("nsfw-curtain");
  if(nsfwBtn&&curtain&&el){{
    nsfwBtn.addEventListener("click",function(){{curtain.remove();el.classList.remove("blurred");}});
  }}
}})();
</script>
</body>
</html>
"#
    )
}

// ---------------------------------------------------------------------------
// Local history persistence (`chat_delegate` + `localStorage` + Vault sync)
// ---------------------------------------------------------------------------

fn load_media_shares_local() -> LocalMediaSharesStore {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(Some(raw)) = storage.get_item(LOCAL_STORAGE_KEY) {
                if let Ok(mut parsed) = serde_json::from_str::<LocalMediaSharesStore>(&raw) {
                    normalize_store(&mut parsed);
                    return parsed;
                }
            }
        }
    }
    LocalMediaSharesStore::default()
}

fn normalize_store(store: &mut LocalMediaSharesStore) {
    store.shares.retain(|r| {
        if r.contract_id.trim().is_empty() {
            return false;
        }
        match store.removed_contracts.get(&r.contract_id) {
            Some(&removed_ms) if removed_ms >= r.created_at_ms => false,
            _ => true,
        }
    });
    // Sort newest first and deduplicate by contract_id.
    store
        .shares
        .sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
    let mut seen = std::collections::HashSet::new();
    store
        .shares
        .retain(|r| seen.insert(r.contract_id.clone()));
    if store.shares.len() > MAX_SHARE_HISTORY_RECORDS {
        store.shares.truncate(MAX_SHARE_HISTORY_RECORDS);
    }
}

fn save_media_shares_local(store: &LocalMediaSharesStore) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = serde_json::to_string(store) {
                let _ = storage.set_item(LOCAL_STORAGE_KEY, &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let _ = store;
}

fn persist_media_shares_everywhere(store: LocalMediaSharesStore, trigger_vault: bool) {
    save_media_shares_local(&store);
    #[cfg(not(feature = "no-sync"))]
    {
        let payload = serde_json::to_vec(&store).unwrap_or_default();
        if !payload.is_empty() {
            crate::util::safe_spawn_local(async move {
                crate::components::app::chat_delegate::save_media_shares_to_delegate(payload).await;
            });
        }
        if trigger_vault {
            crate::components::app::vault_contract::schedule_vault_publish();
        }
    }
    #[cfg(feature = "no-sync")]
    let _ = trigger_vault;
}

pub fn is_media_shares_loaded() -> bool {
    MEDIA_SHARES_LOADED.load(Ordering::Relaxed)
}

pub fn apply_persisted_media_shares(raw: Option<Vec<u8>>) {
    MEDIA_SHARES_LOADED.store(true, Ordering::Relaxed);
    let Some(bytes) = raw else {
        // Delegate empty: push any existing localStorage history up to delegate.
        let cur = MEDIA_SHARES.peek().clone();
        if !cur.shares.is_empty() || !cur.removed_contracts.is_empty() {
            persist_media_shares_everywhere(cur, false);
        }
        return;
    };
    let Ok(loaded) = serde_json::from_slice::<LocalMediaSharesStore>(&bytes) else {
        return;
    };
    let cur = MEDIA_SHARES.peek().clone();
    let merged = merge_media_shares_stores(&cur, &loaded);
    if merged != cur {
        save_media_shares_local(&merged);
        *MEDIA_SHARES.write() = merged;
    }
}

pub fn merge_media_shares_stores(
    local: &LocalMediaSharesStore,
    remote: &LocalMediaSharesStore,
) -> LocalMediaSharesStore {
    let mut removed = local.removed_contracts.clone();
    for (cid, &ts) in &remote.removed_contracts {
        removed
            .entry(cid.clone())
            .and_modify(|cur| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert(ts);
    }

    let mut by_id: BTreeMap<String, LocalMediaShareRecord> = BTreeMap::new();
    for r in local.shares.iter().chain(remote.shares.iter()) {
        if r.contract_id.trim().is_empty() {
            continue;
        }
        by_id
            .entry(r.contract_id.clone())
            .and_modify(|existing| {
                // Keep thumbnail if either side has one, and prefer richer metadata.
                if existing.thumb_webp_b64.is_none() && r.thumb_webp_b64.is_some() {
                    existing.thumb_webp_b64 = r.thumb_webp_b64.clone();
                }
                if existing.title.is_empty() && !r.title.is_empty() {
                    existing.title = r.title.clone();
                }
                if existing.width == 0 && r.width > 0 {
                    existing.width = r.width;
                    existing.height = r.height;
                }
                if r.created_at_ms > existing.created_at_ms {
                    existing.created_at_ms = r.created_at_ms;
                }
            })
            .or_insert_with(|| r.clone());
    }

    let mut out = LocalMediaSharesStore {
        shares: by_id.into_values().collect(),
        removed_contracts: removed,
    };
    normalize_store(&mut out);
    out
}

pub fn snapshot_media_shares_for_vault() -> Option<VaultMediaSharesV1> {
    let cur = MEDIA_SHARES.peek();
    if cur.shares.is_empty() && cur.removed_contracts.is_empty() {
        return None;
    }
    let shares = cur
        .shares
        .iter()
        .map(|r| {
            let mut copy = r.clone();
            copy.thumb_webp_b64 = None; // Keep Vault compact
            copy
        })
        .collect();
    Some(VaultMediaSharesV1 {
        shares,
        removed_contracts: cur.removed_contracts.clone(),
    })
}

pub fn merge_vault_media_shares(
    local: Option<&VaultMediaSharesV1>,
    remote: Option<&VaultMediaSharesV1>,
) -> Option<VaultMediaSharesV1> {
    match (local, remote) {
        (None, None) => None,
        (Some(l), None) => Some(l.clone()),
        (None, Some(r)) => Some(r.clone()),
        (Some(l), Some(r)) => {
            let merged = merge_media_shares_stores(
                &LocalMediaSharesStore {
                    shares: l.shares.clone(),
                    removed_contracts: l.removed_contracts.clone(),
                },
                &LocalMediaSharesStore {
                    shares: r.shares.clone(),
                    removed_contracts: r.removed_contracts.clone(),
                },
            );
            Some(VaultMediaSharesV1 {
                shares: merged
                    .shares
                    .into_iter()
                    .map(|mut rec| {
                        rec.thumb_webp_b64 = None;
                        rec
                    })
                    .collect(),
                removed_contracts: merged.removed_contracts,
            })
        }
    }
}

pub fn merge_media_shares_from_vault(remote: Option<&VaultMediaSharesV1>) -> bool {
    let Some(rem) = remote else {
        return false;
    };
    let cur = MEDIA_SHARES.peek().clone();
    let merged = merge_media_shares_stores(
        &cur,
        &LocalMediaSharesStore {
            shares: rem.shares.clone(),
            removed_contracts: rem.removed_contracts.clone(),
        },
    );
    if merged == cur {
        return false;
    }
    *MEDIA_SHARES.write() = merged.clone();
    persist_media_shares_everywhere(merged, false);
    true
}

pub fn record_media_share(record: LocalMediaShareRecord) {
    let mut store = MEDIA_SHARES.peek().clone();
    store.removed_contracts.remove(&record.contract_id);
    store
        .shares
        .retain(|r| r.contract_id != record.contract_id);
    store.shares.insert(0, record);
    normalize_store(&mut store);
    *MEDIA_SHARES.write() = store.clone();
    persist_media_shares_everywhere(store, true);
}

fn now_unix_ms() -> i64 {
    crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn remove_media_share_from_history(contract_id: &str) {
    let now_ms = now_unix_ms();
    let mut store = MEDIA_SHARES.peek().clone();
    store.shares.retain(|r| r.contract_id != contract_id);
    store
        .removed_contracts
        .insert(contract_id.to_string(), now_ms);
    normalize_store(&mut store);
    *MEDIA_SHARES.write() = store.clone();
    persist_media_shares_everywhere(store, true);
}

/// Find an already-published standalone page for the same content SHA-256 so
/// repeated clicks reuse the existing immutable Freenet page instead of creating duplicates.
///
/// Privacy rule: when `public_source_route` is `None` (direct upload, unlisted board,
/// or private forum), only matches an existing share that also has `source_route == None`
/// so we never hand back a link that exposes a public board or vice versa.
pub fn find_existing_share_by_sha256(
    sha256_hex_str: &str,
    public_source_route: Option<&str>,
) -> Option<LocalMediaShareRecord> {
    let store = MEDIA_SHARES.read();
    find_existing_share_in_store(&store, sha256_hex_str, public_source_route)
}

pub fn find_existing_share_by_sha256_peek(
    sha256_hex_str: &str,
    public_source_route: Option<&str>,
) -> Option<LocalMediaShareRecord> {
    let store = MEDIA_SHARES.peek();
    find_existing_share_in_store(&store, sha256_hex_str, public_source_route)
}

fn find_existing_share_in_store(
    store: &LocalMediaSharesStore,
    sha256_hex_str: &str,
    public_source_route: Option<&str>,
) -> Option<LocalMediaShareRecord> {
    if sha256_hex_str.is_empty() {
        return None;
    }
    // Exact match on `(sha256, source_route)` first.
    if let Some(exact) = store.shares.iter().find(|r| {
        r.sha256_hex.eq_ignore_ascii_case(sha256_hex_str)
            && r.source_route.as_deref() == public_source_route
    }) {
        return Some(exact.clone());
    }
    // When sharing without a source route (anonymous / direct / private), only reuse
    // an anonymous share (`source_route.is_none()`).
    if public_source_route.is_none() {
        return store
            .shares
            .iter()
            .find(|r| {
                r.sha256_hex.eq_ignore_ascii_case(sha256_hex_str) && r.source_route.is_none()
            })
            .cloned();
    }
    None
}

// ---------------------------------------------------------------------------
// Browser-side standalone web-container publisher
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub async fn publish_standalone_media<F>(
    req: StandalonePublishRequest,
    mut on_progress: F,
) -> Result<StandalonePublishResult, String>
where
    F: FnMut(&'static str),
{
    use crate::constants::{load_contract_code, WasmAsset};
    use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
    use freenet_stdlib::prelude::{
        ContractContainer, ContractWasmAPIVersion, RelatedContracts, WrappedContract, WrappedState,
    };
    use std::time::Duration;

    if req.bytes.is_empty() {
        return Err("Cannot publish an empty media file.".to_string());
    }
    if req.bytes.len() as u64 > req.max_bytes {
        return Err(format!(
            "File exceeds the {} limit.",
            format_human_bytes(req.max_bytes)
        ));
    }

    let sha_bytes = fora_media_page_core::sha256_bytes(&req.bytes);
    let content_sha = fora_media_page_core::hex_encode_32(&sha_bytes);
    let fmt = fora_media_page_core::detect_canonical_media_format(&req.bytes).ok_or_else(|| {
        "Unsupported media format. Use PNG, JPEG, WebP, GIF, AVIF, WebM, MP4, OGV, or MOV."
            .to_string()
    })?;
    let dl_filename = sanitize_download_filename(&req.filename, fmt.asset_name);

    // 1. Check local share history first (instant zero-network reuse).
    if req.allow_dedup {
        if let Some(existing) =
            find_existing_share_by_sha256_peek(&content_sha, req.public_source_route.as_deref())
        {
            if existing.nsfw == req.nsfw {
                let local_url = standalone_page_local_url_with_context(
                    &existing.contract_id,
                    &existing.title,
                    existing.source_route.as_deref(),
                    existing.source_label.as_deref(),
                );
                let open_url = standalone_page_open_url_with_context(
                    &existing.contract_id,
                    &existing.title,
                    existing.source_route.as_deref(),
                    existing.source_label.as_deref(),
                );
                return Ok(StandalonePublishResult {
                    record: existing,
                    local_url,
                    open_url,
                    reused: true,
                });
            }
        }
    }

    // 2. Probe Freenet for an existing canonical page (published by any user) before uploading!
    on_progress("Checking if standalone page already exists…");
    if let Some(existing_cid) = probe_canonical_media_page(sha_bytes, req.nsfw).await {
        let now_ms = now_unix_ms();
        let record = LocalMediaShareRecord {
            contract_id: existing_cid.clone(),
            sha256_hex: content_sha,
            filename: dl_filename,
            mime: fmt.mime.to_string(),
            total_bytes: req.bytes.len() as u64,
            width: req.width,
            height: req.height,
            title: req.title.trim().to_string(),
            nsfw: req.nsfw,
            created_at_ms: now_ms,
            thumb_webp_b64: req.thumb_webp_b64,
            source_route: req.public_source_route,
            source_label: req.public_source_label,
        };
        record_media_share(record.clone());
        let local_url = standalone_page_local_url_with_context(
            &existing_cid,
            &record.title,
            record.source_route.as_deref(),
            record.source_label.as_deref(),
        );
        let open_url = standalone_page_open_url_with_context(
            &existing_cid,
            &record.title,
            record.source_route.as_deref(),
            record.source_label.as_deref(),
        );
        return Ok(StandalonePublishResult {
            record,
            local_url,
            open_url,
            reused: true,
        });
    }

    // 3. Not found on Freenet yet — package and publish the canonical immutable contract!
    on_progress("Preparing Freenet web container…");
    let contract_code = load_contract_code(WasmAsset::MediaPageContract).await?;

    on_progress("Packaging standalone page…");
    let (params, state_bytes, fmt) =
        fora_media_page_core::build_canonical_media_page_state(&req.bytes, req.nsfw)?;
    let contract_key = canonical_media_page_key(sha_bytes, req.nsfw);
    let instance_id = *contract_key.id();
    let contract_id = instance_id.to_string();

    on_progress("Publishing to Freenet network…");
    let (tx, rx) = oneshot::channel();
    if let Ok(mut map) = PENDING_MEDIA_PAGE_PUTS.lock() {
        map.insert(instance_id, tx);
    }

    let contract_container = ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(contract_code, Parameters::from(params.to_bytes().to_vec())),
    ));

    let put_request = ClientRequest::ContractOp(ContractRequest::Put {
        contract: contract_container,
        state: WrappedState::new(state_bytes),
        related_contracts: RelatedContracts::new(),
        subscribe: false,
        blocking_subscribe: false,
    });

    if let Err(err) = crate::components::app::send_client_request(put_request).await {
        if let Ok(mut map) = PENDING_MEDIA_PAGE_PUTS.lock() {
            map.remove(&instance_id);
        }
        return Err(format!(
            "Failed to send publish request to Freenet node: {err}"
        ));
    }

    use futures::future::{select, Either};
    let timeout = futures_timer::Delay::new(Duration::from_secs(60));
    futures::pin_mut!(rx);
    futures::pin_mut!(timeout);
    match select(rx, timeout).await {
        Either::Left((Ok(Ok(())), _)) => {}
        Either::Left((Ok(Err(e)), _)) => return Err(e),
        Either::Left((Err(_), _)) => {
            return Err("Publish response channel closed unexpectedly.".to_string());
        }
        Either::Right((_, _)) => {
            if let Ok(mut map) = PENDING_MEDIA_PAGE_PUTS.lock() {
                map.remove(&instance_id);
            }
            return Err(
                "Timed out waiting for Freenet node confirmation (60s). Check node connection and try again."
                    .to_string(),
            );
        }
    }

    record_discovered_canonical_page(sha_bytes, req.nsfw, contract_id.clone());

    let now_ms = now_unix_ms();
    let record = LocalMediaShareRecord {
        contract_id: contract_id.clone(),
        sha256_hex: content_sha,
        filename: dl_filename,
        mime: fmt.mime.to_string(),
        total_bytes: req.bytes.len() as u64,
        width: req.width,
        height: req.height,
        title: req.title.trim().to_string(),
        nsfw: req.nsfw,
        created_at_ms: now_ms,
        thumb_webp_b64: req.thumb_webp_b64,
        source_route: req.public_source_route,
        source_label: req.public_source_label,
    };
    record_media_share(record.clone());

    let local_url = standalone_page_local_url_with_context(
        &contract_id,
        &record.title,
        record.source_route.as_deref(),
        record.source_label.as_deref(),
    );
    let open_url = standalone_page_open_url_with_context(
        &contract_id,
        &record.title,
        record.source_route.as_deref(),
        record.source_label.as_deref(),
    );
    Ok(StandalonePublishResult {
        record,
        local_url,
        open_url,
        reused: false,
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn publish_standalone_media<F>(
    _req: StandalonePublishRequest,
    _on_progress: F,
) -> Result<StandalonePublishResult, String>
where
    F: FnMut(&'static str),
{
    Err("Standalone media publishing requires running inside a browser".to_string())
}

/// Resolve raw bytes for a [`StandalonePayloadSource`] (downloading from Freenet
/// on demand if not yet cached in memory).
#[cfg(target_arch = "wasm32")]
pub async fn resolve_payload_bytes(source: &StandalonePayloadSource) -> Result<Vec<u8>, String> {
    match source {
        StandalonePayloadSource::ReadyBytes(b) => Ok(b.clone()),
        StandalonePayloadSource::ImageboardMediaV2(mref) => {
            crate::components::app::media_v2_contract::download_media_v2(mref).await
        }
        StandalonePayloadSource::ForumFile { board_owner, att } => {
            crate::components::app::file_contract::download_file_attachment(
                *board_owner,
                att.clone(),
            )
            .await
        }
        StandalonePayloadSource::ForumImage { img } => {
            use crate::util::images::{request_image, ImageStatus, IMAGES};
            if let Some(fetch) = IMAGES.peek().get(&img.instance) {
                if let ImageStatus::Ready(bytes) = &fetch.status {
                    return Ok(bytes.clone());
                }
            }
            request_image(img.instance, img.sha256);
            // Poll briefly until `IMAGES` settles (max ~20s).
            for _ in 0..200 {
                crate::util::sleep(std::time::Duration::from_millis(100)).await;
                if let Some(fetch) = IMAGES.peek().get(&img.instance) {
                    match &fetch.status {
                        ImageStatus::Ready(bytes) => return Ok(bytes.clone()),
                        ImageStatus::Failed(err) => return Err(err.clone()),
                        ImageStatus::Loading { .. } => {}
                    }
                }
            }
            Err("Timed out downloading image from Freenet.".to_string())
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn resolve_payload_bytes(source: &StandalonePayloadSource) -> Result<Vec<u8>, String> {
    match source {
        StandalonePayloadSource::ReadyBytes(b) => Ok(b.clone()),
        _ => Err("Media download requires running inside a browser".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_block_tar_xz_unpacks_index_and_media_cleanly() {
        let html = render_standalone_media_html(&StandaloneHtmlParams {
            contract_id: "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1",
            asset_name: "i.webp",
            download_filename: "sample.webp",
            mime: "image/webp",
            sha256_hex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            total_bytes: 180_326,
            width: 1024,
            height: 1433,
            title: "Sunset <Test> & \"Quotes\"",
            nsfw: true,
            fora_container_id: Some("BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW"),
            public_source_route: Some("/ib/Board123/thread/Thr456"),
            public_source_label: Some("/photo/ · Photography"),
        });

        assert!(html.contains("Served from Freenet"));
        assert!(html.contains("1024×1433"));
        assert!(html.contains("176.1 KiB"));
        assert!(html.contains("WEBP"));
        assert!(html.contains("H1tMEWJHrc…P4Y2V1"));
        assert!(html.contains("Sunset &lt;Test&gt; &amp; &quot;Quotes&quot;"));
        assert!(html.contains("nsfw-curtain"));
        assert!(html.contains("Open in Fora · /photo/ · Photography"));
        assert!(html.contains("/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/#/ib/Board123/thread/Thr456"));

        let dummy_webp = b"RIFF\x10\x00\x00\x00WEBPVP8 \x04\x00\x00\x00ABCD";
        let xz =
            assemble_single_block_tar_xz(&[("index.html", html.as_bytes()), ("i.webp", dummy_webp)])
                .expect("assemble single-block tar.xz");

        assert_eq!(&xz[0..6], b"\xfd7zXZ\x00");
        assert_eq!(&xz[xz.len() - 2..], b"YZ");
        assert_eq!(xz.len() % 4, 0);

        let py_script = r#"
import io, lzma, sys, tarfile
raw = sys.stdin.buffer.read()
tar_bytes = lzma.decompress(raw)
with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode='r:') as tf:
    names = tf.getnames()
    assert names == ['index.html', 'i.webp'], f'unexpected names: {names}'
    assert b'Served from Freenet' in tf.extractfile('index.html').read()
    assert tf.extractfile('i.webp').read().startswith(b'RIFF')
"#;
        if let Ok(mut child) = std::process::Command::new("python")
            .args(["-c", py_script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(&xz).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "Python lzma/tarfile verification failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn private_or_direct_standalone_html_never_leaks_source_route() {
        let html = render_standalone_media_html(&StandaloneHtmlParams {
            contract_id: "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1",
            asset_name: "i.png",
            download_filename: "clip.png",
            mime: "image/png",
            sha256_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            total_bytes: 2048,
            width: 300,
            height: 200,
            title: "",
            nsfw: false,
            fora_container_id: Some("BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW"),
            public_source_route: None,
            public_source_label: None,
        });
        assert!(!html.contains("Open in Fora ·"));
        assert!(!html.contains("id=\"nsfw-curtain\""));
        assert!(html.contains("Fora — decentralized forums &amp; imageboards on Freenet"));

        let nsfw_html = render_standalone_media_html(&StandaloneHtmlParams {
            contract_id: "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1",
            asset_name: "i.png",
            download_filename: "clip.png",
            mime: "image/png",
            sha256_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            total_bytes: 2048,
            width: 300,
            height: 200,
            title: "Spicy",
            nsfw: true,
            fora_container_id: Some("BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW"),
            public_source_route: Some("/ib/abc/thread/def"),
            public_source_label: Some("/b/ · Random"),
        });
        assert!(nsfw_html.contains("id=\"nsfw-curtain\""));
        assert!(nsfw_html.contains("Open in Fora · /b/ · Random"));
    }

    #[test]
    fn dedup_respects_privacy_boundary_and_tombstones_merge() {
        let anon = LocalMediaShareRecord {
            contract_id: "CidAnon".to_string(),
            sha256_hex: "deadbeef".to_string(),
            created_at_ms: 100,
            source_route: None,
            ..Default::default()
        };
        let pub_rec = LocalMediaShareRecord {
            contract_id: "CidPub".to_string(),
            sha256_hex: "deadbeef".to_string(),
            created_at_ms: 200,
            source_route: Some("/ib/abc/thread/1".to_string()),
            ..Default::default()
        };
        let store = LocalMediaSharesStore {
            shares: vec![pub_rec.clone(), anon.clone()],
            removed_contracts: BTreeMap::new(),
        };

        // Anonymous share never returns the public-board-linked container.
        assert_eq!(
            find_existing_share_in_store(&store, "deadbeef", None)
                .map(|r| r.contract_id),
            Some("CidAnon".to_string())
        );
        // Public board share reuses the exact matching route container.
        assert_eq!(
            find_existing_share_in_store(&store, "deadbeef", Some("/ib/abc/thread/1"))
                .map(|r| r.contract_id),
            Some("CidPub".to_string())
        );

        // Tombstone newer than created_at removes the record on merge.
        let mut remote = LocalMediaSharesStore::default();
        remote.removed_contracts.insert("CidPub".to_string(), 250);
        let merged = merge_media_shares_stores(&store, &remote);
        assert_eq!(merged.shares.len(), 1);
        assert_eq!(merged.shares[0].contract_id, "CidAnon");
    }
}
