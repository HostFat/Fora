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

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
#[cfg(any(test, target_arch = "wasm32"))]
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
/// Maximum number of items inside a single standalone multi-media album.
pub const MAX_ALBUM_ITEMS: usize = 20;
/// Maximum total payload size across all files in a standalone album (15 MiB).
pub const MAX_ALBUM_TOTAL_BYTES: u64 = 15 * 1024 * 1024;
/// Maximum number of records retained in local share history (oldest evicted first).
pub const MAX_SHARE_HISTORY_RECORDS: usize = 250;

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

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
    /// URL-safe base64 (no padding) 32-byte ChaCha20-Poly1305 decryption key when
    /// published with `Encrypt` enabled (`#k=<key>` in URL). Synced E2E-encrypted
    /// inside the user's Personal Vault, never published in plaintext on Freenet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_key_b64: Option<String>,
    /// True when this standalone container is a multi-media Album.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_album: bool,
    /// Number of media items inside the album (0 for single-file pages).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub album_count: u32,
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
    /// of publishing a duplicate container. Ignored when `encrypt == true`.
    pub allow_dedup: bool,
    /// Maximum allowed byte length for this publish path.
    pub max_bytes: u64,
    /// When true, encrypts metadata and media bytes client-side with a fresh random
    /// 32-byte ChaCha20-Poly1305 key kept only in the `#k=` URL fragment (no raw link,
    /// no back-link, no canonical dedup).
    pub encrypt: bool,
}

/// One media file staged for inclusion in a multi-media standalone Album.
#[derive(Clone, Debug)]
pub struct AlbumItemInput {
    pub bytes: Vec<u8>,
    pub filename: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub caption: String,
    pub thumb_webp_b64: Option<String>,
}

/// Request to publish a multi-media standalone Freenet Album (public or encrypted).
#[derive(Clone, Debug)]
pub struct AlbumPublishRequest {
    pub title: String,
    pub nsfw: bool,
    pub encrypt: bool,
    pub items: Vec<AlbumItemInput>,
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

/// Full shareable URL to the raw media asset inside an unencrypted single-file container.
pub fn standalone_asset_share_url(contract_id: &str, mime: &str, filename: &str) -> String {
    let asset = standalone_asset_filename(mime, filename);
    format!("{}{asset}", standalone_page_share_url(contract_id))
}

/// Local URL for opening a `LocalMediaShareRecord` (appends `#k=<key>` for encrypted
/// pages/albums, or `?t=&r=&l=` context query for public canonical pages).
pub fn standalone_record_local_url(rec: &LocalMediaShareRecord) -> String {
    if let Some(ref k) = rec.encryption_key_b64 {
        return format!("{}#k={k}", standalone_page_local_url(&rec.contract_id));
    }
    if rec.is_album {
        return standalone_page_local_url(&rec.contract_id);
    }
    let is_canonical = parse_sha256_hex_32(&rec.sha256_hex)
        .is_some_and(|sha| rec.contract_id == canonical_media_page_contract_id(sha, rec.nsfw));
    if is_canonical {
        standalone_page_local_url_with_context(
            &rec.contract_id,
            &rec.title,
            rec.source_route.as_deref(),
            rec.source_label.as_deref(),
        )
    } else {
        standalone_page_local_url(&rec.contract_id)
    }
}

/// Full shareable URL for copying a `LocalMediaShareRecord` (includes `#k=<key>` when encrypted).
pub fn standalone_record_share_url(rec: &LocalMediaShareRecord) -> String {
    if let Some(ref k) = rec.encryption_key_b64 {
        return format!("{}#k={k}", standalone_page_share_url(&rec.contract_id));
    }
    if rec.is_album {
        return standalone_page_share_url(&rec.contract_id);
    }
    let is_canonical = parse_sha256_hex_32(&rec.sha256_hex)
        .is_some_and(|sha| rec.contract_id == canonical_media_page_contract_id(sha, rec.nsfw));
    if is_canonical {
        standalone_page_share_url_with_context(
            &rec.contract_id,
            &rec.title,
            rec.source_route.as_deref(),
            rec.source_label.as_deref(),
        )
    } else {
        standalone_page_share_url(&rec.contract_id)
    }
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
// ChaCha20-Poly1305 encryption, pure-JS RFC 8439 decryptor, Encrypted Pages & Albums
// ---------------------------------------------------------------------------

/// Pure-JS RFC 8439 ChaCha20-Poly1305 (empty AAD) decryptor that works identically
/// inside opaque-origin Freenet sandboxed iframes, plain HTTP LAN nodes, and offline files
/// without requiring `window.crypto.subtle` / secure contexts.
pub const CHACHA20_POLY1305_JS: &str = r#"
function b64uToBytes(s){
  s=(s||"").trim().replace(/-/g,"+").replace(/_/g,"/");
  while(s.length%4)s+="=";
  var bin=atob(s),out=new Uint8Array(bin.length);
  for(var i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
  return out;
}
function bytesToB64u(bytes){
  var s="";
  for(var i=0;i<bytes.length;i++)s+=String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
function rotl32(v,c){return((v<<c)|(v>>>(32-c)))>>>0;}
function qr(s,a,b,c,d){
  s[a]=(s[a]+s[b])>>>0;s[d]=rotl32(s[d]^s[a],16);
  s[c]=(s[c]+s[d])>>>0;s[b]=rotl32(s[b]^s[c],12);
  s[a]=(s[a]+s[b])>>>0;s[d]=rotl32(s[d]^s[a],8);
  s[c]=(s[c]+s[d])>>>0;s[b]=rotl32(s[b]^s[c],7);
}
function chachaBlock(key,counter,nonce){
  var st=new Uint32Array(16),dvK=new DataView(key.buffer,key.byteOffset,32),dvN=new DataView(nonce.buffer,nonce.byteOffset,12);
  st[0]=0x61707865;st[1]=0x3320646e;st[2]=0x79622d32;st[3]=0x6b206574;
  for(var i=0;i<8;i++)st[4+i]=dvK.getUint32(i*4,true);
  st[12]=counter>>>0;
  st[13]=dvN.getUint32(0,true);st[14]=dvN.getUint32(4,true);st[15]=dvN.getUint32(8,true);
  var w=new Uint32Array(st);
  for(var r=0;r<10;r++){
    qr(w,0,4,8,12);qr(w,1,5,9,13);qr(w,2,6,10,14);qr(w,3,7,11,15);
    qr(w,0,5,10,15);qr(w,1,6,11,12);qr(w,2,7,8,13);qr(w,3,4,9,14);
  }
  var out=new Uint8Array(64),dvO=new DataView(out.buffer);
  for(var i=0;i<16;i++)dvO.setUint32(i*4,(w[i]+st[i])>>>0,true);
  return out;
}
function leBigInt(bytes,off,len){
  var v=0n;
  for(var i=len-1;i>=0;i--)v=(v<<8n)|BigInt(bytes[off+i]);
  return v;
}
function poly1305Tag(otk,ct){
  var r=leBigInt(otk,0,16)&0x0ffffffc0ffffffc0ffffffc0fffffffn;
  var s=leBigInt(otk,16,16);
  var P=(1n<<130n)-5n,acc=0n;
  for(var off=0;off<ct.length;off+=16){
    var take=Math.min(16,ct.length-off);
    var n=leBigInt(ct,off,take)|(1n<<128n);
    acc=((acc+n)*r)%P;
  }
  var lenBlk=(BigInt(ct.length)<<64n)|(1n<<128n);
  acc=((acc+lenBlk)*r)%P;
  acc=(acc+s)&((1n<<128n)-1n);
  var tag=new Uint8Array(16);
  for(var i=0;i<16;i++){tag[i]=Number(acc&0xffn);acc>>=8n;}
  return tag;
}
function decryptBlob(key,blob){
  if(!key||key.length!==32)throw new Error("Invalid decryption key.");
  if(!blob||blob.length<28)throw new Error("Encrypted payload is too short.");
  var nonce=blob.subarray(0,12);
  var ct=blob.subarray(12,blob.length-16);
  var tag=blob.subarray(blob.length-16);
  var otk=chachaBlock(key,0,nonce).subarray(0,32);
  var expected=poly1305Tag(otk,ct);
  var diff=0;
  for(var i=0;i<16;i++)diff|=expected[i]^tag[i];
  if(diff!==0)throw new Error("Decryption failed: wrong key or corrupted data.");
  var out=new Uint8Array(ct.length);
  for(var off=0,ctr=1;off<ct.length;off+=64,ctr++){
    var ks=chachaBlock(key,ctr,nonce);
    var take=Math.min(64,ct.length-off);
    for(var j=0;j<take;j++)out[off+j]=ct[off+j]^ks[j];
  }
  return out;
}
"#;

/// Encrypt `plaintext` with RFC 8439 ChaCha20-Poly1305 (empty AAD) using a random
/// 12-byte nonce, returning `nonce (12) || ciphertext || poly1305_tag (16)`.
pub fn encrypt_media_blob_chacha20(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| format!("Failed to generate random encryption nonce: {e}"))?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let ct = cipher
        .encrypt(ChaChaNonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| "ChaCha20-Poly1305 encryption failed".to_string())?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn generate_random_media_key() -> Result<([u8; 32], String), String> {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key)
        .map_err(|e| format!("Failed to generate random encryption key: {e}"))?;
    let b64 = B64_URL.encode(key);
    Ok((key, b64))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EncryptedSingleMetaV1 {
    filename: String,
    mime: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    width: u32,
    #[serde(default)]
    height: u32,
    total_bytes: u64,
    #[serde(default)]
    nsfw: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AlbumItemManifestV1 {
    file: String,
    filename: String,
    mime: String,
    #[serde(default)]
    caption: String,
    #[serde(default)]
    width: u32,
    #[serde(default)]
    height: u32,
    bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AlbumManifestV1 {
    #[serde(default)]
    title: String,
    #[serde(default)]
    nsfw: bool,
    items: Vec<AlbumItemManifestV1>,
}

/// Self-contained HTML viewer for an encrypted single-file standalone page.
/// Contains ZERO plaintext filename, title, MIME, or NSFW metadata; decrypts `m.enc`
/// and `i.enc` strictly in the visitor's browser using `#k=<base64url>` from the URL hash.
pub fn render_encrypted_standalone_html(
    contract_id: &str,
    fora_container_id: Option<&str>,
) -> String {
    let fora_id = fora_container_id.unwrap_or(fora_media_page_core::OFFICIAL_FORA_CONTAINER_ID);
    let js_cid = serde_json::to_string(contract_id).unwrap_or_else(|_| "\"\"".to_string());
    let js_fora_id = serde_json::to_string(fora_id).unwrap_or_else(|_| "\"\"".to_string());
    let esc_fora_id = escape_html_text(fora_id);

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>Encrypted Media · Fora</title>
<style>
:root{{--bg:#0d0e11;--panel:#15171c;--border:#272a33;--text:#eceff4;--muted:#9aa1b0;--accent:#4da3ff;--accent-h:#6bb4ff;--green:#22c55e;--amber:#f59e0b;--btn:#1c1f26;--btn-h:#262a34}}
@media(prefers-color-scheme:light){{:root{{--bg:#f4f5f7;--panel:#ffffff;--border:#dcdfe6;--text:#181a1f;--muted:#5c6370;--accent:#006be6;--accent-h:#0057bd;--green:#16a34a;--amber:#d97706;--btn:#eef0f4;--btn-h:#e2e5ec}}}}
*{{box-sizing:border-box}}
html,body{{margin:0;padding:0;min-height:100%;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
body{{display:flex;flex-direction:column;align-items:center;justify-content:center;padding:18px 14px 28px;gap:14px}}
.caption{{margin:0;font-size:15px;font-weight:600;max-width:92vw;text-align:center;word-break:break-word;color:var(--text);display:none}}
.status-card{{max-width:440px;width:94vw;padding:18px;border-radius:14px;background:var(--panel);border:1px solid var(--border);text-align:center;display:flex;flex-direction:column;gap:10px;font-size:13px}}
.key-row{{display:flex;gap:8px;width:100%}}
.key-row input{{flex:1;min-width:0;padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-family:ui-monospace,monospace;font-size:12px}}
.stage{{position:relative;display:none;align-items:center;justify-content:center;max-width:96vw;border-radius:10px;overflow:hidden;background:#000;box-shadow:0 12px 36px rgba(0,0,0,.35)}}
.stage.zoomed{{overflow:auto;max-width:98vw;max-height:86vh;display:block}}
.media{{display:block;max-width:96vw;max-height:80vh;width:auto;height:auto;object-fit:contain}}
.media.img{{cursor:zoom-in}}
.stage.zoomed .media.img{{max-width:none;max-height:none;cursor:zoom-out}}
.media.blurred{{filter:blur(28px);transform:scale(1.06);pointer-events:none;user-select:none}}
.nsfw-curtain{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;background:rgba(10,11,14,.72);color:#fff;padding:20px;text-align:center}}
.nsfw-pill{{padding:3px 10px;border-radius:999px;background:#dc2626;color:#fff;font-size:11px;font-weight:700;letter-spacing:.05em}}
.bar{{display:none;flex-wrap:wrap;align-items:center;justify-content:center;gap:8px 12px;padding:8px 12px;border-radius:10px;background:var(--panel);border:1px solid var(--border);font-size:12px;color:var(--muted);max-width:96vw}}
.live{{display:inline-flex;align-items:center;gap:6px;color:var(--text);font-weight:500}}
.dot{{width:8px;height:8px;border-radius:50%;background:var(--amber);box-shadow:0 0 0 3px rgba(245,158,11,.22)}}
.mono{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px}}
.pill{{padding:2px 7px;border-radius:6px;background:var(--btn);border:1px solid var(--border);color:var(--text);font-size:11px;font-weight:600}}
.actions{{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}}
.btn{{cursor:pointer;display:inline-flex;align-items:center;gap:5px;padding:5px 11px;border-radius:7px;background:var(--btn);border:1px solid var(--border);color:var(--text);font-size:12px;font-weight:500;text-decoration:none;transition:background .15s,border-color .15s}}
.btn:hover{{background:var(--btn-h);border-color:var(--accent)}}
.btn.accent{{background:var(--accent);border-color:var(--accent);color:#fff}}
.btn.accent:hover{{background:var(--accent-h)}}
.fora-links{{display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:8px;font-size:12.5px}}
.brand{{color:var(--accent);text-decoration:underline;text-underline-offset:4px}}
</style>
</head>
<body>
<h1 id="caption" class="caption"></h1>
<div id="status" class="status-card">
  <div id="status-msg">Decrypting media in your browser…</div>
  <div id="key-form" class="key-row" style="display:none">
    <input id="key-input" type="password" placeholder="Paste decryption key">
    <button type="button" id="key-submit" class="btn accent">Unlock</button>
  </div>
</div>
<div id="stage" class="stage"></div>
<div id="bar" class="bar">
  <span class="live"><span class="dot"></span>Encrypted · Freenet</span>
  <span id="dims" class="mono"></span>
  <span id="size" class="mono"></span>
  <span id="badge" class="pill"></span>
  <span class="actions">
    <button type="button" id="copy-link" class="btn">Copy link</button>
    <a id="save-file" class="btn" href="#" download="media">Save</a>
    <a id="save-fora" class="btn accent" href="/v1/contract/web/{esc_fora_id}/#/media" target="_top" rel="noopener">Save to Fora</a>
  </span>
</div>
<div class="fora-links"><a class="brand" href="/v1/contract/web/{esc_fora_id}/#/" target="_top" rel="noopener">Fora — decentralized forums &amp; imageboards on Freenet</a></div>
<script>
(function(){{
{CHACHA20_POLY1305_JS}
var CID={js_cid},FORA_ID={js_fora_id};
var SAFE_MIMES={{"image/png":"PNG","image/jpeg":"JPEG","image/webp":"WEBP","image/gif":"GIF","image/avif":"AVIF","video/webm":"WEBM","video/mp4":"MP4","video/ogg":"OGV","video/quicktime":"MOV"}};
function fmtBytes(n){{return n<1024?(n+" B"):n<1048576?((n/1024).toFixed(1)+" KiB"):((n/1048576).toFixed(2)+" MiB");}}
function getHashKey(){{
  var h=(location.hash||"").replace(/^#/,"");
  var m=h.match(/(?:^|&)k=([A-Za-z0-9_-]{{40,48}})/);
  if(m)return m[1];
  if(/^[A-Za-z0-9_-]{{43}}$/.test(h))return h;
  return "";
}}
function pageUrl(keyStr){{
  var frag=keyStr?("#k="+keyStr):"";
  try{{
    if(location.origin&&location.origin!=="null"){{
      var p=location.pathname||("/v1/contract/web/"+CID+"/");
      return location.origin+p+frag;
    }}
    if(document.referrer){{
      var m=document.referrer.match(/^(https?:\/\/[^\/]+)/i);
      if(m)return m[1]+"/v1/contract/web/"+CID+"/"+frag;
    }}
  }}catch(_){{}}
  return "https://freenet.org/open/#"+CID+"/"+frag;
}}
function copyText(txt,btn){{
  var prev=btn.textContent;
  function flash(){{btn.textContent="Copied!";setTimeout(function(){{btn.textContent=prev;}},1400);}}
  if(navigator.clipboard&&navigator.clipboard.writeText){{navigator.clipboard.writeText(txt).then(flash,function(){{fallbackCopy(txt,flash);}});}}else{{fallbackCopy(txt,flash);}}
}}
function fallbackCopy(txt,cb){{
  try{{var ta=document.createElement("textarea");ta.value=txt;ta.style.position="fixed";ta.style.opacity="0";document.body.appendChild(ta);ta.focus();ta.select();document.execCommand("copy");document.body.removeChild(ta);cb();}}catch(_){{}}
}}
function encodeSavePayload(obj){{
  var json=JSON.stringify(obj);
  var bytes=new TextEncoder().encode(json);
  return bytesToB64u(bytes);
}}
async function unlock(keyStr){{
  var st=document.getElementById("status"),msg=document.getElementById("status-msg"),kf=document.getElementById("key-form");
  if(!keyStr){{
    msg.textContent="This media is end-to-end encrypted. Open the full link containing #k=... or paste the key below.";
    kf.style.display="flex";
    return;
  }}
  kf.style.display="none";
  msg.textContent="Decrypting media in your browser…";
  try{{
    var key=b64uToBytes(keyStr);
    if(key.length!==32)throw new Error("Key must be 32 bytes.");
    var rM=await fetch("m.enc");if(!rM.ok)throw new Error("Could not load encrypted metadata.");
    var mPlain=decryptBlob(key,new Uint8Array(await rM.arrayBuffer()));
    var meta=JSON.parse(new TextDecoder().decode(mPlain));
    var mime=SAFE_MIMES[meta.mime]?meta.mime:"application/octet-stream";
    var badge=SAFE_MIMES[meta.mime]||"MEDIA";
    var rI=await fetch("i.enc");if(!rI.ok)throw new Error("Could not load encrypted file.");
    var iPlain=decryptBlob(key,new Uint8Array(await rI.arrayBuffer()));
    var blob=new Blob([iPlain],{{type:mime}});
    var objUrl=URL.createObjectURL(blob);
    var stage=document.getElementById("stage");
    stage.textContent="";
    var isVid=mime.indexOf("video/")===0;
    var el=document.createElement(isVid?"video":"img");
    el.className="media "+(isVid?"vid":"img")+(meta.nsfw?" blurred":"");
    el.src=objUrl;
    if(isVid){{el.controls=true;el.playsInline=true;}}else{{el.alt=meta.filename||"media";el.title="Click to toggle 100% zoom";el.addEventListener("click",function(){{if(!el.classList.contains("blurred"))stage.classList.toggle("zoomed");}});}}
    stage.appendChild(el);
    if(meta.nsfw){{
      var c=document.createElement("div");c.className="nsfw-curtain";
      var p1=document.createElement("span");p1.className="nsfw-pill";p1.textContent="NSFW";
      var p2=document.createElement("p");p2.textContent="This media is marked sensitive (NSFW).";
      var rb=document.createElement("button");rb.type="button";rb.className="btn accent";rb.textContent="Show media";
      rb.addEventListener("click",function(){{c.remove();el.classList.remove("blurred");}});
      c.appendChild(p1);c.appendChild(p2);c.appendChild(rb);stage.appendChild(c);
    }}
    var title=(meta.title||"").trim();
    if(title){{
      var cap=document.getElementById("caption");cap.textContent=title;cap.style.display="block";
      document.title=title+" · Fora";
    }}
    var dimsEl=document.getElementById("dims");
    if(meta.width&&meta.height)dimsEl.textContent=meta.width+"×"+meta.height;
    if(!isVid)el.addEventListener("load",function(){{if(el.naturalWidth&&el.naturalHeight)dimsEl.textContent=el.naturalWidth+"×"+el.naturalHeight;}});
    document.getElementById("size").textContent=fmtBytes(meta.total_bytes||iPlain.length);
    document.getElementById("badge").textContent=badge;
    var sf=document.getElementById("save-file");sf.href=objUrl;sf.download=meta.filename||"fora-media";
    document.getElementById("copy-link").onclick=function(){{copyText(pageUrl(keyStr),this);}};
    var savePayload=encodeSavePayload({{cid:CID,k:keyStr,t:title,m:mime,f:meta.filename||"",b:meta.total_bytes||iPlain.length,w:meta.width||0,h:meta.height||0,n:!!meta.nsfw,a:false,ac:0}});
    document.getElementById("save-fora").href="/v1/contract/web/"+FORA_ID+"/#/media/save/"+savePayload;
    st.style.display="none";
    stage.style.display="flex";
    document.getElementById("bar").style.display="flex";
  }}catch(e){{
    msg.textContent=(e&&e.message)?e.message:"Could not decrypt this media.";
    kf.style.display="flex";
  }}
}}
document.getElementById("key-submit").addEventListener("click",function(){{
  var v=document.getElementById("key-input").value.trim();
  if(v)unlock(v);
}});
unlock(getHashKey());
}})();
</script>
</body>
</html>
"##
    )
}

/// Self-contained HTML gallery viewer for a multi-media standalone Album (both public and encrypted).
/// Supports responsive grid, click-to-lightbox with Prev/Next keyboard arrows, individual file downloads,
/// per-item `Copy raw link` (public albums only), NSFW curtain, `Copy link`, and `Save to Fora`.
fn render_album_html(
    contract_id: &str,
    fora_container_id: Option<&str>,
    public_manifest: Option<&AlbumManifestV1>,
) -> String {
    let fora_id = fora_container_id.unwrap_or(fora_media_page_core::OFFICIAL_FORA_CONTAINER_ID);
    let encrypted = public_manifest.is_none();
    let js_cid = serde_json::to_string(contract_id).unwrap_or_else(|_| "\"\"".to_string());
    let js_fora_id = serde_json::to_string(fora_id).unwrap_or_else(|_| "\"\"".to_string());
    let esc_fora_id = escape_html_text(fora_id);
    let js_pub_manifest = match public_manifest {
        Some(m) => serde_json::to_string(m)
            .unwrap_or_else(|_| "null".to_string())
            .replace("</", "<\\/"),
        None => "null".to_string(),
    };
    let doc_title = match public_manifest {
        Some(m) if !m.title.trim().is_empty() => format!("{} · Fora Album", escape_html_text(m.title.trim())),
        Some(_) => "Fora Album".to_string(),
        None => "Encrypted Album · Fora".to_string(),
    };
    let crypto_script = if encrypted { CHACHA20_POLY1305_JS } else { r#"
function bytesToB64u(bytes){
  var s="";for(var i=0;i<bytes.length;i++)s+=String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
"# };

    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{doc_title}</title>
<style>
:root{{--bg:#0d0e11;--panel:#15171c;--border:#272a33;--text:#eceff4;--muted:#9aa1b0;--accent:#4da3ff;--accent-h:#6bb4ff;--green:#22c55e;--amber:#f59e0b;--btn:#1c1f26;--btn-h:#262a34}}
@media(prefers-color-scheme:light){{:root{{--bg:#f4f5f7;--panel:#ffffff;--border:#dcdfe6;--text:#181a1f;--muted:#5c6370;--accent:#006be6;--accent-h:#0057bd;--green:#16a34a;--amber:#d97706;--btn:#eef0f4;--btn-h:#e2e5ec}}}}
*{{box-sizing:border-box}}
html,body{{margin:0;padding:0;min-height:100%;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
body{{display:flex;flex-direction:column;align-items:center;padding:20px 14px 32px;gap:16px}}
.wrap{{width:100%;max-width:1100px;display:flex;flex-direction:column;gap:14px}}
.hdr{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:12px 14px;border-radius:12px;background:var(--panel);border:1px solid var(--border)}}
.hdr h1{{margin:0;font-size:16px;font-weight:700;word-break:break-word}}
.sub{{font-size:12px;color:var(--muted);display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:2px}}
.dot{{width:8px;height:8px;border-radius:50%;background:var(--green);display:inline-block}}
.dot.enc{{background:var(--amber)}}
.actions{{display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap}}
.btn{{cursor:pointer;display:inline-flex;align-items:center;gap:5px;padding:6px 11px;border-radius:8px;background:var(--btn);border:1px solid var(--border);color:var(--text);font-size:12px;font-weight:500;text-decoration:none}}
.btn:hover{{background:var(--btn-h);border-color:var(--accent)}}
.btn.accent{{background:var(--accent);border-color:var(--accent);color:#fff}}
.btn.accent:hover{{background:var(--accent-h)}}
.status-card{{max-width:440px;width:94vw;margin:24px auto;padding:18px;border-radius:14px;background:var(--panel);border:1px solid var(--border);text-align:center;display:flex;flex-direction:column;gap:10px;font-size:13px}}
.key-row{{display:flex;gap:8px}}
.key-row input{{flex:1;min-width:0;padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-family:ui-monospace,monospace;font-size:12px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}}
.card{{border-radius:12px;border:1px solid var(--border);background:var(--panel);overflow:hidden;display:flex;flex-direction:column}}
.thumb-box{{position:relative;aspect-ratio:4/3;background:#000;display:flex;align-items:center;justify-content:center;cursor:pointer;overflow:hidden}}
.thumb-box img,.thumb-box video{{width:100%;height:100%;object-fit:contain;display:block}}
.blurred{{filter:blur(24px);transform:scale(1.06)}}
.badge{{position:absolute;bottom:6px;right:6px;padding:2px 6px;border-radius:6px;background:rgba(0,0,0,.78);color:#fff;font-family:ui-monospace,monospace;font-size:10px}}
.meta{{padding:9px 10px;display:flex;flex-direction:column;gap:6px;font-size:12px}}
.cap{{margin:0;color:var(--text);word-break:break-word;line-height:1.35}}
.row{{display:flex;align-items:center;gap:6px;flex-wrap:wrap}}
.lb{{position:fixed;inset:0;z-index:100;background:rgba(0,0,0,.92);display:none;flex-direction:column;align-items:center;justify-content:center;padding:16px;gap:12px}}
.lb.open{{display:flex}}
.lb-media{{max-width:94vw;max-height:78vh;object-fit:contain;border-radius:8px;background:#000}}
.lb-bar{{display:flex;align-items:center;gap:8px;flex-wrap:wrap;justify-content:center;color:#fff;font-size:12px}}
.nsfw-banner{{padding:12px 14px;border-radius:12px;border:1px solid rgba(220,38,38,.45);background:rgba(220,38,38,.12);display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;font-size:12.5px}}
.fora-links{{font-size:12.5px;text-align:center;margin-top:8px}}
.brand{{color:var(--accent);text-decoration:underline;text-underline-offset:4px}}
</style>
</head>
<body>
<div id="status" class="status-card" style="display:none">
  <div id="status-msg"></div>
  <div id="key-form" class="key-row" style="display:none">
    <input id="key-input" type="password" placeholder="Paste decryption key">
    <button type="button" id="key-submit" class="btn accent">Unlock</button>
  </div>
</div>
<div id="app" class="wrap" style="display:none">
  <div class="hdr">
    <div>
      <h1 id="album-title">Fora Album</h1>
      <div class="sub"><span id="dot" class="dot"></span><span id="album-sub"></span></div>
    </div>
    <div class="actions">
      <button type="button" id="copy-link" class="btn">Copy link</button>
      <a id="save-fora" class="btn accent" href="/v1/contract/web/{esc_fora_id}/#/media" target="_top" rel="noopener">Save to Fora</a>
    </div>
  </div>
  <div id="nsfw-banner" class="nsfw-banner" style="display:none">
    <span><strong>NSFW</strong> · This album is marked sensitive.</span>
    <button type="button" id="nsfw-reveal" class="btn accent">Show all media</button>
  </div>
  <div id="grid" class="grid"></div>
  <div class="fora-links"><a class="brand" href="/v1/contract/web/{esc_fora_id}/#/" target="_top" rel="noopener">Fora — decentralized forums &amp; imageboards on Freenet</a></div>
</div>
<div id="lb" class="lb">
  <div id="lb-slot"></div>
  <div class="lb-bar">
    <button type="button" id="lb-prev" class="btn">← Prev</button>
    <span id="lb-info"></span>
    <button type="button" id="lb-next" class="btn">Next →</button>
    <a id="lb-save" class="btn" href="#" download>Save</a>
    <button type="button" id="lb-raw" class="btn" style="display:none">Copy raw</button>
    <button type="button" id="lb-close" class="btn">Close</button>
  </div>
</div>
<script>
(function(){{
{crypto_script}
var CID={js_cid},FORA_ID={js_fora_id},ENCRYPTED={encrypted},PUB_MANIFEST={js_pub_manifest};
var SAFE_MIMES={{"image/png":"PNG","image/jpeg":"JPEG","image/webp":"WEBP","image/gif":"GIF","image/avif":"AVIF","video/webm":"WEBM","video/mp4":"MP4","video/ogg":"OGV","video/quicktime":"MOV"}};
var resolved=[],curIdx=0,revealed=false,activeKey="";
function fmtBytes(n){{return n<1024?(n+" B"):n<1048576?((n/1024).toFixed(1)+" KiB"):((n/1048576).toFixed(2)+" MiB");}}
function getHashKey(){{
  var h=(location.hash||"").replace(/^#/,"");
  var m=h.match(/(?:^|&)k=([A-Za-z0-9_-]{{40,48}})/);
  if(m)return m[1];
  if(/^[A-Za-z0-9_-]{{43}}$/.test(h))return h;
  return "";
}}
function baseUrl(){{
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
function copyText(txt,btn){{
  var prev=btn.textContent;
  function flash(){{btn.textContent="Copied!";setTimeout(function(){{btn.textContent=prev;}},1400);}}
  if(navigator.clipboard&&navigator.clipboard.writeText){{navigator.clipboard.writeText(txt).then(flash,function(){{fallbackCopy(txt,flash);}});}}else{{fallbackCopy(txt,flash);}}
}}
function fallbackCopy(txt,cb){{
  try{{var ta=document.createElement("textarea");ta.value=txt;ta.style.position="fixed";ta.style.opacity="0";document.body.appendChild(ta);ta.focus();ta.select();document.execCommand("copy");document.body.removeChild(ta);cb();}}catch(_){{}}
}}
function openLb(idx){{
  if(!resolved.length)return;
  curIdx=(idx+resolved.length)%resolved.length;
  var it=resolved[curIdx],slot=document.getElementById("lb-slot");
  slot.textContent="";
  var el=document.createElement(it.isVid?"video":"img");
  el.className="lb-media";el.src=it.url;
  if(it.isVid){{el.controls=true;el.playsInline=true;el.autoplay=true;}}else{{el.alt=it.filename;}}
  slot.appendChild(el);
  document.getElementById("lb-info").textContent=(curIdx+1)+" / "+resolved.length+(it.caption?(" · "+it.caption):"");
  var sv=document.getElementById("lb-save");sv.href=it.url;sv.download=it.filename;
  var rb=document.getElementById("lb-raw");
  if(!ENCRYPTED){{rb.style.display="";rb.onclick=function(){{copyText(baseUrl()+it.file,rb);}};}}else{{rb.style.display="none";}}
  document.getElementById("lb").classList.add("open");
}}
document.getElementById("lb-prev").onclick=function(){{openLb(curIdx-1);}};
document.getElementById("lb-next").onclick=function(){{openLb(curIdx+1);}};
document.getElementById("lb-close").onclick=function(){{document.getElementById("lb").classList.remove("open");document.getElementById("lb-slot").textContent="";}};
document.getElementById("lb").addEventListener("click",function(e){{if(e.target===this)document.getElementById("lb-close").click();}});
document.addEventListener("keydown",function(e){{
  if(!document.getElementById("lb").classList.contains("open"))return;
  if(e.key==="Escape")document.getElementById("lb-close").click();
  if(e.key==="ArrowLeft")openLb(curIdx-1);
  if(e.key==="ArrowRight")openLb(curIdx+1);
}});
function renderManifest(manifest,urls){{
  var title=(manifest.title||"").trim()||"Fora Album";
  document.title=title+" · Fora";
  document.getElementById("album-title").textContent=title;
  var totalB=manifest.items.reduce(function(a,x){{return a+(x.bytes||0);}},0);
  document.getElementById("dot").className=ENCRYPTED?"dot enc":"dot";
  document.getElementById("album-sub").textContent=(ENCRYPTED?"Encrypted · ":"")+"Served from Freenet · "+manifest.items.length+" item(s) · "+fmtBytes(totalB);
  var linkUrl=baseUrl()+(activeKey?("#k="+activeKey):"");
  document.getElementById("copy-link").onclick=function(){{copyText(linkUrl,this);}};
  var saveObj={{cid:CID,k:activeKey||null,t:(manifest.title||"").trim(),m:manifest.items[0]?manifest.items[0].mime:"image/webp",f:manifest.items[0]?manifest.items[0].filename:"album",b:totalB,w:0,h:0,n:!!manifest.nsfw,a:true,ac:manifest.items.length}};
  var payload=bytesToB64u(new TextEncoder().encode(JSON.stringify(saveObj)));
  document.getElementById("save-fora").href="/v1/contract/web/"+FORA_ID+"/#/media/save/"+payload;
  revealed=!manifest.nsfw;
  if(manifest.nsfw){{
    var nb=document.getElementById("nsfw-banner");nb.style.display="flex";
    document.getElementById("nsfw-reveal").onclick=function(){{
      revealed=true;nb.style.display="none";
      document.querySelectorAll(".blurred").forEach(function(n){{n.classList.remove("blurred");}});
    }};
  }}
  resolved=manifest.items.map(function(it,idx){{
    var mime=SAFE_MIMES[it.mime]?it.mime:"application/octet-stream";
    return{{file:it.file,filename:it.filename||("item-"+(idx+1)),mime:mime,badge:SAFE_MIMES[it.mime]||"MEDIA",caption:(it.caption||"").trim(),bytes:it.bytes||0,isVid:mime.indexOf("video/")===0,url:urls[idx]}};
  }});
  var grid=document.getElementById("grid");grid.textContent="";
  resolved.forEach(function(it,idx){{
    var card=document.createElement("div");card.className="card";
    var box=document.createElement("div");box.className="thumb-box";
    var mEl=document.createElement(it.isVid?"video":"img");
    mEl.src=it.url;if(!revealed)mEl.classList.add("blurred");
    if(it.isVid){{mEl.muted=true;mEl.preload="metadata";}}else{{mEl.loading="lazy";mEl.alt=it.filename;}}
    box.appendChild(mEl);
    var bg=document.createElement("span");bg.className="badge";bg.textContent=it.badge+" · "+fmtBytes(it.bytes);
    box.appendChild(bg);
    box.onclick=function(){{if(revealed)openLb(idx);}};
    card.appendChild(box);
    var meta=document.createElement("div");meta.className="meta";
    if(it.caption){{var p=document.createElement("p");p.className="cap";p.textContent=it.caption;meta.appendChild(p);}}
    var row=document.createElement("div");row.className="row";
    var openB=document.createElement("button");openB.type="button";openB.className="btn";openB.textContent="View";openB.onclick=function(){{if(revealed)openLb(idx);}};
    var dlA=document.createElement("a");dlA.className="btn";dlA.href=it.url;dlA.download=it.filename;dlA.textContent="Save";
    row.appendChild(openB);row.appendChild(dlA);
    if(!ENCRYPTED){{
      var rawB=document.createElement("button");rawB.type="button";rawB.className="btn";rawB.textContent="Copy raw";
      rawB.onclick=function(){{copyText(baseUrl()+it.file,rawB);}};
      row.appendChild(rawB);
    }}
    meta.appendChild(row);card.appendChild(meta);grid.appendChild(card);
  }});
  document.getElementById("status").style.display="none";
  document.getElementById("app").style.display="flex";
}}
async function startEncrypted(keyStr){{
  var st=document.getElementById("status"),msg=document.getElementById("status-msg"),kf=document.getElementById("key-form");
  st.style.display="flex";
  if(!keyStr){{
    msg.textContent="This album is end-to-end encrypted. Open the full link containing #k=... or paste the key below.";
    kf.style.display="flex";return;
  }}
  kf.style.display="none";msg.textContent="Decrypting album in your browser…";
  try{{
    var key=b64uToBytes(keyStr);if(key.length!==32)throw new Error("Key must be 32 bytes.");
    var rM=await fetch("m.enc");if(!rM.ok)throw new Error("Could not load album metadata.");
    var manifest=JSON.parse(new TextDecoder().decode(decryptBlob(key,new Uint8Array(await rM.arrayBuffer()))));
    var urls=[];
    for(var i=0;i<manifest.items.length;i++){{
      msg.textContent="Decrypting item "+(i+1)+" / "+manifest.items.length+"…";
      var it=manifest.items[i];
      var rF=await fetch(it.file);if(!rF.ok)throw new Error("Could not load item "+(i+1));
      var plain=decryptBlob(key,new Uint8Array(await rF.arrayBuffer()));
      var mime=SAFE_MIMES[it.mime]?it.mime:"application/octet-stream";
      urls.push(URL.createObjectURL(new Blob([plain],{{type:mime}})));
    }}
    activeKey=keyStr;
    renderManifest(manifest,urls);
  }}catch(e){{
    msg.textContent=(e&&e.message)?e.message:"Could not decrypt album.";
    kf.style.display="flex";
  }}
}}
document.getElementById("key-submit").addEventListener("click",function(){{
  var v=document.getElementById("key-input").value.trim();if(v)startEncrypted(v);
}});
if(ENCRYPTED){{startEncrypted(getHashKey());}}else if(PUB_MANIFEST){{
  renderManifest(PUB_MANIFEST,PUB_MANIFEST.items.map(function(it){{return it.file;}}));
}}
}})();
</script>
</body>
</html>
"##
    )
}

// ---------------------------------------------------------------------------
// Save-to-Fora URL payload + Standalone URL bookmark parser + Export / Import JSON
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SaveMediaPayload {
    pub cid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k: Option<String>,
    #[serde(default)]
    pub t: String,
    #[serde(default)]
    pub m: String,
    #[serde(default)]
    pub f: String,
    #[serde(default)]
    pub b: u64,
    #[serde(default)]
    pub w: u32,
    #[serde(default)]
    pub h: u32,
    #[serde(default)]
    pub n: bool,
    #[serde(default)]
    pub a: bool,
    #[serde(default)]
    pub ac: u32,
}

fn is_valid_contract_id_str(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 32
        && t.len() <= 54
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l'))
}

fn sanitize_saved_mime(mime: &str) -> String {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/png" | "image/jpeg" | "image/webp" | "image/gif" | "image/avif"
        | "video/webm" | "video/mp4" | "video/ogg" | "video/quicktime" => base,
        _ => "image/webp".to_string(),
    }
}

pub fn encode_save_media_payload(payload: &SaveMediaPayload) -> Result<String, String> {
    let bytes = serde_json::to_vec(payload).map_err(|e| format!("Encode failed: {e}"))?;
    Ok(B64_URL.encode(bytes))
}

pub fn decode_save_media_payload(encoded: &str) -> Result<LocalMediaShareRecord, String> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("Invalid saved media link payload.".to_string());
    }
    let raw = B64_URL
        .decode(trimmed)
        .map_err(|_| "Could not decode saved media payload.".to_string())?;
    let p: SaveMediaPayload =
        serde_json::from_slice(&raw).map_err(|_| "Invalid saved media payload JSON.".to_string())?;
    if !is_valid_contract_id_str(&p.cid) {
        return Err("Invalid Freenet contract ID.".to_string());
    }
    let key = match p.k.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => {
            let decoded = B64_URL
                .decode(k)
                .map_err(|_| "Invalid encryption key in link.".to_string())?;
            if decoded.len() != 32 {
                return Err("Encryption key must be 32 bytes.".to_string());
            }
            Some(k.to_string())
        }
        None => None,
    };
    let mime = sanitize_saved_mime(&p.m);
    let asset = standalone_asset_filename(&mime, &p.f);
    let filename = sanitize_download_filename(&p.f, asset);
    let title: String = p.t.trim().chars().take(120).collect();
    Ok(LocalMediaShareRecord {
        contract_id: p.cid.trim().to_string(),
        sha256_hex: String::new(),
        filename,
        mime,
        total_bytes: p.b,
        width: p.w,
        height: p.h,
        title,
        nsfw: p.n,
        created_at_ms: now_unix_ms(),
        thumb_webp_b64: None,
        source_route: None,
        source_label: None,
        encryption_key_b64: key,
        is_album: p.a,
        album_count: if p.a { p.ac.max(1) } else { 0 },
    })
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parse any Fora standalone media URL (gateway URL, `freenet.org/open/#<cid>/`,
/// encrypted `#k=<key>` link, or bare contract ID) into a `LocalMediaShareRecord`.
pub fn parse_standalone_media_url(
    input: &str,
    custom_title: &str,
    mark_as_album: bool,
) -> Result<LocalMediaShareRecord, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Paste a Freenet media link or contract ID.".to_string());
    }

    // Extract contract ID from `/v1/contract/web/<cid>`, `freenet.org/open/#<cid>`, or bare CID.
    let cid = extract_container_id_from_pathname(trimmed)
        .or_else(|| {
            if let Some(pos) = trimmed.find("freenet.org/open/#") {
                let rest = &trimmed[pos + "freenet.org/open/#".len()..];
                let candidate = rest
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or("")
                    .trim();
                if is_valid_contract_id_str(candidate) {
                    return Some(candidate.to_string());
                }
            }
            None
        })
        .or_else(|| {
            let candidate = trimmed.split(['/', '?', '#']).next().unwrap_or("").trim();
            if is_valid_contract_id_str(candidate) {
                Some(candidate.to_string())
            } else {
                None
            }
        })
        .ok_or_else(|| "Could not find a valid Freenet contract ID in that link.".to_string())?;

    if !is_valid_contract_id_str(&cid) {
        return Err("Invalid Freenet contract ID.".to_string());
    }

    // Optional encryption key from `#k=<base64url>` or `&k=<base64url>`.
    let mut enc_key: Option<String> = None;
    for marker in ["#k=", "&k=", "?k="] {
        if let Some(pos) = trimmed.find(marker) {
            let rest = &trimmed[pos + marker.len()..];
            let cand = rest.split(['&', '#', ' ', '\t', '\n']).next().unwrap_or("").trim();
            if let Ok(raw) = B64_URL.decode(cand) {
                if raw.len() == 32 {
                    enc_key = Some(cand.to_string());
                    break;
                }
            }
        }
    }

    // Optional `?t=...` title from canonical URL if user left custom title blank.
    let mut parsed_title = custom_title.trim().to_string();
    if parsed_title.is_empty() {
        if let Some(q_pos) = trimmed.find('?') {
            let q_part = trimmed[q_pos + 1..].split('#').next().unwrap_or("");
            for pair in q_part.split('&') {
                if let Some(val) = pair.strip_prefix("t=") {
                    parsed_title = percent_decode_utf8(val).trim().chars().take(120).collect();
                    break;
                }
            }
        }
    }

    // Optional asset extension hint if a raw asset URL (`.../i.png`) was pasted.
    let mut mime = "image/webp".to_string();
    let mut filename = format!("fora-{}.webp", &cid[..8.min(cid.len())]);
    let path_only = trimmed.split(['?', '#']).next().unwrap_or("");
    for (suffix, m, ext) in [
        ("/i.png", "image/png", "png"),
        ("/i.jpg", "image/jpeg", "jpg"),
        ("/i.webp", "image/webp", "webp"),
        ("/i.gif", "image/gif", "gif"),
        ("/i.avif", "image/avif", "avif"),
        ("/i.webm", "video/webm", "webm"),
        ("/i.mp4", "video/mp4", "mp4"),
        ("/i.mov", "video/quicktime", "mov"),
        ("/i.ogv", "video/ogg", "ogv"),
    ] {
        if path_only.ends_with(suffix) {
            mime = m.to_string();
            filename = format!("fora-{}.{ext}", &cid[..8.min(cid.len())]);
            break;
        }
    }

    Ok(LocalMediaShareRecord {
        contract_id: cid,
        sha256_hex: String::new(),
        filename,
        mime,
        total_bytes: 0,
        width: 0,
        height: 0,
        title: parsed_title.chars().take(120).collect(),
        nsfw: false,
        created_at_ms: now_unix_ms(),
        thumb_webp_b64: None,
        source_route: None,
        source_label: None,
        encryption_key_b64: enc_key,
        is_album: mark_as_album,
        album_count: if mark_as_album { 1 } else { 0 },
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MediaListExportEnvelope {
    #[serde(default)]
    schema: String,
    #[serde(default)]
    shares: Vec<LocalMediaShareRecord>,
    #[serde(default)]
    removed_contracts: BTreeMap<String, i64>,
}

/// Export the user's private `MEDIA_SHARES` list (including encrypted link keys and albums,
/// omitting bulky local thumbnails) as formatted portable JSON.
pub fn export_media_shares_json() -> String {
    let cur = MEDIA_SHARES.peek().clone();
    export_media_shares_store_json(&cur)
}

pub fn export_media_shares_store_json(store: &LocalMediaSharesStore) -> String {
    let shares: Vec<LocalMediaShareRecord> = store
        .shares
        .iter()
        .map(|r| {
            let mut c = r.clone();
            c.thumb_webp_b64 = None;
            c
        })
        .collect();
    let env = MediaListExportEnvelope {
        schema: "fora-media-list-v1".to_string(),
        shares,
        removed_contracts: BTreeMap::new(),
    };
    serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{\"schema\":\"fora-media-list-v1\",\"shares\":[]}".to_string())
}

/// Parse an exported JSON media list and return validated records ready to merge.
pub fn parse_media_shares_import_json(raw: &str) -> Result<Vec<LocalMediaShareRecord>, String> {
    let env: MediaListExportEnvelope = serde_json::from_str(raw.trim())
        .map_err(|e| format!("Invalid media list JSON: {e}"))?;
    let mut valid = Vec::new();
    for mut rec in env.shares {
        if !is_valid_contract_id_str(&rec.contract_id) {
            continue;
        }
        if let Some(ref k) = rec.encryption_key_b64 {
            if B64_URL.decode(k.trim()).map(|b| b.len() != 32).unwrap_or(true) {
                continue;
            }
        }
        rec.title = rec.title.trim().chars().take(120).collect();
        rec.thumb_webp_b64 = None;
        if rec.created_at_ms == 0 {
            rec.created_at_ms = now_unix_ms();
        }
        valid.push(rec);
    }
    if valid.is_empty() {
        return Err("No valid media entries found in that file.".to_string());
    }
    Ok(valid)
}

/// Non-destructively import a portable JSON media list into `MEDIA_SHARES` (and sync to Vault).
pub fn import_media_shares_json(raw: &str) -> Result<usize, String> {
    let incoming = parse_media_shares_import_json(raw)?;
    let count = incoming.len();
    let cur = MEDIA_SHARES.peek().clone();
    // Clear any local removal tombstones for explicitly re-imported entries.
    let mut base = cur;
    for rec in &incoming {
        base.removed_contracts.remove(&rec.contract_id);
    }
    let merged = merge_media_shares_stores(
        &base,
        &LocalMediaSharesStore {
            shares: incoming,
            removed_contracts: BTreeMap::new(),
        },
    );
    *MEDIA_SHARES.write() = merged.clone();
    persist_media_shares_everywhere(merged, true);
    Ok(count)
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
                if existing.encryption_key_b64.is_none() && r.encryption_key_b64.is_some() {
                    existing.encryption_key_b64 = r.encryption_key_b64.clone();
                }
                if r.is_album {
                    existing.is_album = true;
                    existing.album_count = existing.album_count.max(r.album_count);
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
    // Exact match on `(sha256, source_route)` first (never reuse encrypted pages or albums).
    if let Some(exact) = store.shares.iter().find(|r| {
        r.encryption_key_b64.is_none()
            && !r.is_album
            && r.sha256_hex.eq_ignore_ascii_case(sha256_hex_str)
            && r.source_route.as_deref() == public_source_route
    }) {
        return Some(exact.clone());
    }
    // When sharing without a source route (anonymous / direct / private), only reuse
    // an anonymous unencrypted single-file share (`source_route.is_none()`).
    if public_source_route.is_none() {
        return store
            .shares
            .iter()
            .find(|r| {
                r.encryption_key_b64.is_none()
                    && !r.is_album
                    && r.sha256_hex.eq_ignore_ascii_case(sha256_hex_str)
                    && r.source_route.is_none()
            })
            .cloned();
    }
    None
}

// ---------------------------------------------------------------------------
// Browser-side standalone web-container publisher
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
async fn publish_burn_key_web_container<F>(
    files: Vec<(String, Vec<u8>)>,
    mut on_progress: F,
) -> Result<String, String>
where
    F: FnMut(&'static str),
{
    use crate::util::site_mirror::{
        build_web_container_state, clear_mirror_put_waiter, compute_web_container_contract_id,
        fetch_verified_web_contract_wasm, register_mirror_put_waiter,
    };
    use ed25519_dalek::SigningKey;
    use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
    use freenet_stdlib::prelude::{
        ContractCode, ContractContainer, ContractWasmAPIVersion, RelatedContracts, WrappedContract,
        WrappedState,
    };
    use std::time::Duration;
    use zeroize::Zeroize;

    on_progress("Preparing Freenet web container…");
    let web_contract_wasm = fetch_verified_web_contract_wasm().await?;

    let mut sk_bytes = [0u8; 32];
    getrandom::getrandom(&mut sk_bytes)
        .map_err(|e| format!("Failed to generate ephemeral burn-key: {e}"))?;
    let signing_key = SigningKey::from_bytes(&sk_bytes);
    sk_bytes.zeroize();
    let verifying_key = signing_key.verifying_key();

    let (contract_key, contract_id) =
        compute_web_container_contract_id(&web_contract_wasm, &verifying_key);
    let instance_id = *contract_key.id();

    // Substitute the real contract_id placeholder in `index.html` if present.
    let mut final_files = files;
    if let Some((_, html_bytes)) = final_files.iter_mut().find(|(n, _)| n == "index.html") {
        if let Ok(s) = String::from_utf8(html_bytes.clone()) {
            if s.contains("__FORA_CID_PLACEHOLDER__") {
                *html_bytes = s.replace("__FORA_CID_PLACEHOLDER__", &contract_id).into_bytes();
            }
        }
    }

    on_progress("Packaging standalone page…");
    let refs: Vec<(&str, &[u8])> = final_files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let archive_tar_xz = assemble_single_block_tar_xz(&refs)?;
    let state_bytes = build_web_container_state(&signing_key, 1, &archive_tar_xz)?;
    drop(signing_key);

    on_progress("Publishing to Freenet network…");
    let rx = register_mirror_put_waiter(instance_id);

    let contract_container = ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(
            std::sync::Arc::new(ContractCode::from(web_contract_wasm)),
            Parameters::from(verifying_key.to_bytes().to_vec()),
        ),
    ));
    let put_request = ClientRequest::ContractOp(ContractRequest::Put {
        contract: contract_container,
        state: WrappedState::new(state_bytes),
        related_contracts: RelatedContracts::new(),
        subscribe: false,
        blocking_subscribe: false,
    });

    if let Err(err) = crate::components::app::send_client_request(put_request).await {
        clear_mirror_put_waiter(&instance_id);
        return Err(format!(
            "Failed to send publish request to Freenet node: {err}"
        ));
    }

    use futures::future::{select, Either};
    let timeout = futures_timer::Delay::new(Duration::from_secs(60));
    futures::pin_mut!(rx);
    futures::pin_mut!(timeout);
    match select(rx, timeout).await {
        Either::Left((Ok(Ok(())), _)) => Ok(contract_id),
        Either::Left((Ok(Err(e)), _)) => Err(e),
        Either::Left((Err(_), _)) => Err("Publish response channel closed unexpectedly.".to_string()),
        Either::Right((_, _)) => {
            clear_mirror_put_waiter(&instance_id);
            Err(
                "Timed out waiting for Freenet node confirmation (60s). Check node connection and try again."
                    .to_string(),
            )
        }
    }
}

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

    // Encrypted standalone page: fresh random ChaCha20-Poly1305 key kept only in `#k=`,
    // zero plaintext metadata in container, zero raw link, zero canonical dedup.
    if req.encrypt {
        use zeroize::Zeroize;
        on_progress("Encrypting media client-side…");
        let (mut key, key_b64) = generate_random_media_key()?;
        let meta = EncryptedSingleMetaV1 {
            filename: dl_filename.clone(),
            mime: fmt.mime.to_string(),
            title: req.title.trim().chars().take(120).collect(),
            width: req.width,
            height: req.height,
            total_bytes: req.bytes.len() as u64,
            nsfw: req.nsfw,
        };
        let meta_json =
            serde_json::to_vec(&meta).map_err(|e| format!("Failed to serialize metadata: {e}"))?;
        let meta_enc = encrypt_media_blob_chacha20(&key, &meta_json)?;
        let media_enc = encrypt_media_blob_chacha20(&key, &req.bytes)?;
        key.zeroize();

        let fora_cid = current_fora_container_id();
        let html =
            render_encrypted_standalone_html("__FORA_CID_PLACEHOLDER__", fora_cid.as_deref());
        let contract_id = publish_burn_key_web_container(
            vec![
                ("index.html".to_string(), html.into_bytes()),
                ("m.enc".to_string(), meta_enc),
                ("i.enc".to_string(), media_enc),
            ],
            on_progress,
        )
        .await?;

        let now_ms = now_unix_ms();
        let record = LocalMediaShareRecord {
            contract_id: contract_id.clone(),
            sha256_hex: content_sha,
            filename: dl_filename,
            mime: fmt.mime.to_string(),
            total_bytes: req.bytes.len() as u64,
            width: req.width,
            height: req.height,
            title: req.title.trim().chars().take(120).collect(),
            nsfw: req.nsfw,
            created_at_ms: now_ms,
            thumb_webp_b64: req.thumb_webp_b64,
            source_route: None,
            source_label: None,
            encryption_key_b64: Some(key_b64.clone()),
            is_album: false,
            album_count: 0,
        };
        record_media_share(record.clone());
        let local_url = format!("{}#k={key_b64}", standalone_page_local_url(&contract_id));
        let open_url = format!("{}#k={key_b64}", standalone_page_open_url(&contract_id));
        return Ok(StandalonePublishResult {
            record,
            local_url,
            open_url,
            reused: false,
        });
    }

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
            encryption_key_b64: None,
            is_album: false,
            album_count: 0,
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
        encryption_key_b64: None,
        is_album: false,
        album_count: 0,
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

/// Publish a multi-media standalone Album (public or encrypted) as a single
/// immutable burn-key Freenet web-container using `web.contract.wasm`.
#[cfg(target_arch = "wasm32")]
pub async fn publish_standalone_album<F>(
    req: AlbumPublishRequest,
    mut on_progress: F,
) -> Result<StandalonePublishResult, String>
where
    F: FnMut(&'static str),
{
    use zeroize::Zeroize;

    if req.items.is_empty() {
        return Err("Add at least one image or video to create an album.".to_string());
    }
    if req.items.len() > MAX_ALBUM_ITEMS {
        return Err(format!(
            "An album can contain at most {MAX_ALBUM_ITEMS} items."
        ));
    }
    let total_bytes: u64 = req.items.iter().map(|i| i.bytes.len() as u64).sum();
    if total_bytes == 0 {
        return Err("Cannot publish an empty album.".to_string());
    }
    if total_bytes > MAX_ALBUM_TOTAL_BYTES {
        return Err(format!(
            "Total album size exceeds the {} limit.",
            format_human_bytes(MAX_ALBUM_TOTAL_BYTES)
        ));
    }

    let fora_cid = current_fora_container_id();
    let cover_thumb = req.items.iter().find_map(|i| i.thumb_webp_b64.clone());
    let first_mime = req.items[0].mime.clone();
    let first_filename = req.items[0].filename.clone();
    let item_count = req.items.len() as u32;
    let clean_title: String = req.title.trim().chars().take(120).collect();

    let mut manifest_items: Vec<AlbumItemManifestV1> = Vec::with_capacity(req.items.len());
    let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(req.items.len() + 2);
    let enc_key_b64: Option<String>;

    if req.encrypt {
        on_progress("Encrypting album client-side…");
        let (mut key, key_b64) = generate_random_media_key()?;
        for (idx, item) in req.items.iter().enumerate() {
            let fmt = fora_media_page_core::detect_canonical_media_format(&item.bytes).ok_or_else(
                || format!("Unsupported media format for file #{}.", idx + 1),
            )?;
            let dl_name = sanitize_download_filename(&item.filename, fmt.asset_name);
            let enc_name = format!("{idx}.enc");
            let enc_blob = encrypt_media_blob_chacha20(&key, &item.bytes)?;
            manifest_items.push(AlbumItemManifestV1 {
                file: enc_name.clone(),
                filename: dl_name,
                mime: fmt.mime.to_string(),
                caption: item.caption.trim().chars().take(120).collect(),
                width: item.width,
                height: item.height,
                bytes: item.bytes.len() as u64,
            });
            files.push((enc_name, enc_blob));
        }
        let manifest = AlbumManifestV1 {
            title: clean_title.clone(),
            nsfw: req.nsfw,
            items: manifest_items,
        };
        let manifest_json = serde_json::to_vec(&manifest)
            .map_err(|e| format!("Failed to serialize album manifest: {e}"))?;
        let manifest_enc = encrypt_media_blob_chacha20(&key, &manifest_json)?;
        key.zeroize();

        let html = render_album_html("__FORA_CID_PLACEHOLDER__", fora_cid.as_deref(), None);
        files.insert(0, ("index.html".to_string(), html.into_bytes()));
        files.insert(1, ("m.enc".to_string(), manifest_enc));
        enc_key_b64 = Some(key_b64);
    } else {
        for (idx, item) in req.items.iter().enumerate() {
            let fmt = fora_media_page_core::detect_canonical_media_format(&item.bytes).ok_or_else(
                || format!("Unsupported media format for file #{}.", idx + 1),
            )?;
            let dl_name = sanitize_download_filename(&item.filename, fmt.asset_name);
            let asset_name = format!("{idx}.{}", fmt.ext);
            manifest_items.push(AlbumItemManifestV1 {
                file: asset_name.clone(),
                filename: dl_name,
                mime: fmt.mime.to_string(),
                caption: item.caption.trim().chars().take(120).collect(),
                width: item.width,
                height: item.height,
                bytes: item.bytes.len() as u64,
            });
            files.push((asset_name, item.bytes.clone()));
        }
        let manifest = AlbumManifestV1 {
            title: clean_title.clone(),
            nsfw: req.nsfw,
            items: manifest_items,
        };
        let html = render_album_html(
            "__FORA_CID_PLACEHOLDER__",
            fora_cid.as_deref(),
            Some(&manifest),
        );
        files.insert(0, ("index.html".to_string(), html.into_bytes()));
        enc_key_b64 = None;
    }

    let contract_id = publish_burn_key_web_container(files, on_progress).await?;
    let now_ms = now_unix_ms();
    let record = LocalMediaShareRecord {
        contract_id: contract_id.clone(),
        sha256_hex: String::new(),
        filename: first_filename,
        mime: first_mime,
        total_bytes,
        width: 0,
        height: 0,
        title: clean_title,
        nsfw: req.nsfw,
        created_at_ms: now_ms,
        thumb_webp_b64: cover_thumb,
        source_route: None,
        source_label: None,
        encryption_key_b64: enc_key_b64.clone(),
        is_album: true,
        album_count: item_count,
    };
    record_media_share(record.clone());

    let local_url = standalone_record_local_url(&record);
    let open_url = match enc_key_b64 {
        Some(ref k) => format!("{}#k={k}", standalone_page_open_url(&contract_id)),
        None => standalone_page_open_url(&contract_id),
    };
    Ok(StandalonePublishResult {
        record,
        local_url,
        open_url,
        reused: false,
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn publish_standalone_album<F>(
    _req: AlbumPublishRequest,
    _on_progress: F,
) -> Result<StandalonePublishResult, String>
where
    F: FnMut(&'static str),
{
    Err("Album publishing requires running inside a browser".to_string())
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

    #[test]
    fn chacha20_rust_encrypt_and_pure_js_decrypt_match_byte_for_byte() {
        let (key, key_b64) = generate_random_media_key().expect("key");
        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0x42],
            b"hello encrypted Freenet media!".to_vec(),
            (0..=255u8).collect(),
            (0..70_000usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect(),
        ];

        let mut cases_json = Vec::new();
        for p in &payloads {
            let enc = encrypt_media_blob_chacha20(&key, p).expect("encrypt");
            assert_eq!(enc.len(), 12 + p.len() + 16);
            cases_json.push(serde_json::json!({
                "plain": B64_URL.encode(p),
                "blob": B64_URL.encode(&enc),
            }));
        }

        let input_json = serde_json::json!({
            "key": key_b64,
            "cases": cases_json,
        })
        .to_string();

        let js_harness = format!(
            r#"
{CHACHA20_POLY1305_JS}
const fs = require('fs');
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
const key = b64uToBytes(data.key);
for (let i = 0; i < data.cases.length; i++) {{
  const expected = b64uToBytes(data.cases[i].plain);
  const blob = b64uToBytes(data.cases[i].blob);
  const actual = decryptBlob(key, blob);
  if (actual.length !== expected.length) throw new Error("len mismatch case " + i);
  for (let j = 0; j < expected.length; j++) {{
    if (actual[j] !== expected[j]) throw new Error("byte mismatch case " + i + " at " + j);
  }}
  // Tamper one tag byte and confirm authentication failure.
  const tampered = new Uint8Array(blob);
  tampered[tampered.length - 1] ^= 0x01;
  let threw = false;
  try {{ decryptBlob(key, tampered); }} catch (_) {{ threw = true; }}
  if (!threw) throw new Error("tampered tag accepted case " + i);
}}
console.log("OK");
"#
        );

        if let Ok(mut child) = std::process::Command::new("node")
            .args(["-e", &js_harness])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(input_json.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "Node ChaCha20-Poly1305 cross-check failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "OK");
        }
    }

    #[test]
    fn encrypted_standalone_and_album_html_have_zero_plaintext_leaks() {
        let enc_html = render_encrypted_standalone_html(
            "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1",
            Some("BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW"),
        );
        assert!(enc_html.contains("Encrypted Media"));
        assert!(enc_html.contains("Save to Fora"));
        assert!(enc_html.contains("/#/media/save/"));
        assert!(!enc_html.contains("Copy raw"));

        let pub_manifest = AlbumManifestV1 {
            title: "Holiday <2026>".to_string(),
            nsfw: true,
            items: vec![AlbumItemManifestV1 {
                file: "0.webp".to_string(),
                filename: "photo.webp".to_string(),
                mime: "image/webp".to_string(),
                caption: "Beach".to_string(),
                width: 800,
                height: 600,
                bytes: 4096,
            }],
        };
        let pub_album = render_album_html(
            "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1",
            Some("BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW"),
            Some(&pub_manifest),
        );
        assert!(pub_album.contains("Holiday &lt;2026&gt;"));
        assert!(pub_album.contains("Copy raw"));
        assert!(pub_album.contains("Save to Fora"));

        let enc_album = render_album_html(
            "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1",
            Some("BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW"),
            None,
        );
        assert!(enc_album.contains("Encrypted Album"));
        assert!(!enc_album.contains("Holiday"));
        assert!(enc_album.contains("m.enc"));
    }

    #[test]
    fn save_media_payload_and_url_parser_validate_and_preserve_keys() {
        let (_, key_b64) = generate_random_media_key().unwrap();
        let cid = "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1";

        let encoded = encode_save_media_payload(&SaveMediaPayload {
            cid: cid.to_string(),
            k: Some(key_b64.clone()),
            t: "Secret Photo".to_string(),
            m: "image/svg+xml".to_string(), // must be sanitized to safe raster MIME
            f: "clip.webp".to_string(),
            b: 12345,
            w: 640,
            h: 480,
            n: true,
            a: true,
            ac: 4,
        })
        .unwrap();
        let rec = decode_save_media_payload(&encoded).unwrap();
        assert_eq!(rec.contract_id, cid);
        assert_eq!(rec.encryption_key_b64.as_deref(), Some(key_b64.as_str()));
        assert_eq!(rec.mime, "image/webp");
        assert!(rec.is_album);
        assert_eq!(rec.album_count, 4);
        assert!(rec.nsfw);

        // Reject invalid contract ID or invalid key length.
        let bad_cid = encode_save_media_payload(&SaveMediaPayload {
            cid: "short".to_string(),
            k: None,
            t: String::new(),
            m: "image/png".to_string(),
            f: String::new(),
            b: 0,
            w: 0,
            h: 0,
            n: false,
            a: false,
            ac: 0,
        })
        .unwrap();
        assert!(decode_save_media_payload(&bad_cid).is_err());

        // URL parser handles gateway URL with `#k=`, canonical `?t=`, and `freenet.org/open/#...`.
        let parsed_enc = parse_standalone_media_url(
            &format!("http://127.0.0.1:7509/v1/contract/web/{cid}/#k={key_b64}"),
            "Private Clip",
            false,
        )
        .unwrap();
        assert_eq!(parsed_enc.contract_id, cid);
        assert_eq!(parsed_enc.encryption_key_b64.as_deref(), Some(key_b64.as_str()));
        assert_eq!(parsed_enc.title, "Private Clip");

        let parsed_pub = parse_standalone_media_url(
            &format!("https://freenet.org/open/#{cid}/?t=Hello+World"),
            "",
            false,
        )
        .unwrap();
        assert_eq!(parsed_pub.contract_id, cid);
        assert_eq!(parsed_pub.title, "Hello World");
        assert!(parsed_pub.encryption_key_b64.is_none());
    }

    #[test]
    fn export_and_import_media_list_roundtrips_encrypted_keys_and_albums() {
        let (_, key_b64) = generate_random_media_key().unwrap();
        let store = LocalMediaSharesStore {
            shares: vec![LocalMediaShareRecord {
                contract_id: "H1tMEWJHrcNqmNC2JDSCMKoprvujurLTkLU1ixP4Y2V1".to_string(),
                sha256_hex: String::new(),
                filename: "0.webp".to_string(),
                mime: "image/webp".to_string(),
                total_bytes: 99_000,
                width: 0,
                height: 0,
                title: "My Encrypted Album".to_string(),
                nsfw: false,
                created_at_ms: 1_700_000_000_000,
                thumb_webp_b64: Some("SHOULD_BE_OMITTED".to_string()),
                source_route: None,
                source_label: None,
                encryption_key_b64: Some(key_b64.clone()),
                is_album: true,
                album_count: 5,
            }],
            removed_contracts: BTreeMap::new(),
        };
        let exported = export_media_shares_store_json(&store);
        assert!(!exported.contains("SHOULD_BE_OMITTED"));
        assert!(exported.contains(&key_b64));

        let imported = parse_media_shares_import_json(&exported).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].encryption_key_b64.as_deref(), Some(key_b64.as_str()));
        assert!(imported[0].is_album);
        assert_eq!(imported[0].album_count, 5);
    }
}
