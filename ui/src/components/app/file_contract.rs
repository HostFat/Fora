//! Client upload, chunked download, and token helpers for universal file
//! attachments backed by the isolated `fora-file-contract` WASM.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::BOARDS;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::to_cbor_vec;
#[cfg(target_arch = "wasm32")]
use dioxus::logger::tracing;
use dioxus::prelude::*;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_file_core::{
    file_sha256, is_allowed_file_mime, manifest_sha256, sanitize_filename, FileAttachmentRefV1,
    FileChunkRefV1, FileParametersV1, FileStateV1, SigningKeySet, CHUNK_BYTES, HYBRID_DEFAULT,
    MAX_FILE_STATE_BYTES, MAX_TOTAL_FILE_BYTES,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::ContractInstanceId;
use freenet_stdlib::prelude::{ContractKey, Parameters};
use futures::channel::oneshot;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

pub const FILE_TOKEN_PREFIX: &str = "[fora-file:";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileDownloadStatus {
    Loading { done: usize, total: usize },
    Ready(Vec<u8>),
    Failed(String),
}

pub static FILE_DOWNLOADS: GlobalSignal<HashMap<[u8; 32], FileDownloadStatus>> =
    Global::new(HashMap::new);

static PENDING_FILE_GETS: LazyLock<Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<Result<Vec<u8>, String>>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PENDING_FILE_PUTS: LazyLock<Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<Result<(), String>>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Notify any pending file GET or PUT waiters matching a contract ID mentioned
/// in a Freenet `ClientError` string so failures surface immediately instead of
/// hanging until timeout.
pub fn fail_pending_by_error(err_str: &str) -> bool {
    let mut matched = false;
    let not_found = err_str.to_ascii_lowercase().contains("not found");
    if let Ok(mut map) = PENDING_FILE_GETS.lock() {
        let keys: Vec<[u8; 32]> = map
            .keys()
            .copied()
            .filter(|k| err_str.contains(&bs58::encode(k).into_string()))
            .collect();
        for k in keys {
            if let Some(waiters) = map.remove(&k) {
                matched = true;
                let msg = if not_found {
                    "File not found on Freenet peers (incomplete upload or offline).".to_string()
                } else {
                    format!("Freenet error fetching file: {err_str}")
                };
                for tx in waiters {
                    let _ = tx.send(Err(msg.clone()));
                }
            }
        }
    }
    if let Ok(mut map) = PENDING_FILE_PUTS.lock() {
        let keys: Vec<[u8; 32]> = map
            .keys()
            .copied()
            .filter(|k| err_str.contains(&bs58::encode(k).into_string()))
            .collect();
        for k in keys {
            if let Some(waiters) = map.remove(&k) {
                matched = true;
                for tx in waiters {
                    let _ = tx.send(Err(format!("Freenet rejected file upload: {err_str}")));
                }
            }
        }
    }
    matched
}

pub fn is_file_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. } => *key.id(),
        ContractResponse::PutResponse { key } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    let Ok(bytes): Result<[u8; 32], _> = id.as_bytes().try_into() else {
        return false;
    };
    let has_get = PENDING_FILE_GETS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&bytes));
    let has_put = PENDING_FILE_PUTS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&bytes));
    has_get || has_put
}

pub fn handle_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_FILE_GETS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                let raw = state.as_ref().to_vec();
                for tx in list {
                    let _ = tx.send(Ok(raw.clone()));
                }
                return true;
            }
            false
        }
        ContractResponse::PutResponse { key } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_FILE_PUTS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                for tx in list {
                    let _ = tx.send(Ok(()));
                }
                return true;
            }
            false
        }
        ContractResponse::NotFound { instance_id } => {
            let Ok(bytes): Result<[u8; 32], _> = instance_id.as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_FILE_GETS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                for tx in list {
                    let _ = tx.send(Err("File not found on Freenet.".to_string()));
                }
                return true;
            }
            false
        }
        _ => false,
    }
}

pub fn file_contract_key(params: &FileParametersV1) -> ContractKey {
    contract_key_for(WasmAsset::FileContract, Parameters::from(to_cbor_vec(params)))
}

fn hybrid_sk(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive file signing key: {e:?}"))
}

#[cfg(not(feature = "no-sync"))]
async fn put_file_state(
    params: &FileParametersV1,
    state: &FileStateV1,
) -> Result<[u8; 32], String> {
    let key = file_contract_key(params);
    let instance: [u8; 32] = key
        .id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected file contract id length".to_string())?;
    let code = load_contract_code(WasmAsset::FileContract).await?;
    let params_bytes = to_cbor_vec(params);
    let state_bytes = to_cbor_vec(state);

    let mut last_err = String::new();
    for attempt in 0u8..2 {
        let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code.clone(),
            Parameters::from(params_bytes.clone()),
        )));
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = PENDING_FILE_PUTS.lock() {
            map.entry(instance).or_default().push(tx);
        }
        let req = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::new(state_bytes.clone()),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        });
        if let Err(err) = send_client_request(req).await {
            if let Ok(mut map) = PENDING_FILE_PUTS.lock() {
                map.remove(&instance);
            }
            last_err = err.to_string();
        } else {
            let timeout = crate::util::sleep(std::time::Duration::from_secs(45));
            futures::pin_mut!(rx, timeout);
            match futures::future::select(rx, timeout).await {
                futures::future::Either::Left((Ok(Ok(())), _)) => return Ok(instance),
                futures::future::Either::Left((Ok(Err(err)), _)) => {
                    last_err = err;
                }
                _ => {
                    if let Ok(mut map) = PENDING_FILE_PUTS.lock() {
                        map.remove(&instance);
                    }
                    last_err = "Timed out waiting for Freenet confirmation of file upload.".to_string();
                }
            }
        }
        if attempt == 0 {
            crate::util::sleep(std::time::Duration::from_millis(800)).await;
        }
    }
    Err(last_err)
}

#[cfg(feature = "no-sync")]
async fn put_file_state(
    params: &FileParametersV1,
    _state: &FileStateV1,
) -> Result<[u8; 32], String> {
    let key = file_contract_key(params);
    key.id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected file contract id length".to_string())
}

#[cfg(not(feature = "no-sync"))]
async fn get_file_state_bytes(instance: [u8; 32]) -> Result<Vec<u8>, String> {
    let (tx, rx) = oneshot::channel();
    if let Ok(mut map) = PENDING_FILE_GETS.lock() {
        map.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: ContractInstanceId::new(instance),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut map) = PENDING_FILE_GETS.lock() {
            map.remove(&instance);
        }
        return Err(err.to_string());
    }
    let timeout = crate::util::sleep(std::time::Duration::from_secs(35));
    futures::pin_mut!(rx, timeout);
    match futures::future::select(rx, timeout).await {
        futures::future::Either::Left((Ok(res), _)) => res,
        _ => {
            if let Ok(mut map) = PENDING_FILE_GETS.lock() {
                map.remove(&instance);
            }
            Err("Timed out waiting for file from Freenet.".to_string())
        }
    }
}

#[cfg(feature = "no-sync")]
async fn get_file_state_bytes(_instance: [u8; 32]) -> Result<Vec<u8>, String> {
    Err("File download requires a connected Freenet node.".to_string())
}

/// Parsed `[fora-file:...]` token extracted from a post body, including optional
/// UI-side flags such as `:thumb=<b64>` and `:nsfw`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFileAttachment {
    pub att: FileAttachmentRefV1,
    pub thumb: Option<FileAttachmentRefV1>,
    pub nsfw: bool,
    pub raw_token: String,
}

/// File extensions treated as inline HTML5 video attachments (`WebM`, `MP4`, `M4V`, `OGV`, `MOV`).
pub fn is_video_extension(filename: &str) -> bool {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(ext.as_str(), "webm" | "mp4" | "m4v" | "ogv" | "mov")
}

/// True when a file selected for upload is a supported video format (by MIME or extension).
pub fn is_video_declared(filename: &str, reported_mime: &str) -> bool {
    let clean = reported_mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        clean.as_str(),
        "video/webm" | "video/mp4" | "video/ogg" | "video/quicktime"
    ) {
        return true;
    }
    if clean.starts_with("audio/") {
        return false;
    }
    is_video_extension(filename)
}

/// Hint before download: returns a safe inline video MIME type when an attachment
/// looks like a video by filename or stored MIME (`WebM`, `MP4`, `M4V`, `OGV`, `MOV`).
pub fn inline_video_hint_mime(filename: &str, stored_mime: &str) -> Option<&'static str> {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "webm" => Some("video/webm"),
        "mp4" | "m4v" => Some("video/mp4"),
        "ogv" => Some("video/ogg"),
        "mov" => Some("video/quicktime"),
        _ => match stored_mime.trim().to_ascii_lowercase().as_str() {
            "video/webm" => Some("video/webm"),
            "video/mp4" => Some("video/mp4"),
            "video/ogg" => Some("video/ogg"),
            "video/quicktime" => Some("video/quicktime"),
            _ => None,
        },
    }
}

/// Short uppercase display badge for an inline video attachment (e.g. `WEBM`, `MP4`).
pub fn video_format_badge(filename: &str, mime: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "webm" => "WEBM",
        "mp4" => "MP4",
        "m4v" => "M4V",
        "ogv" => "OGV",
        "mov" => "MOV",
        _ => match mime {
            "video/webm" => "WEBM",
            "video/mp4" => "MP4",
            "video/ogg" => "OGV",
            "video/quicktime" => "MOV",
            _ => "VIDEO",
        },
    }
}

/// Verify actual container magic bytes before rendering bytes inside `<video>`.
/// Rejects spoofed or non-video payloads (such as HTML/SVG/JS renamed to `.mp4`).
pub fn detect_video_mime_from_bytes(filename: &str, bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 12 {
        return None;
    }
    // WebM / Matroska EBML header: 1A 45 DF A3
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some("video/webm");
    }
    // ISO BMFF (MP4 / M4V / QuickTime MOV): box type `ftyp` at offset 4..8
    if &bytes[4..8] == b"ftyp" {
        let ext = filename
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let major_brand = &bytes[8..12];
        if ext == "mov" || major_brand == b"qt  " {
            return Some("video/quicktime");
        }
        return Some("video/mp4");
    }
    // Ogg container (`OggS`) when filename indicates Ogg Video (.ogv)
    if bytes.starts_with(b"OggS") {
        let ext = filename
            .rsplit('.')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "ogv" {
            return Some("video/ogg");
        }
    }
    None
}

/// Attempt to start playback on a mounted `<video>` element by DOM id.
/// Tries with audio first (works immediately when the user click gesture is still
/// active); if the browser's autoplay policy rejects unmuted playback after a longer
/// Freenet download, automatically falls back to muted playback so the video starts.
#[cfg(target_arch = "wasm32")]
pub fn autoplay_video_by_id(dom_id: &str) {
    use wasm_bindgen::JsCast;
    let id = dom_id.to_string();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id(&id))
        else {
            return;
        };
        let Ok(video) = el.dyn_into::<web_sys::HtmlVideoElement>() else {
            return;
        };
        if let Ok(p) = video.play() {
            if wasm_bindgen_futures::JsFuture::from(p).await.is_err() {
                video.set_muted(true);
                if let Ok(p2) = video.play() {
                    let _ = wasm_bindgen_futures::JsFuture::from(p2).await;
                }
            }
        }
    });
}

#[cfg(not(target_arch = "wasm32"))]
pub fn autoplay_video_by_id(_dom_id: &str) {}

/// Create a browser `blob:` URL for verified media bytes (caller must revoke it on cleanup).
#[cfg(target_arch = "wasm32")]
pub fn blob_object_url(bytes: &[u8], verified_mime: &str) -> Option<String> {
    if !matches!(
        verified_mime,
        "video/webm"
            | "video/mp4"
            | "video/ogg"
            | "video/quicktime"
            | "image/png"
            | "image/jpeg"
            | "image/webp"
            | "image/gif"
            | "image/avif"
    ) {
        return None;
    }
    let arr = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&arr.buffer());
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type(verified_mime);
    let blob = web_sys::Blob::new_with_buffer_source_sequence_and_options(&parts, &opts).ok()?;
    web_sys::Url::create_object_url_with_blob(&blob).ok()
}

#[cfg(not(target_arch = "wasm32"))]
pub fn blob_object_url(_bytes: &[u8], _verified_mime: &str) -> Option<String> {
    None
}

/// Create a browser `blob:` URL for verified video bytes (caller must revoke it on cleanup).
#[cfg(target_arch = "wasm32")]
pub fn video_object_url(bytes: &[u8], verified_mime: &str) -> Option<String> {
    if !matches!(
        verified_mime,
        "video/webm" | "video/mp4" | "video/ogg" | "video/quicktime"
    ) {
        return None;
    }
    blob_object_url(bytes, verified_mime)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn video_object_url(_bytes: &[u8], _verified_mime: &str) -> Option<String> {
    None
}

/// Generate a lightweight WebP thumbnail (<= 16 KiB, max 240px on the longest side)
/// and detect intrinsic `(width, height)` for an HTML5 video in the browser using
/// a temporarily mounted hidden `<video>` + `<canvas>`.
///
/// Mounting offscreen + triggering seek/muted-play once `readyState >= 1` ensures
/// Chromium/Brave/mobile decoders actually produce a frame instead of stalling at
/// `HAVE_METADATA` (`readyState == 1`). Steps down both dimensions and WebP quality
/// so tall vertical phone videos (9:16) also fit reliably inside the 16 KiB budget.
#[cfg(target_arch = "wasm32")]
pub async fn generate_video_thumbnail_webp(
    bytes: &[u8],
    verified_mime: &str,
) -> Option<(Vec<u8>, u32, u32)> {
    use base64::{engine::general_purpose::STANDARD as STD_B64, Engine as _};
    use wasm_bindgen::{JsCast, JsValue};

    let obj_url = video_object_url(bytes, verified_mime)?;
    let document = web_sys::window().and_then(|w| w.document());
    let Some(document) = document else {
        let _ = web_sys::Url::revoke_object_url(&obj_url);
        return None;
    };
    let Ok(video_el) = document.create_element("video") else {
        let _ = web_sys::Url::revoke_object_url(&obj_url);
        return None;
    };
    let Ok(video) = video_el.dyn_into::<web_sys::HtmlVideoElement>() else {
        let _ = web_sys::Url::revoke_object_url(&obj_url);
        return None;
    };

    video.set_muted(true);
    video.set_preload("auto");
    let _ = video.set_attribute("playsinline", "true");
    let _ = video.set_attribute("muted", "true");
    let _ = video.set_attribute(
        "style",
        "position:fixed;left:-9999px;top:-9999px;width:1px;height:1px;opacity:0;pointer-events:none;",
    );
    let mounted = document
        .body()
        .and_then(|b| b.append_child(&video).ok())
        .is_some();

    let result = async {
        video.set_src(&obj_url);
        video.load();

        // Phase 1: wait up to 6s for metadata (`readyState >= 1`) and dimensions.
        // Note: per HTML5 spec, `video.load()` synchronously emits `emptied` with
        // `networkState == NETWORK_NO_SOURCE (3)` for a brief moment before the
        // `blob:` resource begins loading. Do NOT abort on step 0 — only treat
        // `networkState == 3` with `readyState == 0` as a real failure once
        // the browser has had >= 1.5s to open the blob.
        for step in 0..120 {
            crate::util::sleep(std::time::Duration::from_millis(50)).await;
            if video.ready_state() >= 1 && video.video_width() > 0 && video.video_height() > 0 {
                break;
            }
            if step >= 30 && video.ready_state() == 0 && video.network_state() == 3 {
                tracing::warn!(
                    "Video thumbnail aborted: NETWORK_NO_SOURCE after 1.5s (mime={verified_mime}, ready={})",
                    video.ready_state()
                );
                return None;
            }
        }
        let vw = video.video_width();
        let vh = video.video_height();
        if vw == 0 || vh == 0 || video.ready_state() < 1 {
            tracing::warn!(
                "Video thumbnail failed metadata decode (mime={verified_mime}, ready={}, net={}, dims={}x{})",
                video.ready_state(),
                video.network_state(),
                vw,
                vh
            );
            return None;
        }

        // Phase 2: force frame decoding via seek + muted play() -> pause().
        let dur = video.duration();
        let target = if dur.is_finite() && dur > 0.4 {
            (dur * 0.1).min(0.5)
        } else {
            0.01
        };
        video.set_current_time(target);
        if let Ok(play_promise) = video.play() {
            // Swallow autoplay rejection cleanly; we only want to nudge the decoder.
            wasm_bindgen_futures::spawn_local(async move {
                let _ = wasm_bindgen_futures::JsFuture::from(play_promise).await;
            });
        }
        for _ in 0..70 {
            if video.ready_state() >= 2 && !video.seeking() {
                break;
            }
            if video.network_state() == 3 {
                break;
            }
            crate::util::sleep(std::time::Duration::from_millis(50)).await;
        }
        let _ = video.pause();

        // Fallback to frame 0 if seeking didn't land cleanly.
        if video.ready_state() < 2 {
            video.set_current_time(0.0);
            for _ in 0..20 {
                if video.ready_state() >= 2 && !video.seeking() {
                    break;
                }
                crate::util::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        if video.ready_state() < 2 {
            tracing::warn!(
                "Video thumbnail failed frame decode (mime={verified_mime}, ready={}, net={}, dims={}x{})",
                video.ready_state(),
                video.network_state(),
                vw,
                vh
            );
            return None;
        }
        // Let the decoded frame settle into the backing store before drawImage.
        crate::util::sleep(std::time::Duration::from_millis(60)).await;

        let canvas: web_sys::HtmlCanvasElement =
            document.create_element("canvas").ok()?.dyn_into().ok()?;
        let longest = (vw.max(vh)) as f64;
        for (max_dim, quality) in [
            (240.0f64, 0.72f64),
            (240.0f64, 0.50f64),
            (180.0f64, 0.50f64),
            (150.0f64, 0.38f64),
            (128.0f64, 0.35f64),
        ] {
            let scale = if longest > max_dim {
                max_dim / longest
            } else {
                1.0
            };
            let cw = ((vw as f64) * scale).round().max(1.0) as u32;
            let ch = ((vh as f64) * scale).round().max(1.0) as u32;
            canvas.set_width(cw);
            canvas.set_height(ch);
            let ctx: web_sys::CanvasRenderingContext2d = canvas
                .get_context("2d")
                .ok()??
                .dyn_into()
                .ok()?;
            ctx.draw_image_with_html_video_element_and_dw_and_dh(
                &video,
                0.0,
                0.0,
                cw as f64,
                ch as f64,
            )
            .ok()?;

            if let Ok(data_url) = canvas.to_data_url_with_type_and_encoder_options(
                "image/webp",
                &JsValue::from_f64(quality),
            ) {
                if let Some(b64) = data_url.strip_prefix("data:image/webp;base64,") {
                    if let Ok(raw) = STD_B64.decode(b64) {
                        if fora_media_v2_core::is_valid_webp_thumb(&raw) {
                            return Some((raw, vw, vh));
                        }
                    }
                }
            }
        }
        tracing::warn!("Video thumbnail WebP encoding exceeded 16 KiB or unsupported by browser");
        None
    }
    .await;

    let _ = video.pause();
    video.set_src("");
    if mounted {
        let _ = video.remove();
    }
    let _ = web_sys::Url::revoke_object_url(&obj_url);
    result
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn generate_video_thumbnail_webp(
    _bytes: &[u8],
    _verified_mime: &str,
) -> Option<(Vec<u8>, u32, u32)> {
    None
}

/// Generate a compact 4chan-style WebP thumbnail (<= 16 KiB, max 240px on the longest side)
/// and detect intrinsic `(width, height)` for a raster image in the browser.
#[cfg(target_arch = "wasm32")]
pub async fn generate_image_thumbnail_webp(
    bytes: &[u8],
    verified_mime: &str,
) -> Option<(Vec<u8>, u32, u32)> {
    use base64::{engine::general_purpose::STANDARD as STD_B64, Engine as _};
    use wasm_bindgen::{JsCast, JsValue};

    let obj_url = blob_object_url(bytes, verified_mime)?;
    let result = async {
        let document = web_sys::window()?.document()?;
        let img = web_sys::HtmlImageElement::new().ok()?;
        img.set_src(&obj_url);
        let _ = wasm_bindgen_futures::JsFuture::from(img.decode()).await;

        if !img.complete() {
            for _ in 0..40 {
                if img.complete() {
                    break;
                }
                crate::util::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        let iw = img.natural_width();
        let ih = img.natural_height();
        if iw == 0 || ih == 0 {
            return None;
        }

        let canvas: web_sys::HtmlCanvasElement =
            document.create_element("canvas").ok()?.dyn_into().ok()?;
        let longest = (iw.max(ih)) as f64;
        for (max_dim, quality) in [
            (240.0f64, 0.72f64),
            (240.0f64, 0.50f64),
            (180.0f64, 0.50f64),
            (150.0f64, 0.38f64),
            (128.0f64, 0.35f64),
        ] {
            let scale = if longest > max_dim {
                max_dim / longest
            } else {
                1.0
            };
            let cw = ((iw as f64) * scale).round().max(1.0) as u32;
            let ch = ((ih as f64) * scale).round().max(1.0) as u32;
            canvas.set_width(cw);
            canvas.set_height(ch);
            let ctx: web_sys::CanvasRenderingContext2d = canvas
                .get_context("2d")
                .ok()??
                .dyn_into()
                .ok()?;
            ctx.draw_image_with_html_image_element_and_dw_and_dh(
                &img,
                0.0,
                0.0,
                cw as f64,
                ch as f64,
            )
            .ok()?;

            if let Ok(data_url) = canvas.to_data_url_with_type_and_encoder_options(
                "image/webp",
                &JsValue::from_f64(quality),
            ) {
                if let Some(b64) = data_url.strip_prefix("data:image/webp;base64,") {
                    if let Ok(raw) = STD_B64.decode(b64) {
                        if fora_media_v2_core::is_valid_webp_thumb(&raw) {
                            return Some((raw, iw, ih));
                        }
                    }
                }
            }
        }
        None
    }
    .await;

    let _ = web_sys::Url::revoke_object_url(&obj_url);
    result
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn generate_image_thumbnail_webp(
    _bytes: &[u8],
    _verified_mime: &str,
) -> Option<(Vec<u8>, u32, u32)> {
    None
}

/// Optimize a static raster image (PNG/JPEG/WebP/AVIF — never animated GIF) into
/// a compact WebP with longest side <= `max_dim` (e.g. 2048 px), stripping EXIF/XMP.
/// Returns `Some((webp_bytes, out_w, out_h))` when conversion succeeds and either
/// downscales the image or reduces its byte size.
#[cfg(target_arch = "wasm32")]
pub async fn optimize_image_to_webp(
    bytes: &[u8],
    verified_mime: &str,
    max_dim: u32,
) -> Option<(Vec<u8>, u32, u32)> {
    use base64::{engine::general_purpose::STANDARD as STD_B64, Engine as _};
    use wasm_bindgen::{JsCast, JsValue};

    if verified_mime.eq_ignore_ascii_case("image/gif") || bytes.starts_with(b"GIF8") {
        return None;
    }

    let obj_url = blob_object_url(bytes, verified_mime)?;
    let result = async {
        let document = web_sys::window()?.document()?;
        let img = web_sys::HtmlImageElement::new().ok()?;
        img.set_src(&obj_url);
        let _ = wasm_bindgen_futures::JsFuture::from(img.decode()).await;

        if !img.complete() {
            for _ in 0..40 {
                if img.complete() {
                    break;
                }
                crate::util::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        let iw = img.natural_width();
        let ih = img.natural_height();
        if iw == 0 || ih == 0 {
            return None;
        }

        let max_side = max_dim.max(256) as f64;
        let longest = iw.max(ih) as f64;
        let scale = if longest > max_side {
            max_side / longest
        } else {
            1.0
        };
        let cw = ((iw as f64) * scale).round().max(1.0) as u32;
        let ch = ((ih as f64) * scale).round().max(1.0) as u32;
        let resized = cw < iw || ch < ih;

        let canvas: web_sys::HtmlCanvasElement =
            document.create_element("canvas").ok()?.dyn_into().ok()?;
        canvas.set_width(cw);
        canvas.set_height(ch);
        let ctx: web_sys::CanvasRenderingContext2d = canvas
            .get_context("2d")
            .ok()??
            .dyn_into()
            .ok()?;
        ctx.draw_image_with_html_image_element_and_dw_and_dh(
            &img,
            0.0,
            0.0,
            cw as f64,
            ch as f64,
        )
        .ok()?;

        let mut best: Option<Vec<u8>> = None;
        for quality in [0.86f64, 0.78f64, 0.68f64] {
            if let Ok(data_url) = canvas.to_data_url_with_type_and_encoder_options(
                "image/webp",
                &JsValue::from_f64(quality),
            ) {
                if let Some(b64) = data_url.strip_prefix("data:image/webp;base64,") {
                    if let Ok(raw) = STD_B64.decode(b64) {
                        if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
                            let ok_size = raw.len() <= 1_200_000;
                            best = Some(raw);
                            if ok_size {
                                break;
                            }
                        }
                    }
                }
            }
        }

        let out = best?;
        if resized || out.len() < bytes.len() {
            Some((out, cw, ch))
        } else {
            None
        }
    }
    .await;

    let _ = web_sys::Url::revoke_object_url(&obj_url);
    result
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn optimize_image_to_webp(
    _bytes: &[u8],
    _verified_mime: &str,
    _max_dim: u32,
) -> Option<(Vec<u8>, u32, u32)> {
    None
}

/// Normalize browser-reported MIME type to our contract whitelist.
/// Video containers (`WebM`, `MP4`, `M4V`, `OGV`, `MOV`) are stored under
/// `application/octet-stream` so `fora-file-contract` stays byte-identical while
/// the UI verifies magic bytes and renders an inline `<video>` player.
pub fn normalize_file_mime(filename: &str, reported: &str) -> String {
    if is_video_declared(filename, reported) {
        return "application/octet-stream".to_string();
    }
    let clean = reported
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if is_allowed_file_mime(&clean) {
        return clean;
    }
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "txt" | "log" | "rs" | "js" | "ts" | "py" | "toml" | "yaml" | "yml" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "csv" => "text/csv",
        "json" => "application/json",
        "diff" | "patch" => "text/x-diff",
        "mp3" => "audio/mpeg",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "weba" => "audio/webm",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "flac" => "audio/flac",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        "xz" => "application/x-xz",
        _ => "application/octet-stream",
    }
    .to_string()
}

/// Upload a universal file attachment (<= 20 MiB, split into 1 MiB chunks if > 1 MiB).
/// Follows the forum's `images_allowed` permission and encrypts E2E on private forums.
pub async fn upload_file_attachment(
    owner: KeySetId,
    filename: String,
    raw_mime: String,
    bytes: Vec<u8>,
    mut on_progress: impl FnMut(usize, usize),
) -> Result<FileAttachmentRefV1, String> {
    if bytes.is_empty() {
        return Err("Cannot upload an empty file.".to_string());
    }
    if bytes.len() as u64 > MAX_TOTAL_FILE_BYTES {
        return Err("File exceeds the 20 MiB maximum limit.".to_string());
    }
    let safe_name = sanitize_filename(&filename);
    let mime = normalize_file_mime(&safe_name, &raw_mime);
    let total_bytes = bytes.len() as u64;
    let plaintext_sha = file_sha256(&bytes);

    let (uploader_sk, current_owner, secret_opt) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if bd.spectator || !bd.may_write_content() {
            return Err("You cannot upload attachments on this forum.".to_string());
        }
        let cfg = &bd.board_state.configuration.configuration;
        if cfg.max_images_per_message == 0 {
            return Err("Media & file attachments are disabled on this forum.".to_string());
        }
        let secret = if cfg.privacy_mode != PrivacyMode::Public {
            let (s, ver) = bd
                .get_secret()
                .ok_or_else(|| "Missing private forum encryption key.".to_string())?;
            Some((*s, ver))
        } else {
            None
        };
        (bd.self_sk.clone(), bd.current_owner_key(), secret)
    };

    let uploader_vk = uploader_sk.verifying_key();
    let uploader_id = uploader_sk.key_set_id().to_bytes();
    let hsk = hybrid_sk(&uploader_sk)?;

    let (stored, nonce, secret_version) = match secret_opt {
        Some((key, ver)) => {
            let (ct, n) = encrypt_with_symmetric_key(&key, &bytes, ver);
            (ct, Some(n), Some(ver))
        }
        None => (bytes.clone(), None, None),
    };

    let instance = if stored.len() <= CHUNK_BYTES {
        on_progress(0, 1);
        let params = FileParametersV1::new(
            file_sha256(&stored),
            uploader_id,
            owner.to_bytes(),
            current_owner.to_bytes(),
        );
        let state = FileStateV1::sign_single(
            &params,
            safe_name.clone(),
            mime.clone(),
            total_bytes,
            stored,
            nonce,
            secret_version,
            uploader_vk,
            &hsk,
        )?;
        let inst = put_file_state(&params, &state).await?;
        on_progress(1, 1);
        inst
    } else {
        let total_chunks = stored.len().div_ceil(CHUNK_BYTES);
        let mut chunk_refs = Vec::with_capacity(total_chunks);
        for (idx, slice) in stored.chunks(CHUNK_BYTES).enumerate() {
            on_progress(idx, total_chunks + 1);
            let chunk_sha = file_sha256(slice);
            let c_params = FileParametersV1::new(
                chunk_sha,
                uploader_id,
                owner.to_bytes(),
                current_owner.to_bytes(),
            );
            let c_state = FileStateV1::sign_single(
                &c_params,
                format!("chunk-{idx}.bin"),
                "application/octet-stream".to_string(),
                slice.len() as u64,
                slice.to_vec(),
                None,
                None,
                uploader_vk.clone(),
                &hsk,
            )?;
            let c_inst = put_file_state(&c_params, &c_state).await?;
            chunk_refs.push(FileChunkRefV1 {
                instance: c_inst,
                sha256: chunk_sha,
                bytes: slice.len() as u32,
            });
        }
        on_progress(total_chunks, total_chunks + 1);
        let m_params = FileParametersV1::new(
            manifest_sha256(&chunk_refs),
            uploader_id,
            owner.to_bytes(),
            current_owner.to_bytes(),
        );
        let m_state = FileStateV1::sign_manifest(
            &m_params,
            safe_name.clone(),
            mime.clone(),
            total_bytes,
            chunk_refs,
            nonce,
            secret_version,
            uploader_vk,
            &hsk,
        )?;
        let inst = put_file_state(&m_params, &m_state).await?;
        on_progress(total_chunks + 1, total_chunks + 1);
        inst
    };

    // Cache plaintext locally so the uploader can preview/download immediately.
    FILE_DOWNLOADS.with_mut(|m| {
        m.insert(instance, FileDownloadStatus::Ready(bytes));
    });

    Ok(FileAttachmentRefV1 {
        instance,
        sha256: plaintext_sha,
        filename: safe_name,
        mime,
        total_bytes,
        sealed: secret_opt.is_some(),
    })
}

/// Download & verify (and decrypt if sealed) a universal file attachment.
pub async fn download_file_attachment(
    board_vk: KeySetId,
    att: FileAttachmentRefV1,
) -> Result<Vec<u8>, String> {
    if let Some(FileDownloadStatus::Ready(cached)) = FILE_DOWNLOADS.peek().get(&att.instance).cloned()
    {
        return Ok(cached);
    }
    FILE_DOWNLOADS.with_mut(|m| {
        m.insert(att.instance, FileDownloadStatus::Loading { done: 0, total: 1 });
    });

    let result: Result<Vec<u8>, String> = async {
        let raw = get_file_state_bytes(att.instance).await?;
        if raw.len() > MAX_FILE_STATE_BYTES {
            return Err("File contract state exceeds limit.".to_string());
        }
        let st: FileStateV1 = fora_core::cbor_de::decode_slice(&raw)
            .map_err(|e| format!("Invalid file state CBOR: {e}"))?;
        if st.retired {
            return Err("This file attachment was retired.".to_string());
        }
        let stored_bytes = if st.chunks.is_empty() {
            st.data
        } else {
            let total = st.chunks.len();
            let mut assembled = Vec::with_capacity(att.total_bytes as usize + 64);
            for (idx, chunk) in st.chunks.iter().enumerate() {
                FILE_DOWNLOADS.with_mut(|m| {
                    m.insert(
                        att.instance,
                        FileDownloadStatus::Loading {
                            done: idx,
                            total,
                        },
                    );
                });
                let c_raw = get_file_state_bytes(chunk.instance).await?;
                let c_st: FileStateV1 = fora_core::cbor_de::decode_slice(&c_raw)
                    .map_err(|e| format!("Invalid chunk {idx} CBOR: {e}"))?;
                if c_st.retired {
                    return Err("A chunk of this file was retired.".to_string());
                }
                if file_sha256(&c_st.data) != chunk.sha256 {
                    return Err(format!("Chunk {idx} SHA-256 mismatch."));
                }
                assembled.extend_from_slice(&c_st.data);
            }
            assembled
        };

        let plain = if let (Some(nonce), Some(ver)) = (st.nonce, st.secret_version) {
            let secret = BOARDS
                .peek()
                .map
                .get(&board_vk)
                .and_then(|b| b.secrets.get(&ver).copied())
                .ok_or_else(|| "Missing private forum key to decrypt this file.".to_string())?;
            decrypt_with_symmetric_key(&secret, &stored_bytes, &nonce, ver)?
        } else {
            stored_bytes
        };

        if file_sha256(&plain) != att.sha256 {
            return Err("File SHA-256 verification failed.".to_string());
        }
        Ok(plain)
    }
    .await;

    match result {
        Ok(bytes) => {
            FILE_DOWNLOADS.with_mut(|m| {
                m.insert(att.instance, FileDownloadStatus::Ready(bytes.clone()));
            });
            Ok(bytes)
        }
        Err(err) => {
            FILE_DOWNLOADS.with_mut(|m| {
                m.insert(att.instance, FileDownloadStatus::Failed(err.clone()));
            });
            Err(err)
        }
    }
}

pub fn encode_file_token(att: &FileAttachmentRefV1) -> String {
    encode_file_token_full(att, None, false)
}

#[allow(dead_code)]
pub fn encode_file_token_with_nsfw(att: &FileAttachmentRefV1, nsfw: bool) -> String {
    encode_file_token_full(att, None, nsfw)
}

pub fn encode_file_token_full(
    att: &FileAttachmentRefV1,
    thumb: Option<&FileAttachmentRefV1>,
    nsfw: bool,
) -> String {
    let cbor = to_cbor_vec(att);
    let b64 = URL_SAFE_NO_PAD.encode(&cbor);
    let mut out = format!("{FILE_TOKEN_PREFIX}{b64}");
    if let Some(t) = thumb {
        let tb64 = URL_SAFE_NO_PAD.encode(to_cbor_vec(t));
        out.push_str(":thumb=");
        out.push_str(&tb64);
    }
    if nsfw {
        out.push_str(":nsfw");
    }
    out.push(']');
    out
}

/// Extract `[fora-file:...]` tokens (including optional `:thumb=<b64>` and `:nsfw` suffixes) from post text.
pub fn extract_file_tokens_with_flags(text: &str) -> (String, Vec<ParsedFileAttachment>) {
    let mut cleaned = String::with_capacity(text.len());
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(FILE_TOKEN_PREFIX) {
        cleaned.push_str(&rest[..pos]);
        let after = &rest[pos + FILE_TOKEN_PREFIX.len()..];
        if let Some(end) = after.find(']') {
            let inner = &after[..end];
            let mut parts = inner.split(':');
            let b64 = parts.next().unwrap_or("");
            let mut nsfw = false;
            let mut thumb: Option<FileAttachmentRefV1> = None;
            for flag in parts {
                if flag == "nsfw" {
                    nsfw = true;
                } else if let Some(tb64) = flag.strip_prefix("thumb=") {
                    if let Ok(tbytes) = URL_SAFE_NO_PAD.decode(tb64) {
                        if let Ok(tref) =
                            fora_core::cbor_de::decode_slice::<FileAttachmentRefV1>(&tbytes)
                        {
                            thumb = Some(tref);
                        }
                    }
                }
            }
            if let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64) {
                if let Ok(att) = fora_core::cbor_de::decode_slice::<FileAttachmentRefV1>(&bytes) {
                    let raw_token = format!("{FILE_TOKEN_PREFIX}{inner}]");
                    if out.len() < 16 {
                        out.push(ParsedFileAttachment {
                            att,
                            thumb,
                            nsfw,
                            raw_token,
                        });
                    }
                    rest = &after[end + 1..];
                    continue;
                }
            }
        }
        cleaned.push_str(FILE_TOKEN_PREFIX);
        rest = after;
    }
    cleaned.push_str(rest);
    (cleaned, out)
}

/// Toggle `:nsfw` flag on one exact `[fora-file:...]` token inside composer text.
pub fn toggle_file_token_nsfw(text: &str, raw_token: &str) -> String {
    let Some(inner) = raw_token
        .strip_prefix(FILE_TOKEN_PREFIX)
        .and_then(|s| s.strip_suffix(']'))
    else {
        return text.to_string();
    };
    let replacement = if let Some(stripped) = inner.strip_suffix(":nsfw") {
        format!("{FILE_TOKEN_PREFIX}{stripped}]")
    } else {
        format!("{FILE_TOKEN_PREFIX}{inner}:nsfw]")
    };
    text.replacen(raw_token, &replacement, 1)
}

/// Remove one exact `[fora-file:...]` token from composer text, tidying extra blank lines.
pub fn remove_file_token(text: &str, raw_token: &str) -> String {
    let removed = text.replacen(raw_token, "", 1);
    removed
        .replace("\n\n\n", "\n\n")
        .trim_end_matches('\n')
        .to_string()
}

/// Trigger a safe explicit browser download (never inline HTML/JS execution).
#[cfg(target_arch = "wasm32")]
pub fn trigger_binary_download(filename: &str, mime: &str, bytes: &[u8]) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    let window = web_sys::window().ok_or("No browser window")?;
    let document = window.document().ok_or("No browser document")?;
    let arr = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&arr.buffer());
    let opts = web_sys::BlobPropertyBag::new();
    // Force octet-stream on download to prevent any browser MIME sniffing.
    let _ = mime;
    opts.set_type("application/octet-stream");
    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &opts)
        .map_err(|_| "Failed to create download blob")?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|_| "Failed to create object URL")?;
    let anchor: web_sys::HtmlAnchorElement = document
        .create_element("a")
        .map_err(|_| "Failed to create anchor")?
        .dyn_into()
        .map_err(|_| "Not an anchor")?;
    anchor.set_href(&url);
    anchor.set_download(&sanitize_filename(filename));
    anchor.click();
    let _ = web_sys::Url::revoke_object_url(&url);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn trigger_binary_download(_filename: &str, _mime: &str, _bytes: &[u8]) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_magic_bytes_and_mime_normalization() {
        let webm = [
            0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01, 0x42, 0xF7, 0x81,
        ];
        assert_eq!(detect_video_mime_from_bytes("clip.webm", &webm), Some("video/webm"));

        let mp4 = [
            0x00, 0x00, 0x00, 0x18, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm',
        ];
        assert_eq!(detect_video_mime_from_bytes("demo.mp4", &mp4), Some("video/mp4"));

        let mov = [
            0x00, 0x00, 0x00, 0x14, b'f', b't', b'y', b'p', b'q', b't', b' ', b' ',
        ];
        assert_eq!(detect_video_mime_from_bytes("phone.mov", &mov), Some("video/quicktime"));

        let ogv = b"OggS\x00\x02\x00\x00\x00\x00\x00\x00";
        assert_eq!(detect_video_mime_from_bytes("sample.ogv", ogv), Some("video/ogg"));
        assert_eq!(detect_video_mime_from_bytes("audio.ogg", ogv), None);

        // Reject spoofed HTML/SVG renamed to .mp4
        let html = b"<html><script>alert(1)</script></html>";
        assert_eq!(detect_video_mime_from_bytes("evil.mp4", html), None);

        // Video uploads normalize to application/octet-stream so fora-file-contract stays compatible
        assert_eq!(normalize_file_mime("clip.webm", "video/webm"), "application/octet-stream");
        assert_eq!(normalize_file_mime("clip.mp4", "video/mp4"), "application/octet-stream");
        assert_eq!(normalize_file_mime("clip.mp4", ""), "application/octet-stream");
        // Audio extensions keep audio MIME
        assert_eq!(normalize_file_mime("voice.m4a", "audio/mp4"), "audio/mp4");
        assert_eq!(normalize_file_mime("voice.weba", "audio/webm"), "audio/webm");
    }

    #[test]
    fn file_token_nsfw_flag_roundtrip_and_toggle() {
        let att = FileAttachmentRefV1 {
            instance: [7u8; 32],
            sha256: [9u8; 32],
            filename: "clip.webm".to_string(),
            mime: "application/octet-stream".to_string(),
            total_bytes: 1_500_000,
            sealed: false,
        };
        let plain_tok = encode_file_token(&att);
        assert!(!plain_tok.contains(":nsfw"));
        let nsfw_tok = encode_file_token_with_nsfw(&att, true);
        assert!(nsfw_tok.ends_with(":nsfw]"));

        let body = format!("Hello\n{plain_tok}\n{nsfw_tok}");
        let (cleaned, parsed) = extract_file_tokens_with_flags(&body);
        assert_eq!(cleaned.trim(), "Hello");
        assert_eq!(parsed.len(), 2);
        assert!(!parsed[0].nsfw);
        assert!(parsed[1].nsfw);

        let toggled = toggle_file_token_nsfw(&body, &parsed[0].raw_token);
        let (_, parsed2) = extract_file_tokens_with_flags(&toggled);
        assert!(parsed2[0].nsfw);
        assert!(parsed2[1].nsfw);

        let removed = remove_file_token(&toggled, &parsed2[0].raw_token);
        let (_, parsed3) = extract_file_tokens_with_flags(&removed);
        assert_eq!(parsed3.len(), 1);

        // Verify optional :thumb=... + :nsfw roundtrip
        let thumb_ref = FileAttachmentRefV1 {
            instance: [3u8; 32],
            sha256: [4u8; 32],
            filename: "thumb.webp".to_string(),
            mime: "application/octet-stream".to_string(),
            total_bytes: 4_200,
            sealed: false,
        };
        let with_thumb = encode_file_token_full(&att, Some(&thumb_ref), true);
        let (_, parsed_t) = extract_file_tokens_with_flags(&with_thumb);
        assert_eq!(parsed_t.len(), 1);
        assert!(parsed_t[0].nsfw);
        assert_eq!(parsed_t[0].thumb.as_ref(), Some(&thumb_ref));
        let untoggled = toggle_file_token_nsfw(&with_thumb, &parsed_t[0].raw_token);
        let (_, parsed_t2) = extract_file_tokens_with_flags(&untoggled);
        assert!(!parsed_t2[0].nsfw);
        assert_eq!(parsed_t2[0].thumb.as_ref(), Some(&thumb_ref));
    }
}
