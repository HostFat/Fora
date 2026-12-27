//! Personal Media section (`#/media`) and global Standalone Share confirmation modal.
//!
//! Strictly private to this user (no global public feed contract):
//! - Direct standalone upload ("share a file on Freenet" without joining any forum or imageboard),
//!   stripping EXIF/XMP metadata from static images while preserving animated GIFs and short videos.
//! - Unified local gallery aggregating: `All` · `My Shares` · `Imageboards` · `Forums`
//!   (all media from boards and forums currently synced on this device).
//! - NSFW / Spicy hidden by default (session-only toggle).
//! - Non-favorite Contested / Deboosted imageboards excluded from the unified gallery by default.

use crate::components::app::file_contract::{
    autoplay_video_by_id, blob_object_url, detect_video_mime_from_bytes, download_file_attachment,
    extract_file_tokens_with_flags, generate_image_thumbnail_webp, generate_video_thumbnail_webp,
    is_video_declared, optimize_image_to_webp, trigger_binary_download, FileDownloadStatus,
    FILE_DOWNLOADS,
};
use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerStatus;
use crate::components::app::imageboard_contract::{
    effective_ib_author_delete, effective_ib_post_edit, effective_ib_post_text,
    fetch_beta_directory, fetch_ib_board_with_migration, ib_board_instance_from_parts,
    ib_pow_signal_target_id, is_ib_board_burned, is_media_hash_locally_blocked,
    read_ib_pow_signal_snapshot, resolve_current_board_instance, set_media_show_nsfw, IB_BOARDS,
    IB_DIRECTORY, IB_DIRECTORY_SYNCED, IB_PREFS, IB_THREADS,
};
use crate::components::app::pow_signal_contract::{
    ensure_recent_pow_signal_shards_loaded, evaluate_signal, median_deboost_for_target,
};
use crate::components::app::topic_contract::{
    effective_post_content, effective_post_images, effective_topic_content, effective_topic_images,
    load_topic, read_post_content, TopicPartState, TOPIC_CACHE,
};
use crate::components::app::{
    navigate_hash, sync_current_hash, BOARDS, DIRECTORY_HIDDEN_BOARDS, SYNC_STATUS, WEB_API,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::images::{request_image, ImageStatus, IMAGES};
use crate::util::media_share::{
    build_context_query, canonical_media_page_contract_id, close_standalone_share_modal,
    export_media_shares_json, find_existing_share_by_sha256, format_badge_for_media,
    format_human_bytes, import_media_shares_json, is_video_mime_or_name,
    lookup_discovered_canonical_page, lookup_discovered_canonical_page_hex,
    open_standalone_share_modal, parse_sha256_hex_32, parse_standalone_media_url,
    probe_canonical_media_page, publish_standalone_album, publish_standalone_media,
    record_media_share, remove_media_share_from_history, resolve_payload_bytes, short_contract_id,
    standalone_asset_local_url, standalone_asset_share_url, standalone_page_local_url,
    standalone_page_local_url_with_context, standalone_page_share_url,
    standalone_page_share_url_with_context, standalone_record_local_url,
    standalone_record_share_url, AlbumItemInput, AlbumPublishRequest, LocalMediaShareRecord,
    PendingStandaloneShare, StandalonePayloadSource, StandalonePublishRequest,
    MAX_ALBUM_ITEMS, MAX_ALBUM_TOTAL_BYTES, MAX_DIRECT_ANIMATED_OR_VIDEO_BYTES,
    MAX_DIRECT_IMAGE_BYTES, MAX_RESHARE_MEDIA_BYTES, MEDIA_SHARES, PENDING_STANDALONE_SHARE,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArrowDown, LdArrowUp, LdBookmark, LdCheck, LdCopy, LdDownload, LdExternalLink, LdEye,
    LdEyeOff, LdFilm, LdGlobe, LdImage, LdLink, LdLock, LdPlay, LdPlus, LdSearch, LdShieldAlert,
    LdTrash2, LdUpload, LdX,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::KeySetId;
use fora_imageboard_core::ContentRatingV2;
use fora_pow_signal_core::{PowSignalScope, PowSignalStatus};
use fora_topic_core::TopicPostContentV1;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MediaTab {
    All,
    MyShares,
    Imageboards,
    Forums,
}

#[derive(Clone, Debug, PartialEq)]
struct StagedDirectUpload {
    filename: String,
    mime: String,
    width: u32,
    height: u32,
    /// Original raw bytes uploaded by the user (untouched; used when `Keep original file` is checked).
    original_bytes: Vec<u8>,
    /// EXIF-stripped version of the original file (same as `original_bytes` for GIF/video).
    bytes: Vec<u8>,
    /// Optional WebP-optimized copy (`max 2048px`, EXIF stripped) for static non-GIF images.
    webp_opt: Option<(Vec<u8>, u32, u32)>,
    is_video: bool,
    is_gif: bool,
    exif_stripped: bool,
    thumb_webp_b64: Option<String>,
    preview_data_url: Option<String>,
    caption: String,
}

impl StagedDirectUpload {
    fn can_optimize_static_image(&self) -> bool {
        !self.is_video && !self.is_gif
    }

    fn effective_payload(&self, keep_original: bool) -> (Vec<u8>, String, String, u32, u32, bool) {
        if keep_original {
            return (
                self.original_bytes.clone(),
                self.filename.clone(),
                self.mime.clone(),
                self.width,
                self.height,
                false,
            );
        }
        if let Some((ref wb, ww, wh)) = self.webp_opt {
            let stem = self
                .filename
                .rsplit_once('.')
                .map(|(s, _)| s)
                .unwrap_or(&self.filename);
            let webp_name = format!("{stem}.webp");
            return (
                wb.clone(),
                webp_name,
                "image/webp".to_string(),
                ww,
                wh,
                true,
            );
        }
        (
            self.bytes.clone(),
            self.filename.clone(),
            self.mime.clone(),
            self.width,
            self.height,
            self.exif_stripped,
        )
    }

    fn effective_size(&self, keep_original: bool) -> usize {
        if keep_original {
            self.original_bytes.len()
        } else if let Some((ref wb, _, _)) = self.webp_opt {
            wb.len()
        } else {
            self.bytes.len()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MediaSourceRef {
    route: String,
    label: String,
    is_private_or_unlisted: bool,
    is_forum: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct UnifiedMediaItem {
    key: String,
    in_my_shares: bool,
    in_imageboards: bool,
    in_forums: bool,
    has_custom_share_title: bool,
    sha256_hex: String,
    filename: String,
    mime: String,
    total_bytes: u64,
    width: u32,
    height: u32,
    title: String,
    nsfw: bool,
    created_at_ms: i64,
    thumb_src: Option<String>,
    /// Standalone contract ID if this item is already published (either a `MyShares` record
    /// or a matched existing share for this Imageboard/Forum item).
    standalone_contract_id: Option<String>,
    /// Present when the standalone page/album is end-to-end encrypted (`#k=<key>`).
    encryption_key_b64: Option<String>,
    /// True when this standalone container is a multi-media Album.
    is_album: bool,
    /// Number of items inside the album (0 for single-file pages).
    album_count: u32,
    /// All known in-app discussion/board/forum locations where this exact file appears.
    sources: Vec<MediaSourceRef>,
    /// Present for Imageboard/Forum items that can be downloaded or shared standalone.
    payload_source: Option<StandalonePayloadSource>,
    thumb_webp_b64: Option<String>,
}

impl UnifiedMediaItem {
    fn matches_tab(&self, tab: MediaTab) -> bool {
        match tab {
            MediaTab::All => true,
            MediaTab::MyShares => self.in_my_shares,
            MediaTab::Imageboards => self.in_imageboards,
            MediaTab::Forums => self.in_forums,
        }
    }

    fn all_sources_private_or_unlisted(&self) -> bool {
        !self.sources.is_empty() && self.sources.iter().all(|s| s.is_private_or_unlisted)
    }

    fn first_public_source(&self) -> Option<&MediaSourceRef> {
        self.sources.iter().find(|s| !s.is_private_or_unlisted)
    }

    /// Primary link displayed on the collapsed media card: prefer a public source,
    /// falling back to the first known private/unlisted source.
    fn primary_source(&self) -> Option<&MediaSourceRef> {
        self.first_public_source().or_else(|| self.sources.first())
    }

    fn privacy_badge_label(&self) -> Option<String> {
        if !self.all_sources_private_or_unlisted() {
            return None;
        }
        if self.sources.iter().any(|s| s.is_forum) {
            Some(t("Private"))
        } else {
            Some(t("Unlisted"))
        }
    }
}

/// Extract the board/forum container key from a `#/media` source route so multiple
/// posts/threads inside the same imageboard or forum collapse to a single source link.
fn source_container_key(route: &str) -> Option<String> {
    if let Some(rest) = route.strip_prefix("/ib/") {
        let board_id = rest.split('/').next().unwrap_or("").trim();
        if !board_id.is_empty() {
            return Some(format!("ib:{board_id}"));
        }
    } else if let Some(rest) = route.strip_prefix("/forum/") {
        let forum_id = rest.split('/').next().unwrap_or("").trim();
        if !forum_id.is_empty() {
            return Some(format!("forum:{forum_id}"));
        }
    }
    None
}

/// Rewrite legacy v1 `/ib/<board_id>/...` routes to the current migrated v2 board ID
/// when known locally, so `My Shares` records merge cleanly with live `IB_BOARDS` entries.
fn normalize_ib_source_route(route: &str) -> String {
    if let Some(rest) = route.strip_prefix("/ib/") {
        let mut parts = rest.splitn(2, '/');
        if let Some(bid) = parts.next() {
            if let Ok(raw) = bs58::decode(bid).into_vec() {
                if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                    let live = resolve_current_board_instance(arr);
                    if live != arr {
                        let live_b58 = bs58::encode(live).into_string();
                        return match parts.next() {
                            Some(tail) => format!("/ib/{live_b58}/{tail}"),
                            None => format!("/ib/{live_b58}"),
                        };
                    }
                }
            }
        }
    }
    route.to_string()
}

fn push_unique_source(
    sources: &mut Vec<MediaSourceRef>,
    incoming: MediaSourceRef,
    prefer_incoming: bool,
) {
    let incoming_container = source_container_key(&incoming.route);
    let incoming_label_norm = incoming.label.trim().to_ascii_lowercase();
    if let Some(existing) = sources.iter_mut().find(|s| {
        if s.route == incoming.route {
            return true;
        }
        if incoming_container.is_some()
            && source_container_key(&s.route) == incoming_container
        {
            return true;
        }
        !incoming_label_norm.is_empty()
            && s.is_forum == incoming.is_forum
            && s.label.trim().to_ascii_lowercase() == incoming_label_norm
    }) {
        if existing.route == incoming.route {
            existing.is_private_or_unlisted |= incoming.is_private_or_unlisted;
            existing.is_forum |= incoming.is_forum;
            if existing.label.trim().is_empty() && !incoming.label.trim().is_empty() {
                existing.label = incoming.label;
            }
        } else {
            // Same board/forum (e.g. another thread or a pre-migration My Shares record):
            // keep a single entry, preferring a public route or the newer occurrence.
            let replace_route = (existing.is_private_or_unlisted && !incoming.is_private_or_unlisted)
                || (existing.is_private_or_unlisted == incoming.is_private_or_unlisted
                    && prefer_incoming);
            if replace_route {
                existing.route = incoming.route;
                existing.is_private_or_unlisted = incoming.is_private_or_unlisted;
                if !incoming.label.trim().is_empty() {
                    existing.label = incoming.label;
                }
            } else if existing.label.trim().is_empty() && !incoming.label.trim().is_empty() {
                existing.label = incoming.label;
            }
            existing.is_forum |= incoming.is_forum;
        }
    } else {
        sources.push(incoming);
    }
}

/// Deduplicate gallery entries by content `sha256_hex` so identical files appear
/// only once in `All` (and within each filtered tab), aggregating all locations
/// (`sources`), tab memberships (`My Shares` / `Imageboards` / `Forums`), and any
/// published standalone Freenet page onto the single merged card.
fn merge_unified_media_items(raw: Vec<UnifiedMediaItem>) -> Vec<UnifiedMediaItem> {
    let mut merged: Vec<UnifiedMediaItem> = Vec::new();
    let mut index_by_sha: HashMap<String, usize> = HashMap::new();

    for mut item in raw {
        // Keep encrypted shares and multi-media albums as distinct cards (never merge
        // encrypted copies with public copies of the same SHA-256).
        if item.encryption_key_b64.is_some() || item.is_album {
            merged.push(item);
            continue;
        }
        let sha_key = item.sha256_hex.trim().to_ascii_lowercase();
        if sha_key.is_empty() {
            merged.push(item);
            continue;
        }
        if let Some(&idx) = index_by_sha.get(&sha_key) {
            let dst = &mut merged[idx];
            dst.in_my_shares |= item.in_my_shares;
            dst.in_imageboards |= item.in_imageboards;
            dst.in_forums |= item.in_forums;
            dst.nsfw |= item.nsfw;

            // Keep the newest timestamp across occurrences so freshly shared/posted items rise to the top.
            let incoming_is_newer = item.created_at_ms > dst.created_at_ms;
            if incoming_is_newer {
                dst.created_at_ms = item.created_at_ms;
            }

            // Title preference: explicit custom share caption wins; otherwise prefer non-empty newer title.
            if item.has_custom_share_title && !item.title.trim().is_empty() {
                if !dst.has_custom_share_title || incoming_is_newer {
                    dst.title = item.title;
                    dst.has_custom_share_title = true;
                }
            } else if !dst.has_custom_share_title
                && !item.title.trim().is_empty()
                && (dst.title.trim().is_empty() || incoming_is_newer)
            {
                dst.title = item.title;
            }

            if dst.filename.trim().is_empty() && !item.filename.trim().is_empty() {
                dst.filename = item.filename;
            }
            if dst.mime.trim().is_empty() && !item.mime.trim().is_empty() {
                dst.mime = item.mime;
            }
            if dst.total_bytes == 0 && item.total_bytes > 0 {
                dst.total_bytes = item.total_bytes;
            }
            if dst.width == 0 && item.width > 0 {
                dst.width = item.width;
                dst.height = item.height;
            }
            if dst.thumb_src.is_none() && item.thumb_src.is_some() {
                dst.thumb_src = item.thumb_src;
            }
            if dst.thumb_webp_b64.is_none() && item.thumb_webp_b64.is_some() {
                dst.thumb_webp_b64 = item.thumb_webp_b64;
            }
            if dst.payload_source.is_none() && item.payload_source.is_some() {
                dst.payload_source = item.payload_source;
            }
            // Standalone contract ID: prefer an explicit `My Shares` record (newest if multiple),
            // otherwise keep whichever occurrence already knows one.
            if let Some(cid) = item.standalone_contract_id {
                if dst.standalone_contract_id.is_none() || (item.in_my_shares && incoming_is_newer)
                {
                    dst.standalone_contract_id = Some(cid);
                }
            }
            for src in item.sources {
                push_unique_source(&mut dst.sources, src, incoming_is_newer);
            }
        } else {
            item.key = format!("sha:{sha_key}");
            index_by_sha.insert(sha_key, merged.len());
            merged.push(item);
        }
    }

    merged.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
    merged
}

fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn truncate_text(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn is_forum_file_visual_media(filename: &str, mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if base.starts_with("image/") && base != "image/svg+xml" {
        return true;
    }
    if base.starts_with("video/") || is_video_declared(filename, mime) {
        return true;
    }
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
        || lower.ends_with(".gif")
        || lower.ends_with(".avif")
}

async fn prepare_direct_upload_bytes(
    filename: String,
    raw_mime: String,
    raw_bytes: Vec<u8>,
) -> Result<StagedDirectUpload, String> {
    let lower = filename.to_ascii_lowercase();
    if raw_mime.eq_ignore_ascii_case("image/svg+xml") || lower.ends_with(".svg") {
        return Err(t(
            "SVG files are excluded for security. Export as PNG or WebP first.",
        ));
    }
    if raw_bytes.is_empty() {
        return Err(t("Cannot upload an empty media file."));
    }

    if is_video_declared(&filename, &raw_mime) {
        if raw_bytes.len() as u64 > MAX_DIRECT_ANIMATED_OR_VIDEO_BYTES {
            return Err(t("Videos and GIFs must be 15 MiB or smaller."));
        }
        let verified = detect_video_mime_from_bytes(&filename, &raw_bytes).ok_or_else(|| {
            t("Unrecognized or corrupted video file. Supported inline videos: WebM, MP4, M4V, OGV, MOV.")
        })?;
        let (thumb_webp, vw, vh) = match generate_video_thumbnail_webp(&raw_bytes, verified).await {
            Some((tbytes, w, h)) => (Some(tbytes), w, h),
            None => (None, 0, 0),
        };
        let thumb_webp_b64 = thumb_webp.as_ref().map(|b| BASE64.encode(b));
        let preview_data_url = thumb_webp_b64
            .as_ref()
            .map(|b64| format!("data:image/webp;base64,{b64}"));
        return Ok(StagedDirectUpload {
            filename,
            mime: verified.to_string(),
            width: vw,
            height: vh,
            original_bytes: raw_bytes.clone(),
            bytes: raw_bytes,
            webp_opt: None,
            is_video: true,
            is_gif: false,
            exif_stripped: false,
            thumb_webp_b64,
            preview_data_url,
            caption: String::new(),
        });
    }

    // Images: verify safe raster MIME (PNG, JPEG, WebP, GIF, AVIF)
    let base_mime = raw_mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let safe_img_mime = match base_mime.as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        "image/avif" => Some("image/avif"),
        _ => {
            if raw_bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
                Some("image/png")
            } else if raw_bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
                Some("image/jpeg")
            } else if raw_bytes.starts_with(b"GIF8") {
                Some("image/gif")
            } else if raw_bytes.len() >= 12
                && &raw_bytes[0..4] == b"RIFF"
                && &raw_bytes[8..12] == b"WEBP"
            {
                Some("image/webp")
            } else if raw_bytes.len() >= 12
                && &raw_bytes[4..8] == b"ftyp"
                && &raw_bytes[8..12] == b"avif"
            {
                Some("image/avif")
            } else {
                None
            }
        }
    }
    .ok_or_else(|| {
        t("Unsupported media type. Use PNG, JPEG, WebP, GIF, AVIF, WebM, MP4, M4V, OGV, or MOV.")
    })?;

    let is_gif = safe_img_mime == "image/gif" || raw_bytes.starts_with(b"GIF8");
    let max_limit = if is_gif {
        MAX_DIRECT_ANIMATED_OR_VIDEO_BYTES
    } else {
        MAX_DIRECT_IMAGE_BYTES
    };
    if raw_bytes.len() as u64 > max_limit {
        return Err(if is_gif {
            t("Videos and GIFs must be 15 MiB or smaller.")
        } else {
            t("Static images must be 5 MiB or smaller.")
        });
    }

    // Strip EXIF/XMP/comment metadata on static images (keep animated GIFs intact),
    // and also pre-compute a compact WebP copy (longest side <= 2048 px) for default upload.
    let (final_bytes, exif_stripped) = if is_gif {
        (raw_bytes.clone(), false)
    } else {
        match crate::util::image_meta::strip_metadata(&raw_bytes) {
            Some(stripped) => {
                let changed = stripped.len() != raw_bytes.len() || stripped != raw_bytes;
                (stripped, changed)
            }
            None => (raw_bytes.clone(), false),
        }
    };

    let webp_opt = if is_gif {
        None
    } else {
        optimize_image_to_webp(&final_bytes, safe_img_mime, 2048).await
    };

    let (thumb_webp, iw, ih) = match generate_image_thumbnail_webp(&final_bytes, safe_img_mime).await
    {
        Some((tbytes, w, h)) => (Some(tbytes), w, h),
        None => (None, 0, 0),
    };
    let thumb_webp_b64 = thumb_webp.as_ref().map(|b| BASE64.encode(b));
    let preview_data_url = thumb_webp_b64
        .as_ref()
        .map(|b64| format!("data:image/webp;base64,{b64}"));

    Ok(StagedDirectUpload {
        filename,
        mime: safe_img_mime.to_string(),
        width: iw,
        height: ih,
        original_bytes: raw_bytes,
        bytes: final_bytes,
        webp_opt,
        is_video: false,
        is_gif,
        exif_stripped,
        thumb_webp_b64,
        preview_data_url,
        caption: String::new(),
    })
}

/// Collect unified personal media gallery items from:
/// 1. `MEDIA_SHARES` (personal standalone shares)
/// 2. Synced `IB_BOARDS` + `IB_THREADS` (excluding Contested/Deboosted non-favorite boards)
/// 3. Synced `BOARDS` + `TOPIC_CACHE` (both `fora-file` visual attachments and `fora-blob` images)
fn collect_unified_media(show_nsfw: bool) -> Vec<UnifiedMediaItem> {
    let mut items: Vec<UnifiedMediaItem> = Vec::new();
    let shares_store = MEDIA_SHARES.read().clone();

    // 1. My Shares
    for rec in &shares_store.shares {
        if rec.nsfw && !show_nsfw {
            continue;
        }
        let thumb_src = rec
            .thumb_webp_b64
            .as_ref()
            .map(|b64| format!("data:image/webp;base64,{b64}"))
            .or_else(|| {
                if rec.encryption_key_b64.is_none()
                    && !rec.is_album
                    && !is_video_mime_or_name(&rec.mime, &rec.filename)
                {
                    Some(standalone_asset_local_url(
                        &rec.contract_id,
                        &rec.mime,
                        &rec.filename,
                    ))
                } else {
                    None
                }
            });
        let mut sources = Vec::new();
        if let (Some(route), Some(label)) = (rec.source_route.clone(), rec.source_label.clone()) {
            if !route.trim().is_empty() && !label.trim().is_empty() {
                let norm_route = normalize_ib_source_route(&route);
                let is_forum = norm_route.starts_with("/forum/");
                sources.push(MediaSourceRef {
                    route: norm_route,
                    label,
                    is_private_or_unlisted: false,
                    is_forum,
                });
            }
        }
        items.push(UnifiedMediaItem {
            key: format!("share:{}", rec.contract_id),
            in_my_shares: true,
            in_imageboards: false,
            in_forums: false,
            has_custom_share_title: !rec.title.trim().is_empty(),
            sha256_hex: rec.sha256_hex.clone(),
            filename: rec.filename.clone(),
            mime: rec.mime.clone(),
            total_bytes: rec.total_bytes,
            width: rec.width,
            height: rec.height,
            title: rec.title.clone(),
            nsfw: rec.nsfw,
            created_at_ms: rec.created_at_ms,
            thumb_src,
            standalone_contract_id: Some(rec.contract_id.clone()),
            encryption_key_b64: rec.encryption_key_b64.clone(),
            is_album: rec.is_album,
            album_count: rec.album_count,
            sources,
            payload_source: None,
            thumb_webp_b64: rec.thumb_webp_b64.clone(),
        });
    }

    // 2. Synced Imageboards (`IB_BOARDS` + `IB_THREADS`)
    {
        let ib_boards = IB_BOARDS.read();
        let ib_threads = IB_THREADS.read();
        let ib_prefs = IB_PREFS.read();
        let ib_dir = IB_DIRECTORY.read();
        let dir_synced = cfg!(feature = "no-sync")
            || *IB_DIRECTORY_SYNCED.read()
            || !ib_dir.entries.is_empty();
        let (pow_snapshot, dir_targets) = read_ib_pow_signal_snapshot(ib_prefs.pow_signal_engine);
        let mut seen_ib_media: HashSet<([u8; 32], [u8; 32])> = HashSet::new();

        // Deduplicate `IB_BOARDS` by logical board identity `(owner_founding, salt, fork_of)`
        // and exclude delisted / superseded v1 instances so migrated or delisted boards never
        // emit duplicate source links in `#/media`.
        let mut active_board_insts: Vec<[u8; 32]> = Vec::new();
        let mut logical_chosen: std::collections::BTreeMap<
            ([u8; 32], [u8; 16], Option<[u8; 32]>),
            [u8; 32],
        > = std::collections::BTreeMap::new();
        let mut unkeyed_boards: Vec<[u8; 32]> = Vec::new();
        for board_inst in ib_boards.keys() {
            let live_inst = resolve_current_board_instance(*board_inst);
            if ib_dir.delisted.contains_key(board_inst)
                || ib_dir.delisted.contains_key(&live_inst)
            {
                continue;
            }
            if live_inst != *board_inst && ib_boards.contains_key(&live_inst) {
                continue;
            }
            let bid_b58 = bs58::encode(board_inst).into_string();
            let live_b58 = bs58::encode(live_inst).into_string();
            if is_ib_board_burned(&ib_prefs, *board_inst)
                || is_ib_board_burned(&ib_prefs, live_inst)
                || ib_prefs.hidden_boards.contains(&bid_b58)
                || ib_prefs.hidden_boards.contains(&live_b58)
            {
                continue;
            }
            let logical_key = ib_prefs
                .known_boards
                .get(&bid_b58)
                .or_else(|| ib_prefs.known_boards.get(&live_b58))
                .map(|r| (r.owner_founding, r.salt, r.fork_of))
                .or_else(|| {
                    ib_dir
                        .entries
                        .get(board_inst)
                        .or_else(|| ib_dir.entries.get(&live_inst))
                        .map(|e| (e.owner_founding, e.salt, e.fork_of))
                });
            if let Some(lk) = logical_key {
                let target_v2 = ib_board_instance_from_parts(lk.0, lk.1, lk.2);
                let replace = match logical_chosen.get(&lk) {
                    None => true,
                    Some(prev) => *board_inst == target_v2 && *prev != target_v2,
                };
                if replace {
                    logical_chosen.insert(lk, *board_inst);
                }
            } else {
                unkeyed_boards.push(*board_inst);
            }
        }
        active_board_insts.extend(logical_chosen.into_values());
        active_board_insts.extend(unkeyed_boards);

        for board_inst_val in active_board_insts {
            let board_inst = &board_inst_val;
            let Some(board) = ib_boards.get(board_inst) else {
                continue;
            };
            let bid_b58 = bs58::encode(board_inst).into_string();
            if board.config.owner_stepped_down && !ib_prefs.show_abandoned {
                continue;
            }
            let rec_opt = ib_prefs.known_boards.get(&bid_b58);
            let is_listed_in_dir = ib_dir.entries.contains_key(board_inst)
                || rec_opt.is_some_and(|rec| {
                    ib_dir.entries.values().any(|e| {
                        e.owner_founding == rec.owner_founding
                            && e.salt == rec.salt
                            && e.fork_of == rec.fork_of
                    })
                });
            let is_fav = ib_prefs.favorites.contains(&bid_b58);

            // Exclude non-favorite Contested / Deboosted listed boards from the unified gallery.
            if is_listed_in_dir && !is_fav {
                let pow_tid = ib_pow_signal_target_id(*board_inst);
                let median_deboost =
                    median_deboost_for_target(&pow_snapshot, &dir_targets, pow_tid);
                let pow_status = evaluate_signal(
                    PowSignalScope::ImageboardsDirectory,
                    &pow_snapshot,
                    pow_tid,
                    0,
                    median_deboost,
                )
                .status;
                if matches!(
                    pow_status,
                    PowSignalStatus::Contested | PowSignalStatus::Deboosted
                ) {
                    continue;
                }
            }
            if !dir_synced && !is_fav && !is_listed_in_dir {
                // Safe default on cold start before directory loads.
            }

            let board_is_nsfw_or_spicy = matches!(
                board.config.effective_content_rating(),
                ContentRatingV2::Nsfw | ContentRatingV2::Spicy
            );
            if board_is_nsfw_or_spicy && !show_nsfw {
                continue;
            }

            let is_unlisted = !is_listed_in_dir;
            let display_title = ib_prefs
                .aliases
                .get(&bid_b58)
                .filter(|a| !a.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| board.config.title.clone());
            let board_label = format!("/{}/ · {}", board.config.slug, display_title);
            let is_frozen_or_q = board.is_media_frozen() || board.is_media_quarantined();
            let cur_epoch = board.presidio.epoch;

            let mut push_ib_post = |tid: [u8; 32],
                                    subj: &str,
                                    post_ts: u64,
                                    media_epoch: u64,
                                    m: &fora_imageboard_core::MediaRefV2| {
                if is_frozen_or_q && media_epoch == cur_epoch {
                    return;
                }
                if board.presidio.blocked_media_hashes.contains(&m.sha256)
                    || is_media_hash_locally_blocked(&m.sha256)
                {
                    return;
                }
                let item_nsfw = m.nsfw || board_is_nsfw_or_spicy;
                if item_nsfw && !show_nsfw {
                    return;
                }
                if !seen_ib_media.insert((*board_inst, m.instance)) {
                    return;
                }
                let tid_b58 = bs58::encode(tid).into_string();
                let route = format!("/ib/{bid_b58}/thread/{tid_b58}");
                let sha_hex = hex_32(&m.sha256);
                let existing_cid = find_existing_share_by_sha256(
                    &sha_hex,
                    if is_unlisted {
                        None
                    } else {
                        Some(route.as_str())
                    },
                )
                .map(|r| r.contract_id)
                .or_else(|| {
                    if is_unlisted {
                        None
                    } else {
                        lookup_discovered_canonical_page(m.sha256, item_nsfw)
                    }
                });
                let thumb_b64 = m
                    .thumb_webp
                    .as_ref()
                    .filter(|b| fora_media_v2_core::is_valid_webp_thumb(b))
                    .map(|b| BASE64.encode(b));
                let thumb_src = thumb_b64
                    .as_ref()
                    .map(|b64| format!("data:image/webp;base64,{b64}"));
                items.push(UnifiedMediaItem {
                    key: format!("ib:{}:{}", bid_b58, bs58::encode(m.instance).into_string()),
                    in_my_shares: false,
                    in_imageboards: true,
                    in_forums: false,
                    has_custom_share_title: false,
                    sha256_hex: sha_hex,
                    filename: m
                        .filename
                        .strip_prefix("SPOILER_")
                        .unwrap_or(&m.filename)
                        .to_string(),
                    mime: m.mime.clone(),
                    total_bytes: m.total_bytes,
                    width: m.width,
                    height: m.height,
                    title: truncate_text(subj, 64),
                    nsfw: item_nsfw,
                    created_at_ms: post_ts as i64,
                    thumb_src,
                    standalone_contract_id: existing_cid,
                    encryption_key_b64: None,
                    is_album: false,
                    album_count: 0,
                    sources: vec![MediaSourceRef {
                        route,
                        label: board_label.clone(),
                        is_private_or_unlisted: is_unlisted,
                        is_forum: false,
                    }],
                    payload_source: Some(StandalonePayloadSource::ImageboardMediaV2(m.clone())),
                    thumb_webp_b64: thumb_b64,
                });
            };

            for (tid, summary) in &board.threads {
                if board.is_thread_hidden_by_author_delete(tid) {
                    continue;
                }
                let t_state = ib_threads
                    .values()
                    .find(|ts| ts.op.as_ref().is_some_and(|op| op.thread_id == *tid));
                let op_edit = effective_ib_post_edit(Some(board), t_state, &summary.op.post_id);
                let (eff_op_subj, _) = effective_ib_post_text(&summary.op, op_edit);
                if effective_ib_author_delete(Some(board), t_state, &summary.op.post_id).is_none() {
                    if let Some(ref m) = summary.op.media {
                        push_ib_post(
                            *tid,
                            &eff_op_subj,
                            summary.op.created_at_ms,
                            summary.op.media_epoch,
                            m,
                        );
                    }
                }
                for rep in &summary.last_replies {
                    if effective_ib_author_delete(Some(board), t_state, &rep.post_id).is_some() {
                        continue;
                    }
                    if let Some(ref m) = rep.media {
                        push_ib_post(
                            *tid,
                            &eff_op_subj,
                            rep.created_at_ms,
                            rep.media_epoch,
                            m,
                        );
                    }
                }
                if let Some(t_state) = t_state {
                    for rep in t_state.replies.values() {
                        if effective_ib_author_delete(Some(board), Some(t_state), &rep.post_id)
                            .is_some()
                        {
                            continue;
                        }
                        if let Some(ref m) = rep.media {
                            push_ib_post(
                                *tid,
                                &eff_op_subj,
                                rep.created_at_ms,
                                rep.media_epoch,
                                m,
                            );
                        }
                    }
                }
            }
        }
    }

    // 3. Synced Forums (`BOARDS` + `TOPIC_CACHE`)
    {
        let boards = BOARDS.read();
        let hidden_forums = DIRECTORY_HIDDEN_BOARDS.read();
        let topic_cache = TOPIC_CACHE.read();
        let file_dl = FILE_DOWNLOADS.read();
        let img_cache = IMAGES.read();
        let mut seen_forum_media: HashSet<[u8; 32]> = HashSet::new();

        for conv in topic_cache.values() {
            let owner = conv.params.board_owner;
            if boards.is_archived(owner) {
                continue;
            }
            let board_id_b58 = bs58::encode(owner.to_bytes()).into_string();
            if hidden_forums.contains_key(&board_id_b58) {
                continue;
            }
            let Some(board) = boards.map.get(&owner) else {
                continue;
            };
            let is_private =
                board.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private;
            let topic_id_b58 = bs58::encode(conv.params.topic_id).into_string();
            let route = format!("/forum/{board_id_b58}/topic/{topic_id_b58}");
            let board_name = board.display_name();

            let mut topic_title = String::new();

            let push_file_att = |seen: &mut std::collections::HashSet<[u8; 32]>,
                                 out: &mut Vec<UnifiedMediaItem>,
                                 parsed: crate::components::app::file_contract::ParsedFileAttachment,
                                 ts: i64,
                                 title_str: &str| {
                let att = parsed.att;
                if !is_forum_file_visual_media(&att.filename, &att.mime) {
                    return;
                }
                if parsed.nsfw && !show_nsfw {
                    return;
                }
                if !seen.insert(att.instance) {
                    return;
                }
                let sha_hex = hex_32(&att.sha256);
                let existing_cid = find_existing_share_by_sha256(
                    &sha_hex,
                    if is_private {
                        None
                    } else {
                        Some(route.as_str())
                    },
                )
                .map(|r| r.contract_id)
                .or_else(|| {
                    if is_private {
                        None
                    } else {
                        lookup_discovered_canonical_page_hex(&sha_hex, parsed.nsfw)
                    }
                });

                // Use cached thumbnail or cached image bytes for instant preview if already loaded.
                let thumb_b64 = parsed.thumb.as_ref().and_then(|t_att| {
                    if let Some(FileDownloadStatus::Ready(tb)) = file_dl.get(&t_att.instance) {
                        if fora_media_v2_core::is_valid_webp_thumb(tb) {
                            return Some(BASE64.encode(tb));
                        }
                    }
                    None
                });
                let thumb_src = thumb_b64
                    .as_ref()
                    .map(|b64| format!("data:image/webp;base64,{b64}"))
                    .or_else(|| {
                        if !is_video_mime_or_name(&att.mime, &att.filename) {
                            if let Some(FileDownloadStatus::Ready(raw)) = file_dl.get(&att.instance)
                            {
                                if raw.len() <= 512 * 1024 {
                                    return Some(format!(
                                        "data:{};base64,{}",
                                        att.mime,
                                        BASE64.encode(raw)
                                    ));
                                }
                            }
                        }
                        None
                    });

                let label = if title_str.trim().is_empty() {
                    board_name.clone()
                } else {
                    format!("{board_name} · {}", truncate_text(title_str, 32))
                };
                out.push(UnifiedMediaItem {
                    key: format!(
                        "forum-file:{}:{}",
                        board_id_b58,
                        bs58::encode(att.instance).into_string()
                    ),
                    in_my_shares: false,
                    in_imageboards: false,
                    in_forums: true,
                    has_custom_share_title: false,
                    sha256_hex: sha_hex,
                    filename: att.filename.clone(),
                    mime: att.mime.clone(),
                    total_bytes: att.total_bytes,
                    width: 0,
                    height: 0,
                    title: truncate_text(title_str, 64),
                    nsfw: parsed.nsfw,
                    created_at_ms: ts,
                    thumb_src,
                    standalone_contract_id: existing_cid,
                    encryption_key_b64: None,
                    is_album: false,
                    album_count: 0,
                    sources: vec![MediaSourceRef {
                        route: route.clone(),
                        label,
                        is_private_or_unlisted: is_private,
                        is_forum: true,
                    }],
                    payload_source: Some(StandalonePayloadSource::ForumFile {
                        board_owner: owner,
                        att,
                    }),
                    thumb_webp_b64: thumb_b64,
                });
            };

            let push_blob_img = |seen: &mut std::collections::HashSet<[u8; 32]>,
                                 out: &mut Vec<UnifiedMediaItem>,
                                 img: fora_core::board_state::images::ImageRef,
                                 ts: i64,
                                 title_str: &str| {
                if img.nsfw && !show_nsfw {
                    return;
                }
                if !seen.insert(img.instance) {
                    return;
                }
                let sha_hex = hex_32(&img.sha256);
                let existing_cid = find_existing_share_by_sha256(
                    &sha_hex,
                    if is_private {
                        None
                    } else {
                        Some(route.as_str())
                    },
                )
                .map(|r| r.contract_id)
                .or_else(|| {
                    if is_private {
                        None
                    } else {
                        lookup_discovered_canonical_page_hex(&sha_hex, img.nsfw)
                    }
                });
                let thumb_src = img_cache.get(&img.instance).and_then(|entry| {
                    if let ImageStatus::Ready(raw) = &entry.status {
                        if raw.len() <= 512 * 1024 {
                            return Some(format!(
                                "data:{};base64,{}",
                                img.mime,
                                BASE64.encode(raw)
                            ));
                        }
                    }
                    None
                });
                let ext = match img.mime.as_str() {
                    "image/webp" => "webp",
                    "image/png" => "png",
                    "image/gif" => "gif",
                    _ => "jpg",
                };
                let label = if title_str.trim().is_empty() {
                    board_name.clone()
                } else {
                    format!("{board_name} · {}", truncate_text(title_str, 32))
                };
                out.push(UnifiedMediaItem {
                    key: format!(
                        "forum-img:{}:{}",
                        board_id_b58,
                        bs58::encode(img.instance).into_string()
                    ),
                    in_my_shares: false,
                    in_imageboards: false,
                    in_forums: true,
                    has_custom_share_title: false,
                    sha256_hex: sha_hex,
                    filename: format!("image.{ext}"),
                    mime: img.mime.clone(),
                    total_bytes: img.bytes as u64,
                    width: img.width,
                    height: img.height,
                    title: truncate_text(title_str, 64),
                    nsfw: img.nsfw,
                    created_at_ms: ts,
                    thumb_src,
                    standalone_contract_id: existing_cid,
                    encryption_key_b64: None,
                    is_album: false,
                    album_count: 0,
                    sources: vec![MediaSourceRef {
                        route: route.clone(),
                        label,
                        is_private_or_unlisted: is_private,
                        is_forum: true,
                    }],
                    payload_source: Some(StandalonePayloadSource::ForumImage { img }),
                    thumb_webp_b64: None,
                });
            };

            if let TopicPartState::Head(ref st) = conv.state {
                let topic_ts = st.header.as_ref().map(|h| h.header.created_at).unwrap_or(0);
                if let Some((title_sealed, body_sealed)) = effective_topic_content(board, st) {
                    if let Some(TopicPostContentV1::Text(tl)) =
                        read_post_content(board, &title_sealed)
                    {
                        topic_title = tl;
                    }
                    if let Some(TopicPostContentV1::Text(body)) =
                        read_post_content(board, &body_sealed)
                    {
                        let (_, files) = extract_file_tokens_with_flags(&body);
                        for f in files {
                            push_file_att(&mut seen_forum_media, &mut items, f, topic_ts, &topic_title);
                        }
                    }
                }
                for img in effective_topic_images(board, st) {
                    push_blob_img(&mut seen_forum_media, &mut items, img, topic_ts, &topic_title);
                }
            }

            for (&pid, post) in conv.state.posts() {
                if conv.state.is_deleted(pid) {
                    continue;
                }
                let post_ts = post.post.created_at;
                if let Some(body_sealed) = effective_post_content(board, &conv.state, pid) {
                    if let Some(TopicPostContentV1::Text(body)) =
                        read_post_content(board, &body_sealed)
                    {
                        let (_, files) = extract_file_tokens_with_flags(&body);
                        for f in files {
                            push_file_att(&mut seen_forum_media, &mut items, f, post_ts, &topic_title);
                        }
                    }
                }
                for img in effective_post_images(board, &conv.state, pid) {
                    push_blob_img(&mut seen_forum_media, &mut items, img, post_ts, &topic_title);
                }
            }
        }
    }

    merge_unified_media_items(items)
}

/// Shared modal triggered from Imageboard cards/lightbox or `#/media` to confirm
/// privacy boundaries and publish an immutable standalone Freenet page.
#[component]
pub fn StandaloneShareModal() -> Element {
    // Strict unconditional hook ordering before any early return.
    let mut title_input = use_signal(String::new);
    let mut nsfw_flag = use_signal(|| false);
    let mut encrypt_flag = use_signal(|| false);
    let mut include_backlink = use_signal(|| true);
    let mut last_req_key = use_signal(String::new);
    let mut publishing = use_signal(|| false);
    let mut progress_msg = use_signal(|| Option::<String>::None);
    let mut error_msg = use_signal(|| Option::<String>::None);
    let mut published = use_signal(|| Option::<(LocalMediaShareRecord, bool)>::None);
    let mut discovered_existing_cid = use_signal(|| Option::<String>::None);
    let mut probing_existing = use_signal(|| false);

    use_effect(move || {
        let req_opt = PENDING_STANDALONE_SHARE.read().clone();
        match req_opt {
            Some(req) => {
                let key = format!(
                    "{}:{}:{:?}",
                    req.sha256_hex, req.is_private_or_unlisted, req.public_source_route
                );
                if *last_req_key.peek() != key {
                    last_req_key.set(key);
                    title_input.set(req.default_title.clone());
                    nsfw_flag.set(req.default_nsfw);
                    encrypt_flag.set(req.is_private_or_unlisted);
                    include_backlink
                        .set(!req.is_private_or_unlisted && req.public_source_route.is_some());
                    publishing.set(false);
                    progress_msg.set(None);
                    error_msg.set(None);
                    published.set(None);
                    discovered_existing_cid.set(None);
                    probing_existing.set(false);
                }
            }
            None => {
                if !last_req_key.peek().is_empty() {
                    last_req_key.set(String::new());
                    encrypt_flag.set(false);
                    publishing.set(false);
                    progress_msg.set(None);
                    error_msg.set(None);
                    published.set(None);
                    discovered_existing_cid.set(None);
                    probing_existing.set(false);
                }
            }
        }
    });

    // For public sources ONLY, check Freenet for an existing canonical page matching
    // `(sha256, nsfw_flag)` so another user's already-published page is found immediately
    // with zero re-upload (never auto-probes private forums or unlisted imageboards).
    use_effect(move || {
        let Some(req) = PENDING_STANDALONE_SHARE.read().clone() else {
            return;
        };
        if req.is_private_or_unlisted {
            discovered_existing_cid.set(None);
            probing_existing.set(false);
            return;
        }
        let chosen_nsfw = *nsfw_flag.read();
        let Some(sha) = parse_sha256_hex_32(&req.sha256_hex) else {
            return;
        };
        if let Some(cid) = lookup_discovered_canonical_page(sha, chosen_nsfw) {
            discovered_existing_cid.set(Some(cid));
            probing_existing.set(false);
            return;
        }
        discovered_existing_cid.set(None);
        probing_existing.set(true);
        let req_sha = req.sha256_hex.clone();
        spawn(async move {
            let found = probe_canonical_media_page(sha, chosen_nsfw).await;
            let still_same = PENDING_STANDALONE_SHARE
                .peek()
                .as_ref()
                .is_some_and(|cur| cur.sha256_hex == req_sha)
                && *nsfw_flag.peek() == chosen_nsfw;
            if still_same {
                discovered_existing_cid.set(found);
                probing_existing.set(false);
            }
        });
    });

    let Some(req) = PENDING_STANDALONE_SHARE.read().clone() else {
        return rsx! {};
    };

    let badge = format_badge_for_media(&req.mime, &req.filename);
    let size_label = format_human_bytes(req.total_bytes);
    let dims_label = if req.width > 0 && req.height > 0 {
        format!("{}×{} · {size_label}", req.width, req.height)
    } else {
        size_label.clone()
    };
    let thumb_url = req
        .thumb_webp_b64
        .as_ref()
        .map(|b64| format!("data:image/webp;base64,{b64}"));
    let is_busy = *publishing.read();
    let pub_result = published.read().clone();
    let req_for_publish = req.clone();

    rsx! {
        div {
            class: "fixed inset-0 z-[130] bg-black/70 flex items-center justify-center p-3 sm:p-4",
            role: "dialog",
            aria_modal: "true",
            aria_label: t("Share standalone page"),
            onclick: move |_| {
                if !*publishing.peek() {
                    close_standalone_share_modal();
                }
            },
            div {
                class: "w-full max-w-md rounded-2xl border border-border bg-panel shadow-2xl overflow-hidden",
                onclick: move |e: MouseEvent| e.stop_propagation(),
                // Header
                div { class: "px-4 py-3 border-b border-border flex items-center justify-between gap-2",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdGlobe, size: 17, class: "text-accent flex-shrink-0" }
                        h2 { class: "text-sm font-bold text-text truncate",
                            {if req.is_private_or_unlisted {
                                t("Create a public shareable copy?")
                            } else {
                                t("Share standalone Freenet page")
                            }}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "h-7 w-7 inline-flex items-center justify-center rounded-lg hover:bg-surface text-text-muted hover:text-text flex-shrink-0",
                        aria_label: t("Close"),
                        title: t("Close"),
                        disabled: is_busy,
                        onclick: move |_| close_standalone_share_modal(),
                        Ld { icon: LdX, size: 15 }
                    }
                }

                // Body
                div { class: "p-4 space-y-3.5 text-xs",
                    // Media summary card
                    div { class: "flex items-center gap-3 p-2.5 rounded-xl bg-surface border border-border",
                        if let Some(turl) = thumb_url {
                            img {
                                src: "{turl}",
                                alt: "{req.filename}",
                                class: "w-14 h-14 rounded-lg object-cover bg-black/80 flex-shrink-0 border border-border/60",
                            }
                        } else {
                            div { class: "w-14 h-14 rounded-lg bg-panel border border-border flex items-center justify-center text-accent flex-shrink-0",
                                if is_video_mime_or_name(&req.mime, &req.filename) {
                                    Ld { icon: LdFilm, size: 22 }
                                } else {
                                    Ld { icon: LdImage, size: 22 }
                                }
                            }
                        }
                        div { class: "min-w-0 flex-1 space-y-0.5",
                            p { class: "text-text font-medium truncate", title: "{req.filename}", "{req.filename}" }
                            div { class: "flex items-center gap-1.5 flex-wrap text-[11px] text-text-muted font-mono",
                                span { class: "px-1.5 py-0.5 rounded bg-panel border border-border text-text font-semibold text-[10px]", "{badge}" }
                                span { "{dims_label}" }
                            }
                        }
                    }

                    // Privacy warning for Private E2E forums & Unlisted imageboards
                    if req.is_private_or_unlisted && pub_result.is_none() && !*encrypt_flag.read() {
                        div { class: "p-3 rounded-xl border border-amber-500/40 bg-amber-500/10 text-amber-400 space-y-1.5",
                            div { class: "flex items-center gap-1.5 font-semibold text-xs",
                                Ld { icon: LdShieldAlert, size: 15, class: "flex-shrink-0" }
                                span { {tf("From {kind}", &[("kind", &req.privacy_source_kind)])} }
                            }
                            p { class: "text-[11px] leading-relaxed text-text/90",
                                {t("Only this single file will become publicly accessible to anyone with its URL. Your private forum or unlisted board stays private — no board name, ID, link, or encryption keys are included.")}
                            }
                        }
                    }

                    // Canonical page already discovered on Freenet (published by any user)
                    if pub_result.is_none() && !req.is_private_or_unlisted && !*encrypt_flag.read() {
                        if let Some(found_cid) = discovered_existing_cid.read().clone() {
                            {
                                let cur_title = title_input.read().clone();
                                let cur_route = if *include_backlink.read() {
                                    req.public_source_route.as_deref()
                                } else {
                                    None
                                };
                                let cur_label = if *include_backlink.read() {
                                    req.public_source_label.as_deref()
                                } else {
                                    None
                                };
                                let open_href = standalone_page_local_url_with_context(
                                    &found_cid,
                                    &cur_title,
                                    cur_route,
                                    cur_label,
                                );
                                let share_url_ctx = standalone_page_share_url_with_context(
                                    &found_cid,
                                    &cur_title,
                                    cur_route,
                                    cur_label,
                                );
                                let short_url = standalone_page_share_url(&found_cid);
                                let has_ctx = !build_context_query(&cur_title, cur_route, cur_label).is_empty();
                                rsx! {
                                    div { class: "p-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 space-y-2",
                                        div { class: "flex items-center gap-1.5 text-emerald-400 font-semibold text-[11px]",
                                            Ld { icon: LdCheck, size: 14, class: "flex-shrink-0" }
                                            span { {t("Canonical page already exists on Freenet — ready to share without re-uploading.")} }
                                        }
                                        div { class: "flex items-center gap-1.5 flex-wrap",
                                            a {
                                                href: "{open_href}",
                                                target: "_blank",
                                                rel: "noopener noreferrer",
                                                class: "inline-flex items-center gap-1 h-7 px-2.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold transition-colors",
                                                Ld { icon: LdExternalLink, size: 12 }
                                                span { {t("Open page")} }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 h-7 px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text font-medium transition-colors",
                                                onclick: move |_| {
                                                    crate::util::copy_to_clipboard(&share_url_ctx);
                                                    crate::components::app::toasts::show(t("Standalone page link copied."));
                                                },
                                                Ld { icon: LdCopy, size: 12 }
                                                span { {t("Copy link")} }
                                            }
                                            if has_ctx {
                                                button {
                                                    r#type: "button",
                                                    class: "inline-flex items-center gap-1 h-7 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text font-medium transition-colors",
                                                    onclick: move |_| {
                                                        crate::util::copy_to_clipboard(&short_url);
                                                        crate::components::app::toasts::show(t("Standalone page link copied."));
                                                    },
                                                    Ld { icon: LdLink, size: 11 }
                                                    span { {t("Short link")} }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else if *probing_existing.read() {
                            div { class: "px-3 py-1.5 rounded-lg bg-surface border border-border text-[11px] text-text-muted",
                                {t("Checking if standalone page already exists…")}
                            }
                        }
                    }

                    if let Some((rec, reused)) = pub_result {
                        {
                            let is_encrypted = rec.encryption_key_b64.is_some();
                            let open_href = standalone_record_local_url(&rec);
                            let share_url_copy = standalone_record_share_url(&rec);
                            let is_canonical = !is_encrypted
                                && !rec.is_album
                                && parse_sha256_hex_32(&rec.sha256_hex).is_some_and(|sha| {
                                    rec.contract_id
                                        == canonical_media_page_contract_id(sha, rec.nsfw)
                                });
                            let has_ctx = is_canonical
                                && !build_context_query(
                                    &rec.title,
                                    rec.source_route.as_deref(),
                                    rec.source_label.as_deref(),
                                )
                                .is_empty();
                            let short_url = standalone_page_share_url(&rec.contract_id);
                            let raw_url_copy = if !is_encrypted && !rec.is_album {
                                Some(standalone_asset_share_url(
                                    &rec.contract_id,
                                    &rec.mime,
                                    &rec.filename,
                                ))
                            } else {
                                None
                            };
                            let short_cid = short_contract_id(&rec.contract_id);
                            rsx! {
                                div { class: "p-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 space-y-2.5",
                                    div { class: "flex items-center gap-2 text-emerald-400 font-semibold",
                                        Ld { icon: LdCheck, size: 15 }
                                        span {
                                            {if is_encrypted {
                                                t("Encrypted standalone page published on Freenet.")
                                            } else if reused {
                                                t("Standalone page already exists — reused.")
                                            } else {
                                                t("Standalone page published on Freenet.")
                                            }}
                                        }
                                    }
                                    div { class: "flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-panel border border-border font-mono text-[11px] text-text-muted",
                                        span { class: "truncate", title: "{rec.contract_id}", "{short_cid}" }
                                        span { class: "text-[10px] text-emerald-400 flex-shrink-0",
                                            {if is_encrypted { t("Encrypted") } else { t("Immutable") }}
                                        }
                                    }
                                    div { class: "flex items-center gap-2 flex-wrap pt-0.5",
                                        a {
                                            href: "{open_href}",
                                            target: "_blank",
                                            rel: "noopener noreferrer",
                                            class: "flex-1 inline-flex items-center justify-center gap-1.5 h-8 px-3 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold transition-colors",
                                            Ld { icon: LdExternalLink, size: 13 }
                                            span { {t("Open page")} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex-1 inline-flex items-center justify-center gap-1.5 h-8 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium transition-colors",
                                            onclick: move |_| {
                                                crate::util::copy_to_clipboard(&share_url_copy);
                                                crate::components::app::toasts::show(t("Standalone page link copied."));
                                            },
                                            Ld { icon: LdCopy, size: 13 }
                                            span { {t("Copy link")} }
                                        }
                                        if let Some(raw_url) = raw_url_copy {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center justify-center gap-1 h-8 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium transition-colors",
                                                title: t("Copy direct raw file link"),
                                                onclick: move |_| {
                                                    crate::util::copy_to_clipboard(&raw_url);
                                                    crate::components::app::toasts::show(t("Raw media link copied."));
                                                },
                                                Ld { icon: LdImage, size: 12 }
                                                span { {t("Copy raw")} }
                                            }
                                        }
                                        if has_ctx {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center justify-center gap-1 h-8 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text font-medium transition-colors",
                                                onclick: move |_| {
                                                    crate::util::copy_to_clipboard(&short_url);
                                                    crate::components::app::toasts::show(t("Standalone page link copied."));
                                                },
                                                Ld { icon: LdLink, size: 12 }
                                                span { {t("Short link")} }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        // Configuration options before publish
                        div { class: "space-y-2.5",
                            div { class: "space-y-1",
                                label { class: "block text-[11px] font-medium text-text-muted",
                                    {t("Title / caption (optional)")}
                                }
                                input {
                                    r#type: "text",
                                    class: "w-full h-8 px-2.5 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                                    placeholder: t("Optional caption shown above the media"),
                                    maxlength: "120",
                                    disabled: is_busy,
                                    value: "{title_input}",
                                    oninput: move |e| title_input.set(e.value()),
                                }
                            }
                            label { class: "flex items-start gap-2 text-xs text-text cursor-pointer select-none",
                                input {
                                    r#type: "checkbox",
                                    class: "accent-accent mt-0.5",
                                    disabled: is_busy,
                                    checked: *encrypt_flag.read(),
                                    onchange: move |e| encrypt_flag.set(e.checked()),
                                }
                                div { class: "min-w-0",
                                    span { class: "font-medium", {t("Encrypt (only people with the link can view)")} }
                                    p { class: "text-[11px] text-text-muted",
                                        {t("Encrypted in your browser; decryption key stays in the URL. No raw link.")}
                                    }
                                }
                            }
                            label { class: "flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                                input {
                                    r#type: "checkbox",
                                    class: "accent-accent",
                                    disabled: is_busy,
                                    checked: *nsfw_flag.read(),
                                    onchange: move |e| nsfw_flag.set(e.checked()),
                                }
                                span { {t("Mark as NSFW (blurred until visitor clicks)")} }
                            }
                            if !*encrypt_flag.read() && !req.is_private_or_unlisted && req.public_source_route.is_some() {
                                label { class: "flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                                    input {
                                        r#type: "checkbox",
                                        class: "accent-accent",
                                        disabled: is_busy,
                                        checked: *include_backlink.read(),
                                        onchange: move |e| include_backlink.set(e.checked()),
                                    }
                                    span { class: "min-w-0 truncate",
                                        {if let Some(ref lbl) = req.public_source_label {
                                            tf("Include link back to {label}", &[("label", lbl)])
                                        } else {
                                            t("Include link back to discussion")
                                        }}
                                    }
                                }
                            }
                        }

                        if let Some(msg) = progress_msg.read().clone() {
                            div { class: "flex items-center gap-2 px-3 py-2 rounded-lg bg-surface border border-border text-text-muted",
                                span { class: "h-3.5 w-3.5 animate-spin rounded-full border-2 border-accent border-t-transparent flex-shrink-0" }
                                span { "{msg}" }
                            }
                        }
                        if let Some(err) = error_msg.read().clone() {
                            div { class: "px-3 py-2 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 break-words",
                                "{err}"
                            }
                        }

                        div { class: "flex items-center justify-end gap-2 pt-1",
                            button {
                                r#type: "button",
                                class: "h-8 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium transition-colors",
                                disabled: is_busy,
                                onclick: move |_| close_standalone_share_modal(),
                                {t("Cancel")}
                            }
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 h-8 px-3.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-60 text-white font-semibold transition-colors",
                                disabled: is_busy,
                                onclick: move |_| {
                                    let r = req_for_publish.clone();
                                    let chosen_title = title_input.peek().clone();
                                    let chosen_nsfw = *nsfw_flag.peek();
                                    let chosen_encrypt = *encrypt_flag.peek();
                                    let chosen_backlink =
                                        !chosen_encrypt && !r.is_private_or_unlisted && *include_backlink.peek();
                                    publishing.set(true);
                                    error_msg.set(None);
                                    progress_msg.set(Some(t("Loading media bytes…")));
                                    spawn(async move {
                                        let bytes = match resolve_payload_bytes(&r.payload_source).await {
                                            Ok(b) => b,
                                            Err(err) => {
                                                error_msg.set(Some(err));
                                                progress_msg.set(None);
                                                publishing.set(false);
                                                return;
                                            }
                                        };
                                        let pub_req = StandalonePublishRequest {
                                            bytes,
                                            filename: r.filename.clone(),
                                            mime: r.mime.clone(),
                                            width: r.width,
                                            height: r.height,
                                            title: chosen_title,
                                            nsfw: chosen_nsfw,
                                            thumb_webp_b64: r.thumb_webp_b64.clone(),
                                            public_source_route: if chosen_backlink {
                                                r.public_source_route.clone()
                                            } else {
                                                None
                                            },
                                            public_source_label: if chosen_backlink {
                                                r.public_source_label.clone()
                                            } else {
                                                None
                                            },
                                            allow_dedup: !chosen_encrypt,
                                            max_bytes: MAX_RESHARE_MEDIA_BYTES,
                                            encrypt: chosen_encrypt,
                                        };
                                        match publish_standalone_media(pub_req, |step| {
                                            progress_msg.set(Some(t(step)));
                                        })
                                        .await
                                        {
                                            Ok(res) => {
                                                published.set(Some((res.record, res.reused)));
                                                progress_msg.set(None);
                                                publishing.set(false);
                                            }
                                            Err(err) => {
                                                error_msg.set(Some(err));
                                                progress_msg.set(None);
                                                publishing.set(false);
                                            }
                                        }
                                    });
                                },
                                if *encrypt_flag.read() {
                                    Ld { icon: LdLock, size: 13 }
                                } else {
                                    Ld { icon: LdGlobe, size: 13 }
                                }
                                span {
                                    {if is_busy {
                                        t("Publishing…")
                                    } else if *encrypt_flag.read() {
                                        t("Publish encrypted page")
                                    } else if req.is_private_or_unlisted {
                                        t("Create public copy")
                                    } else {
                                        t("Publish standalone page")
                                    }}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Personal `#/media` view: direct standalone upload + unified local gallery.
#[component]
pub fn MediaView() -> Element {
    let mut active_tab = use_signal(|| MediaTab::All);
    let mut search_query = use_signal(String::new);

    // Direct upload composer signals
    let mut staged = use_signal(|| Option::<StagedDirectUpload>::None);
    let mut upload_title = use_signal(String::new);
    let mut upload_nsfw = use_signal(|| false);
    let mut upload_encrypt = use_signal(|| false);
    let mut upload_keep_original = use_signal(|| false);
    let mut upload_preparing = use_signal(|| false);
    let mut upload_publishing = use_signal(|| false);
    let mut upload_status = use_signal(|| Option::<String>::None);
    let mut upload_error = use_signal(|| Option::<String>::None);
    let mut last_published = use_signal(|| Option::<(LocalMediaShareRecord, bool)>::None);
    let mut confirm_remove_cid = use_signal(|| Option::<String>::None);
    let mut saving_item_key = use_signal(|| Option::<String>::None);
    let mut expanded_sources = use_signal(HashSet::<String>::new);
    let mut prefetched_ib_boards = use_signal(HashSet::<[u8; 32]>::new);
    let mut prefetched_forum_topics = use_signal(HashSet::<(KeySetId, [u8; 32])>::new);
    let mut prefetched_forum_thumbs = use_signal(HashSet::<[u8; 32]>::new);
    let mut active_sync_tasks = use_signal(|| 0usize);

    // Multi-media Album modal signals
    let mut album_modal_open = use_signal(|| false);
    let mut album_title = use_signal(String::new);
    let mut album_nsfw = use_signal(|| false);
    let mut album_encrypt = use_signal(|| false);
    let mut album_keep_originals = use_signal(|| false);
    let mut album_items = use_signal(Vec::<StagedDirectUpload>::new);
    let mut album_preparing = use_signal(|| false);
    let mut album_publishing = use_signal(|| false);
    let mut album_status = use_signal(|| Option::<String>::None);
    let mut album_error = use_signal(|| Option::<String>::None);
    let mut album_published = use_signal(|| Option::<LocalMediaShareRecord>::None);

    // Save standalone link modal signals
    let mut save_link_modal_open = use_signal(|| false);
    let mut save_link_url = use_signal(String::new);
    let mut save_link_title = use_signal(String::new);
    let mut save_link_is_album = use_signal(|| false);
    let mut save_link_error = use_signal(|| Option::<String>::None);

    // Inline media viewer / video player lightbox signals
    let mut lightbox_item = use_signal(|| Option::<UnifiedMediaItem>::None);
    let mut lightbox_loading = use_signal(|| false);
    let mut lightbox_url = use_signal(|| Option::<String>::None);
    let mut lightbox_owns_url = use_signal(|| false);
    let mut lightbox_bytes = use_signal(|| Option::<Vec<u8>>::None);
    let mut lightbox_error = use_signal(|| Option::<String>::None);

    let clear_lightbox = move || {
        let mut lb_item = lightbox_item;
        let mut lb_loading = lightbox_loading;
        let mut lb_url = lightbox_url;
        let mut lb_owns = lightbox_owns_url;
        let mut lb_bytes = lightbox_bytes;
        let mut lb_err = lightbox_error;
        #[cfg(target_arch = "wasm32")]
        if *lb_owns.peek() {
            if let Some(u) = lb_url.peek().as_ref() {
                let _ = web_sys::Url::revoke_object_url(u);
            }
        }
        lb_item.set(None);
        lb_loading.set(false);
        lb_url.set(None);
        lb_owns.set(false);
        lb_bytes.set(None);
        lb_err.set(None);
    };

    use_drop(move || {
        #[cfg(target_arch = "wasm32")]
        if *lightbox_owns_url.peek() {
            if let Some(u) = lightbox_url.peek().as_ref() {
                let _ = web_sys::Url::revoke_object_url(u);
            }
        }
    });

    use_effect(move || {
        sync_current_hash("/media");
    });

    // Ctrl+V clipboard image paste + OS file drag-and-drop anywhere on `#/media`
    // stages the file immediately for standalone Freenet page publishing.
    let dragging_files = use_signal(|| false);
    #[cfg(target_arch = "wasm32")]
    {
        let _paste_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_image_paste_listener(
                move |files| {
                    let Some(file) = files.into_iter().next() else {
                        return false;
                    };
                    if *upload_preparing.peek()
                        || *upload_publishing.peek()
                        || PENDING_STANDALONE_SHARE.peek().is_some()
                        || lightbox_item.peek().is_some()
                        || crate::components::imageboard_view::IB_LIGHTBOX.peek().is_some()
                    {
                        return false;
                    }
                    upload_preparing.set(true);
                    upload_error.set(None);
                    last_published.set(None);
                    spawn(async move {
                        match crate::components::conversation::image_composer::read_web_file_bytes(
                            file,
                        )
                        .await
                        {
                            Ok((fname, mime, raw)) => {
                                match prepare_direct_upload_bytes(fname, mime, raw).await {
                                    Ok(prep) => {
                                        staged.set(Some(prep));
                                        crate::components::app::toasts::show(t(
                                            "Image pasted from clipboard.",
                                        ));
                                    }
                                    Err(err) => upload_error.set(Some(err)),
                                }
                            }
                            Err(err) => upload_error.set(Some(err)),
                        }
                        upload_preparing.set(false);
                    });
                    true
                },
            )
        });
        let _drop_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_file_drop_listener(
                dragging_files,
                move || {
                    !*upload_preparing.peek()
                        && !*upload_publishing.peek()
                        && PENDING_STANDALONE_SHARE.peek().is_none()
                        && lightbox_item.peek().is_none()
                        && crate::components::imageboard_view::IB_LIGHTBOX.peek().is_none()
                },
                move |files| {
                    let total = files.len();
                    let Some(file) = files.into_iter().next() else {
                        return false;
                    };
                    if total > 1 {
                        crate::components::app::toasts::show(t(
                            "One file at a time; staged the first file.",
                        ));
                    }
                    upload_preparing.set(true);
                    upload_error.set(None);
                    last_published.set(None);
                    spawn(async move {
                        match crate::components::conversation::image_composer::read_web_file_bytes(
                            file,
                        )
                        .await
                        {
                            Ok((fname, mime, raw)) => {
                                match prepare_direct_upload_bytes(fname, mime, raw).await {
                                    Ok(prep) => {
                                        staged.set(Some(prep));
                                        if let Some(el) = web_sys::window()
                                            .and_then(|w| w.document())
                                            .and_then(|d| d.get_element_by_id("fora-media-upload-card"))
                                        {
                                            el.scroll_into_view();
                                        }
                                    }
                                    Err(err) => upload_error.set(Some(err)),
                                }
                            }
                            Err(err) => upload_error.set(Some(err)),
                        }
                        upload_preparing.set(false);
                    });
                    true
                },
            )
        });
    }

    // Hydrate Imageboards directory + PoW signals from the local Freenet node
    // when opening `#/media` directly (or after a full page reload).
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        let pow_engine = IB_PREFS.read().pow_signal_engine;
        if !ready {
            return;
        }
        ensure_recent_pow_signal_shards_loaded(PowSignalScope::ImageboardsDirectory, pow_engine);
        spawn(async move {
            active_sync_tasks.with_mut(|c| *c = c.saturating_add(1));
            fetch_beta_directory().await;
            active_sync_tasks.with_mut(|c| *c = c.saturating_sub(1));
        });
    });

    // Hydrate imageboard contracts into RAM from the local Freenet node:
    // - Always fetches SFW favorites, known boards, and public directory boards.
    // - Keeps zero requests toward NSFW/Spicy boards while `Show NSFW` is OFF;
    //   as soon as the user enables `Show NSFW`, fetches NSFW/Spicy boards on demand.
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if !ready {
            return;
        }
        let prefs_snap = IB_PREFS.read().clone();
        let allow_nsfw = prefs_snap.media_show_nsfw;
        let dir_snap = IB_DIRECTORY.read().clone();
        let live_snap = IB_BOARDS.read().clone();
        let already = prefetched_ib_boards.peek().clone();

        // Map live/legacy board instance -> directory entry for rating & delist checks.
        let mut dir_by_inst: HashMap<[u8; 32], &fora_imageboard_core::IbDirectoryEntryV1> =
            HashMap::new();
        for entry in dir_snap.entries.values() {
            let live_inst =
                ib_board_instance_from_parts(entry.owner_founding, entry.salt, entry.fork_of);
            dir_by_inst.insert(entry.board_instance, entry);
            dir_by_inst.insert(live_inst, entry);
        }

        let (pow_snapshot, dir_targets) = read_ib_pow_signal_snapshot(prefs_snap.pow_signal_engine);

        let mut to_fetch: Vec<[u8; 32]> = Vec::new();
        let mut queued: HashSet<[u8; 32]> = HashSet::new();

        // 1. User's Favorites + known/owned/visited boards first
        let mut personal_ids: Vec<String> = prefs_snap.favorites.iter().cloned().collect();
        for bid in prefs_snap.known_boards.keys() {
            if !prefs_snap.favorites.contains(bid) {
                personal_ids.push(bid.clone());
            }
        }
        for bid_b58 in personal_ids {
            let Ok(raw) = bs58::decode(&bid_b58).into_vec() else {
                continue;
            };
            let Ok(raw_inst) = <[u8; 32]>::try_from(raw.as_slice()) else {
                continue;
            };
            let live_inst = resolve_current_board_instance(raw_inst);
            let live_b58 = bs58::encode(live_inst).into_string();
            if is_ib_board_burned(&prefs_snap, live_inst)
                || is_ib_board_burned(&prefs_snap, raw_inst)
            {
                continue;
            }
            if prefs_snap.hidden_boards.contains(&bid_b58)
                || prefs_snap.hidden_boards.contains(&live_b58)
            {
                continue;
            }
            // If we already know from the directory that this board is NSFW/Spicy,
            // do not fetch it until the user explicitly enables `Show NSFW`.
            if let Some(entry) = dir_by_inst.get(&live_inst).or_else(|| dir_by_inst.get(&raw_inst))
            {
                let rating = entry.effective_content_rating();
                if matches!(rating, ContentRatingV2::Nsfw | ContentRatingV2::Spicy) && !allow_nsfw {
                    continue;
                }
            }
            if !live_snap.contains_key(&live_inst)
                && !already.contains(&live_inst)
                && queued.insert(live_inst)
            {
                to_fetch.push(live_inst);
            }
        }

        // 2. Public directory boards (up to 24 additional boards)
        let mut dir_added = 0usize;
        for entry in dir_snap.entries.values() {
            let live_inst =
                ib_board_instance_from_parts(entry.owner_founding, entry.salt, entry.fork_of);
            if dir_snap.delisted.contains_key(&entry.board_instance)
                || dir_snap.delisted.contains_key(&live_inst)
                || is_ib_board_burned(&prefs_snap, live_inst)
                || is_ib_board_burned(&prefs_snap, entry.board_instance)
            {
                continue;
            }
            let b58 = bs58::encode(live_inst).into_string();
            let is_fav = prefs_snap.favorites.contains(&b58);
            if prefs_snap.hidden_boards.contains(&b58) {
                continue;
            }
            if entry.owner_stepped_down && !prefs_snap.show_abandoned {
                continue;
            }
            let rating = live_snap
                .get(&live_inst)
                .map(|lb| lb.config.effective_content_rating())
                .unwrap_or_else(|| entry.effective_content_rating());
            if matches!(rating, ContentRatingV2::Nsfw | ContentRatingV2::Spicy) && !allow_nsfw {
                continue;
            }
            if prefs_snap.pow_signal_filter && !is_fav {
                let pow_tid = ib_pow_signal_target_id(live_inst);
                let med = median_deboost_for_target(&pow_snapshot, &dir_targets, pow_tid);
                let eval = evaluate_signal(
                    PowSignalScope::ImageboardsDirectory,
                    &pow_snapshot,
                    pow_tid,
                    0,
                    med,
                );
                if matches!(
                    eval.status,
                    PowSignalStatus::Deboosted | PowSignalStatus::Contested
                ) {
                    continue;
                }
            }
            if !live_snap.contains_key(&live_inst)
                && !already.contains(&live_inst)
                && queued.insert(live_inst)
            {
                to_fetch.push(live_inst);
                dir_added += 1;
                if dir_added >= 24 {
                    break;
                }
            }
        }

        if !to_fetch.is_empty() {
            prefetched_ib_boards.with_mut(|s| {
                for inst in &to_fetch {
                    s.insert(*inst);
                }
            });
            spawn(async move {
                active_sync_tasks.with_mut(|c| *c = c.saturating_add(1));
                for inst in to_fetch {
                    let _ = fetch_ib_board_with_migration(inst, false).await;
                }
                active_sync_tasks.with_mut(|c| *c = c.saturating_sub(1));
            });
        }
    });

    // Hydrate recent topics from the user's joined Forums into `TOPIC_CACHE`
    // (capped at 20 total topics so we stay well below `MAX_CACHED_TOPICS = 48`).
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if !ready {
            return;
        }
        let boards_snap = BOARDS.read().clone();
        let hidden_forums = DIRECTORY_HIDDEN_BOARDS.read().clone();
        let cache_snap = TOPIC_CACHE.read().clone();
        let already = prefetched_forum_topics.peek().clone();

        let mut loaded_topics: HashSet<(KeySetId, [u8; 32])> = HashSet::new();
        for conv in cache_snap.values() {
            if conv.synced && conv.state.is_loaded() {
                loaded_topics.insert((conv.params.board_owner, conv.params.topic_id));
            }
        }

        let mut candidates: Vec<(i64, KeySetId, MessageId)> = Vec::new();
        for (&owner, board) in &boards_snap.map {
            if board.spectator || boards_snap.is_archived(owner) {
                continue;
            }
            if hidden_forums.contains_key(&bs58::encode(owner.to_bytes()).into_string()) {
                continue;
            }
            let mut per_board: Vec<(i64, MessageId)> = board
                .board_state
                .topics
                .entries
                .iter()
                .filter(|e| {
                    !board.board_state.topics.is_hidden(&e.entry.topic_id)
                        && board.board_state.topics.merged_into(&e.entry.topic_id).is_none()
                })
                .map(|e| (e.entry.created_at, e.entry.topic_id))
                .collect();
            per_board.sort_by(|a, b| b.0.cmp(&a.0));
            for (ts, tid) in per_board.into_iter().take(5) {
                let key = (owner, *tid.as_bytes());
                if !loaded_topics.contains(&key) && !already.contains(&key) {
                    candidates.push((ts, owner, tid));
                }
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0));
        candidates.truncate(20);

        if !candidates.is_empty() {
            prefetched_forum_topics.with_mut(|s| {
                for &(_, owner, tid) in &candidates {
                    s.insert((owner, *tid.as_bytes()));
                }
            });
            spawn(async move {
                active_sync_tasks.with_mut(|c| *c = c.saturating_add(1));
                for (_, owner, tid) in candidates {
                    let _ = load_topic(owner, tid, 0).await;
                }
                active_sync_tasks.with_mut(|c| *c = c.saturating_sub(1));
            });
        }
    });

    // Hydrate lightweight Forum media thumbnails (only tiny `thumb` attachments &
    // legacy blob images, respecting the session-only `Show NSFW` flag).
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if !ready {
            return;
        }
        let allow_nsfw = IB_PREFS.read().media_show_nsfw;
        let boards_snap = BOARDS.read().clone();
        let hidden_forums = DIRECTORY_HIDDEN_BOARDS.read().clone();
        let cache_snap = TOPIC_CACHE.read().clone();
        let file_dl_snap = FILE_DOWNLOADS.read().clone();
        let img_snap = IMAGES.read().clone();
        let already = prefetched_forum_thumbs.peek().clone();

        let mut file_thumbs_to_fetch: Vec<(KeySetId, fora_file_core::FileAttachmentRefV1)> =
            Vec::new();
        let mut blob_imgs_to_fetch: Vec<([u8; 32], [u8; 32])> = Vec::new();
        let mut queued: HashSet<[u8; 32]> = HashSet::new();

        for conv in cache_snap.values() {
            let owner = conv.params.board_owner;
            if boards_snap.is_archived(owner)
                || hidden_forums.contains_key(&bs58::encode(owner.to_bytes()).into_string())
            {
                continue;
            }
            let Some(board) = boards_snap.map.get(&owner) else {
                continue;
            };
            let consider_text = |queued: &mut HashSet<[u8; 32]>,
                                 out: &mut Vec<(KeySetId, fora_file_core::FileAttachmentRefV1)>,
                                 body: &str| {
                let (_, files) = extract_file_tokens_with_flags(body);
                for f in files {
                    if !is_forum_file_visual_media(&f.att.filename, &f.att.mime) {
                        continue;
                    }
                    if f.nsfw && !allow_nsfw {
                        continue;
                    }
                    if let Some(t_att) = f.thumb {
                        if !file_dl_snap.contains_key(&t_att.instance)
                            && !already.contains(&t_att.instance)
                            && queued.insert(t_att.instance)
                            && out.len() < 24
                        {
                            out.push((owner, t_att));
                        }
                    }
                }
            };

            if let TopicPartState::Head(ref st) = conv.state {
                if let Some((_, body_sealed)) = effective_topic_content(board, st) {
                    if let Some(TopicPostContentV1::Text(body)) =
                        read_post_content(board, &body_sealed)
                    {
                        consider_text(&mut queued, &mut file_thumbs_to_fetch, &body);
                    }
                }
                for img in effective_topic_images(board, st) {
                    if img.nsfw && !allow_nsfw {
                        continue;
                    }
                    if !img_snap.contains_key(&img.instance)
                        && !already.contains(&img.instance)
                        && queued.insert(img.instance)
                        && blob_imgs_to_fetch.len() < 24
                    {
                        blob_imgs_to_fetch.push((img.instance, img.sha256));
                    }
                }
            }
            for (&pid, _) in conv.state.posts() {
                if conv.state.is_deleted(pid) {
                    continue;
                }
                if let Some(body_sealed) = effective_post_content(board, &conv.state, pid) {
                    if let Some(TopicPostContentV1::Text(body)) =
                        read_post_content(board, &body_sealed)
                    {
                        consider_text(&mut queued, &mut file_thumbs_to_fetch, &body);
                    }
                }
                for img in effective_post_images(board, &conv.state, pid) {
                    if img.nsfw && !allow_nsfw {
                        continue;
                    }
                    if !img_snap.contains_key(&img.instance)
                        && !already.contains(&img.instance)
                        && queued.insert(img.instance)
                        && blob_imgs_to_fetch.len() < 24
                    {
                        blob_imgs_to_fetch.push((img.instance, img.sha256));
                    }
                }
            }
        }

        if !blob_imgs_to_fetch.is_empty() || !file_thumbs_to_fetch.is_empty() {
            prefetched_forum_thumbs.with_mut(|s| {
                for &(inst, _) in &blob_imgs_to_fetch {
                    s.insert(inst);
                }
                for (_, t_att) in &file_thumbs_to_fetch {
                    s.insert(t_att.instance);
                }
            });
            for (inst, sha) in blob_imgs_to_fetch {
                request_image(inst, sha);
            }
            if !file_thumbs_to_fetch.is_empty() {
                spawn(async move {
                    for (owner, t_att) in file_thumbs_to_fetch {
                        let _ = download_file_attachment(owner, t_att).await;
                    }
                });
            }
        }
    });

    let nsfw_on = IB_PREFS.read().media_show_nsfw;
    let all_items = collect_unified_media(nsfw_on);
    let total_all = all_items.len();
    let count_my_shares = all_items.iter().filter(|i| i.in_my_shares).count();
    let count_ib = all_items.iter().filter(|i| i.in_imageboards).count();
    let count_forums = all_items.iter().filter(|i| i.in_forums).count();

    let cur_tab = *active_tab.read();
    let q_lower = search_query.read().trim().to_ascii_lowercase();
    let filtered_items: Vec<UnifiedMediaItem> = all_items
        .into_iter()
        .filter(|item| item.matches_tab(cur_tab))
        .filter(|item| {
            if q_lower.is_empty() {
                return true;
            }
            item.title.to_ascii_lowercase().contains(&q_lower)
                || item.filename.to_ascii_lowercase().contains(&q_lower)
                || item
                    .sources
                    .iter()
                    .any(|s| s.label.to_ascii_lowercase().contains(&q_lower))
                || item
                    .standalone_contract_id
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&q_lower)
        })
        .collect();

    let is_busy = *upload_preparing.read() || *upload_publishing.read();
    let is_syncing_sources = *active_sync_tasks.read() > 0;
    let staged_cur = staged.read().clone();
    let last_pub_cur = last_published.read().clone();

    rsx! {
        div { class: "flex-1 min-h-0 overflow-y-auto",
            crate::components::conversation::image_composer::FileDropOverlay {
                active: *dragging_files.read(),
                title: t("Drop image, GIF, or video to publish"),
                subtitle: t("PNG, JPEG, WebP, GIF, AVIF, WebM, MP4, MOV up to 20 MiB."),
            }
            div { class: "w-full max-w-6xl mx-auto px-3 sm:px-5 py-4 sm:py-6 space-y-5",
                // Top page heading (concise, private scope clear)
                div { class: "flex flex-wrap items-center justify-between gap-3",
                    div { class: "min-w-0 space-y-0.5",
                        div { class: "flex items-center gap-2 flex-wrap",
                            h1 { class: "text-lg sm:text-xl font-bold text-text", {t("Media")} }
                            span {
                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface border border-border text-[10px] font-medium text-text-muted",
                                title: t("Private to your device and encrypted Vault — nothing is listed publicly unless you share a link."),
                                Ld { icon: LdLock, size: 10 }
                                span { {t("Personal")} }
                            }
                            if is_syncing_sources {
                                span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-accent/10 border border-accent/25 text-[10px] font-medium text-accent",
                                    {t("Syncing…")}
                                }
                            }
                        }
                    p { class: "text-xs text-text-muted",
                        {t("Upload files directly as standalone Freenet pages, or browse media from your synced imageboards and forums.")}
                    }
                }
                // Persisted local NSFW toggle (defaults OFF on fresh devices)
                button {
                    r#type: "button",
                    class: if nsfw_on {
                        "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-red-500/15 border border-red-500/40 text-red-400 text-xs font-semibold transition-colors"
                    } else {
                        "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text text-xs font-medium transition-colors"
                    },
                    title: t("NSFW and Spicy media are hidden by default. Your choice is saved on this device."),
                    aria_label: t("Show NSFW"),
                    aria_pressed: if nsfw_on { "true" } else { "false" },
                    onclick: move |_| set_media_show_nsfw(!nsfw_on),
                    if nsfw_on {
                        Ld { icon: LdEye, size: 14 }
                    } else {
                        Ld { icon: LdEyeOff, size: 14 }
                    }
                    span { {t("Show NSFW")} }
                }
            }

            // Direct Standalone Upload card ("Share directly on Freenet without joining any board")
            div { class: "rounded-2xl border border-border bg-panel p-4 space-y-3.5",
                div { class: "flex flex-wrap items-center justify-between gap-2",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdUpload, size: 16, class: "text-accent flex-shrink-0" }
                        h2 { class: "text-sm font-semibold text-text",
                            {t("Publish standalone media page")}
                        }
                    }
                    span { class: "text-[11px] text-text-muted",
                        {t("Images ≤ 5 MiB (EXIF stripped) · GIF & video ≤ 15 MiB")}
                    }
                }

                if let Some(ref st) = staged_cur {
                    div { class: "rounded-xl border border-border bg-surface p-3 space-y-3",
                        div { class: "flex flex-wrap items-start gap-3",
                            if let Some(ref preview) = st.preview_data_url {
                                img {
                                    src: "{preview}",
                                    alt: "{st.filename}",
                                    class: "w-20 h-20 rounded-lg object-cover bg-black/80 border border-border/60 flex-shrink-0",
                                }
                            } else {
                                div { class: "w-20 h-20 rounded-lg bg-panel border border-border flex items-center justify-center text-accent flex-shrink-0",
                                    if st.is_video {
                                        Ld { icon: LdFilm, size: 24 }
                                    } else {
                                        Ld { icon: LdImage, size: 24 }
                                    }
                                }
                            }
                            div { class: "flex-1 min-w-[200px] space-y-2.5",
                                {
                                    let keep_orig = *upload_keep_original.read();
                                    let (_, eff_name, eff_mime, eff_w, eff_h, eff_exif_removed) =
                                        st.effective_payload(keep_orig);
                                    let eff_len = st.effective_size(keep_orig) as u64;
                                    let orig_len = st.original_bytes.len() as u64;
                                    let is_webp_optimized = !keep_orig && st.webp_opt.is_some();
                                    rsx! {
                                        div { class: "flex items-start justify-between gap-2",
                                            div { class: "min-w-0",
                                                p { class: "text-xs font-semibold text-text truncate", title: "{eff_name}", "{eff_name}" }
                                                div { class: "flex items-center gap-1.5 flex-wrap text-[11px] text-text-muted font-mono mt-0.5",
                                                    span { class: "px-1.5 py-0.5 rounded bg-panel border border-border text-text font-semibold text-[10px]",
                                                        "{format_badge_for_media(&eff_mime, &eff_name)}"
                                                    }
                                                    if eff_w > 0 && eff_h > 0 {
                                                        span { "{eff_w}×{eff_h}" }
                                                    }
                                                    span { "{format_human_bytes(eff_len)}" }
                                                    if is_webp_optimized && eff_len < orig_len {
                                                        span { class: "text-emerald-400 font-sans",
                                                            {tf("(was {orig})", &[("orig", &format_human_bytes(orig_len))])}
                                                        }
                                                    }
                                                    if eff_exif_removed {
                                                        span { class: "text-emerald-400 font-sans", {t("EXIF removed")} }
                                                    }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "h-7 w-7 inline-flex items-center justify-center rounded-lg hover:bg-panel text-text-muted hover:text-text flex-shrink-0",
                                                aria_label: t("Clear file"),
                                                title: t("Clear file"),
                                                disabled: is_busy,
                                                onclick: move |_| {
                                                    staged.set(None);
                                                    upload_error.set(None);
                                                },
                                                Ld { icon: LdX, size: 14 }
                                            }
                                        }
                                    }
                                }
                                div { class: "flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs",
                                    label { class: "inline-flex items-center gap-1.5 text-text cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "accent-accent",
                                            disabled: is_busy,
                                            checked: *upload_encrypt.read(),
                                            onchange: move |e| upload_encrypt.set(e.checked()),
                                        }
                                        Ld { icon: LdLock, size: 12, class: "text-amber-400" }
                                        span { {t("Encrypt (only people with the link can view)")} }
                                    }
                                    if st.can_optimize_static_image() {
                                        label { class: "inline-flex items-center gap-1.5 text-text cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "accent-accent",
                                                disabled: is_busy,
                                                checked: *upload_keep_original.read(),
                                                onchange: move |e| upload_keep_original.set(e.checked()),
                                            }
                                            span { {t("Keep original file")} }
                                        }
                                    }
                                }
                                if *upload_keep_original.read() && st.can_optimize_static_image() {
                                    p { class: "text-[11px] text-amber-400",
                                        {t("No compression: original file metadata (such as GPS/camera EXIF) is kept.")}
                                    }
                                }
                                if *upload_encrypt.read() {
                                    p { class: "text-[11px] text-text-muted",
                                        {t("Encrypted in your browser; decryption key stays in the URL. No raw link.")}
                                    }
                                }
                                div { class: "flex flex-wrap items-center gap-2.5",
                                    input {
                                        r#type: "text",
                                        class: "flex-1 min-w-[180px] h-8 px-2.5 rounded-lg bg-panel border border-border text-xs text-text focus:outline-none focus:border-accent",
                                        placeholder: t("Title / caption (optional)"),
                                        maxlength: "120",
                                        disabled: is_busy,
                                        value: "{upload_title}",
                                        oninput: move |e| upload_title.set(e.value()),
                                    }
                                    label { class: "inline-flex items-center gap-1.5 text-xs text-text cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "accent-accent",
                                            disabled: is_busy,
                                            checked: *upload_nsfw.read(),
                                            onchange: move |e| upload_nsfw.set(e.checked()),
                                        }
                                        span { "NSFW" }
                                    }
                                    {
                                        let st_pub = st.clone();
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1.5 h-8 px-3.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-60 text-white text-xs font-semibold transition-colors",
                                                disabled: is_busy,
                                                onclick: move |_| {
                                                    let cur = st_pub.clone();
                                                    let chosen_title = upload_title.peek().clone();
                                                    let chosen_nsfw = *upload_nsfw.peek();
                                                    let chosen_encrypt = *upload_encrypt.peek();
                                                    let keep_orig = *upload_keep_original.peek();
                                                    let (bytes, filename, mime, width, height, _) =
                                                        cur.effective_payload(keep_orig);
                                                    let max_limit = if cur.is_video || cur.is_gif {
                                                        MAX_DIRECT_ANIMATED_OR_VIDEO_BYTES
                                                    } else {
                                                        MAX_DIRECT_IMAGE_BYTES
                                                    };
                                                    upload_publishing.set(true);
                                                    upload_error.set(None);
                                                    upload_status.set(Some(t("Preparing Freenet web container…")));
                                                    spawn(async move {
                                                        let req = StandalonePublishRequest {
                                                            bytes,
                                                            filename,
                                                            mime,
                                                            width,
                                                            height,
                                                            title: chosen_title,
                                                            nsfw: chosen_nsfw,
                                                            thumb_webp_b64: cur.thumb_webp_b64,
                                                            public_source_route: None,
                                                            public_source_label: None,
                                                            allow_dedup: !chosen_encrypt,
                                                            max_bytes: max_limit,
                                                            encrypt: chosen_encrypt,
                                                        };
                                                        match publish_standalone_media(req, |step| {
                                                            upload_status.set(Some(t(step)));
                                                        })
                                                        .await
                                                        {
                                                            Ok(res) => {
                                                                last_published.set(Some((res.record, res.reused)));
                                                                staged.set(None);
                                                                upload_title.set(String::new());
                                                                upload_nsfw.set(false);
                                                                upload_status.set(None);
                                                                upload_publishing.set(false);
                                                            }
                                                            Err(err) => {
                                                                upload_error.set(Some(err));
                                                                upload_status.set(None);
                                                                upload_publishing.set(false);
                                                            }
                                                        }
                                                    });
                                                },
                                                if *upload_encrypt.read() {
                                                    Ld { icon: LdLock, size: 13 }
                                                } else {
                                                    Ld { icon: LdGlobe, size: 13 }
                                                }
                                                span {
                                                    {if *upload_publishing.read() {
                                                        t("Publishing…")
                                                    } else if *upload_encrypt.read() {
                                                        t("Publish encrypted")
                                                    } else {
                                                        t("Publish page")
                                                    }}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    label {
                        id: "fora-media-upload-card",
                        class: "flex flex-col sm:flex-row items-center justify-center gap-2.5 p-5 rounded-xl border border-dashed border-border hover:border-accent/60 bg-surface/60 hover:bg-surface transition-colors cursor-pointer text-center sm:text-left",
                        Ld { icon: LdUpload, size: 20, class: "text-accent flex-shrink-0" }
                        div { class: "space-y-0.5",
                            p { class: "text-xs font-medium text-text",
                                {if *upload_preparing.read() {
                                    t("Preparing file…")
                                } else {
                                    t("Drop, choose, or paste (Ctrl+V) an image, GIF, or video to publish as a standalone Freenet page")
                                }}
                            }
                            p { class: "text-[11px] text-text-muted",
                                {t("PNG, JPEG, WebP, GIF, AVIF, WebM, MP4, MOV — no forum or imageboard required.")}
                            }
                        }
                        input {
                            r#type: "file",
                            class: "hidden",
                            accept: "image/png,image/jpeg,image/webp,image/gif,image/avif,video/webm,video/mp4,video/ogg,video/quicktime",
                            disabled: is_busy,
                            onchange: move |evt| {
                                let Some(file) = evt.files().into_iter().next() else {
                                    return;
                                };
                                upload_preparing.set(true);
                                upload_error.set(None);
                                last_published.set(None);
                                spawn(async move {
                                    let fname = file.name();
                                    let mime = file.content_type().unwrap_or_default();
                                    match file.read_bytes().await {
                                        Ok(raw) => {
                                            match prepare_direct_upload_bytes(fname, mime, raw.to_vec()).await {
                                                Ok(prep) => staged.set(Some(prep)),
                                                Err(err) => upload_error.set(Some(err)),
                                            }
                                        }
                                        Err(err) => upload_error.set(Some(format!("Could not read file: {err}"))),
                                    }
                                    upload_preparing.set(false);
                                });
                            },
                        }
                    }
                }

                if let Some(st_msg) = upload_status.read().clone() {
                    div { class: "flex items-center gap-2 px-3 py-2 rounded-lg bg-surface border border-border text-xs text-text-muted",
                        span { class: "h-3.5 w-3.5 animate-spin rounded-full border-2 border-accent border-t-transparent flex-shrink-0" }
                        span { "{st_msg}" }
                    }
                }
                if let Some(err) = upload_error.read().clone() {
                    div { class: "px-3 py-2 rounded-lg bg-red-500/10 border border-red-500/30 text-xs text-red-400 break-words",
                        "{err}"
                    }
                }
                if let Some((rec, reused)) = last_pub_cur {
                    {
                        let is_encrypted = rec.encryption_key_b64.is_some();
                        let open_href = standalone_record_local_url(&rec);
                        let share_url = standalone_record_share_url(&rec);
                        let raw_url = if !is_encrypted && !rec.is_album {
                            Some(standalone_asset_share_url(
                                &rec.contract_id,
                                &rec.mime,
                                &rec.filename,
                            ))
                        } else {
                            None
                        };
                        let short_cid = short_contract_id(&rec.contract_id);
                        rsx! {
                            div { class: "flex flex-wrap items-center justify-between gap-2.5 px-3 py-2.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-xs",
                                div { class: "flex items-center gap-2 min-w-0",
                                    Ld { icon: LdCheck, size: 15, class: "text-emerald-400 flex-shrink-0" }
                                    span { class: "text-emerald-400 font-semibold truncate",
                                        {if is_encrypted {
                                            t("Published encrypted page")
                                        } else if reused {
                                            t("Reused existing standalone page")
                                        } else {
                                            t("Published standalone page")
                                        }}
                                    }
                                    span { class: "font-mono text-[11px] text-text-muted hidden sm:inline", "{short_cid}" }
                                }
                                div { class: "flex items-center gap-1.5 flex-wrap flex-shrink-0",
                                    a {
                                        href: "{open_href}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "inline-flex items-center gap-1 h-7 px-2.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold transition-colors",
                                        Ld { icon: LdExternalLink, size: 12 }
                                        span { {t("Open page")} }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 h-7 px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text font-medium transition-colors",
                                        onclick: move |_| {
                                            crate::util::copy_to_clipboard(&share_url);
                                            crate::components::app::toasts::show(t("Standalone page link copied."));
                                        },
                                        Ld { icon: LdCopy, size: 12 }
                                        span { {t("Copy link")} }
                                    }
                                    if let Some(raw_copy) = raw_url {
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1 h-7 px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text font-medium transition-colors",
                                            title: t("Copy direct raw file link"),
                                            onclick: move |_| {
                                                crate::util::copy_to_clipboard(&raw_copy);
                                                crate::components::app::toasts::show(t("Raw media link copied."));
                                            },
                                            Ld { icon: LdImage, size: 12 }
                                            span { {t("Copy raw")} }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Personal Media actions bar: single row on mobile (Export/Import icon-only on < sm)
            div { class: "flex items-center justify-between gap-1.5",
                div { class: "flex items-center gap-1.5 min-w-0",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 h-8 px-2.5 sm:px-3 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors whitespace-nowrap",
                        title: t("New album"),
                        aria_label: t("New album"),
                        onclick: move |_| {
                            album_published.set(None);
                            album_error.set(None);
                            album_status.set(None);
                            album_modal_open.set(true);
                        },
                        Ld { icon: LdPlus, size: 14 }
                        span { {t("New album")} }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 h-8 px-2.5 sm:px-3 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text text-xs font-medium transition-colors whitespace-nowrap",
                        title: t("Save link"),
                        aria_label: t("Save link"),
                        onclick: move |_| {
                            save_link_url.set(String::new());
                            save_link_title.set(String::new());
                            save_link_is_album.set(false);
                            save_link_error.set(None);
                            save_link_modal_open.set(true);
                        },
                        Ld { icon: LdBookmark, size: 13 }
                        span { {t("Save link")} }
                    }
                }
                div { class: "flex items-center gap-1.5 flex-shrink-0",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center justify-center gap-1.5 h-8 px-2 sm:px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text text-xs font-medium transition-colors whitespace-nowrap",
                        title: t("Export your saved media & encrypted links as JSON"),
                        aria_label: t("Export list"),
                        onclick: move |_| {
                            let json = export_media_shares_json();
                            if let Err(err) = trigger_binary_download(
                                "fora-media-list.json",
                                "application/json",
                                json.as_bytes(),
                            ) {
                                crate::components::app::toasts::show_error(err);
                            } else {
                                crate::components::app::toasts::show(t("Media list exported."));
                            }
                        },
                        Ld { icon: LdDownload, size: 13 }
                        span { class: "hidden sm:inline", {t("Export list")} }
                    }
                    label {
                        class: "inline-flex items-center justify-center gap-1.5 h-8 px-2 sm:px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text text-xs font-medium transition-colors cursor-pointer whitespace-nowrap",
                        title: t("Import a saved media JSON list"),
                        aria_label: t("Import list"),
                        Ld { icon: LdUpload, size: 13 }
                        span { class: "hidden sm:inline", {t("Import list")} }
                        input {
                            r#type: "file",
                            class: "hidden",
                            accept: "application/json,.json",
                            onchange: move |evt| {
                                let Some(file) = evt.files().into_iter().next() else {
                                    return;
                                };
                                spawn(async move {
                                    match file.read_bytes().await {
                                        Ok(raw) => {
                                            let text = String::from_utf8_lossy(&raw);
                                            match import_media_shares_json(&text) {
                                                Ok(n) => crate::components::app::toasts::show(tf(
                                                    "Imported {count} media item(s).",
                                                    &[("count", &n.to_string())],
                                                )),
                                                Err(err) => crate::components::app::toasts::show_error(err),
                                            }
                                        }
                                        Err(err) => crate::components::app::toasts::show_error(
                                            format!("Could not read file: {err}"),
                                        ),
                                    }
                                });
                            },
                        }
                    }
                }
            }

            // Unified Gallery filter bar
            div { class: "flex flex-wrap items-center justify-between gap-2.5",
                div {
                    class: "inline-flex items-center p-0.5 rounded-xl bg-panel border border-border gap-0.5 flex-wrap",
                    role: "tablist",
                    button {
                        r#type: "button",
                        role: "tab",
                        aria_selected: if cur_tab == MediaTab::All { "true" } else { "false" },
                        class: if cur_tab == MediaTab::All {
                            "h-7 px-2.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
                        } else {
                            "h-7 px-2.5 rounded-lg text-text-muted hover:text-text hover:bg-surface text-xs font-medium transition-colors"
                        },
                        onclick: move |_| active_tab.set(MediaTab::All),
                        "{t(\"All\")} ({total_all})"
                    }
                    button {
                        r#type: "button",
                        role: "tab",
                        aria_selected: if cur_tab == MediaTab::MyShares { "true" } else { "false" },
                        class: if cur_tab == MediaTab::MyShares {
                            "h-7 px-2.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
                        } else {
                            "h-7 px-2.5 rounded-lg text-text-muted hover:text-text hover:bg-surface text-xs font-medium transition-colors"
                        },
                        onclick: move |_| active_tab.set(MediaTab::MyShares),
                        "{t(\"My Shares\")} ({count_my_shares})"
                    }
                    button {
                        r#type: "button",
                        role: "tab",
                        aria_selected: if cur_tab == MediaTab::Imageboards { "true" } else { "false" },
                        class: if cur_tab == MediaTab::Imageboards {
                            "h-7 px-2.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
                        } else {
                            "h-7 px-2.5 rounded-lg text-text-muted hover:text-text hover:bg-surface text-xs font-medium transition-colors"
                        },
                        onclick: move |_| active_tab.set(MediaTab::Imageboards),
                        "{t(\"Imageboards\")} ({count_ib})"
                    }
                    button {
                        r#type: "button",
                        role: "tab",
                        aria_selected: if cur_tab == MediaTab::Forums { "true" } else { "false" },
                        class: if cur_tab == MediaTab::Forums {
                            "h-7 px-2.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
                        } else {
                            "h-7 px-2.5 rounded-lg text-text-muted hover:text-text hover:bg-surface text-xs font-medium transition-colors"
                        },
                        onclick: move |_| active_tab.set(MediaTab::Forums),
                        "{t(\"Forums\")} ({count_forums})"
                    }
                }
                div { class: "relative flex-1 min-w-[180px] max-w-xs",
                    Ld { icon: LdSearch, size: 13, class: "absolute left-2.5 top-1/2 -translate-y-1/2 text-text-muted pointer-events-none" }
                    input {
                        r#type: "text",
                        class: "w-full h-8 pl-8 pr-3 rounded-lg bg-panel border border-border text-xs text-text focus:outline-none focus:border-accent",
                        placeholder: t("Filter media, boards, or forums…"),
                        value: "{search_query}",
                        oninput: move |e| search_query.set(e.value()),
                    }
                }
            }

            // Gallery grid or empty state
            if filtered_items.is_empty() {
                div { class: "rounded-2xl border border-border bg-panel p-8 text-center space-y-1.5",
                    p { class: "text-sm font-medium text-text",
                        {t("No media to display yet.")}
                    }
                    p { class: "text-xs text-text-muted max-w-md mx-auto",
                        {t("Upload a file above, or open any imageboard or forum on this device to browse its media here.")}
                    }
                }
            } else {
                div { class: "grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5",
                    for item in filtered_items {
                        {
                            let is_vid = is_video_mime_or_name(&item.mime, &item.filename);
                            let badge = format_badge_for_media(&item.mime, &item.filename);
                            let size_label = format_human_bytes(item.total_bytes);
                            let item_key = item.key.clone();
                            let item_key_save = item.key.clone();
                            let is_saving = saving_item_key.read().as_deref() == Some(item_key.as_str());
                            let display_heading = if !item.title.trim().is_empty() {
                                item.title.clone()
                            } else {
                                item.filename.clone()
                            };
                            let privacy_badge = item.privacy_badge_label();
                            let primary_source = item.primary_source().cloned();
                            let other_sources: Vec<MediaSourceRef> = match primary_source.as_ref() {
                                Some(prim) => item
                                    .sources
                                    .iter()
                                    .filter(|s| s.route != prim.route)
                                    .cloned()
                                    .collect(),
                                None => Vec::new(),
                            };
                            let source_route_copy = primary_source.as_ref().map(|s| s.route.clone());
                            let is_sources_expanded = expanded_sources.read().contains(&item_key);
                            let hidden_source_count = other_sources.len();
                            let item_key_expand = item_key.clone();
                            let standalone_cid_open = item.standalone_contract_id.clone();
                            let standalone_cid_copy = item.standalone_contract_id.clone();
                            let standalone_cid_raw = if item.encryption_key_b64.is_none() && !item.is_album {
                                item.standalone_contract_id.clone()
                            } else {
                                None
                            };
                            let standalone_cid_remove = if item.in_my_shares {
                                item.standalone_contract_id.clone()
                            } else {
                                None
                            };
                            let standalone_asset_dl = if item.encryption_key_b64.is_none() && !item.is_album {
                                item.standalone_contract_id.as_ref().map(|cid| {
                                    standalone_asset_local_url(cid, &item.mime, &item.filename)
                                })
                            } else {
                                None
                            };
                            let item_enc_key_open = item.encryption_key_b64.clone();
                            let item_enc_key_copy = item.encryption_key_b64.clone();
                            let item_is_encrypted = item.encryption_key_b64.is_some();
                            let item_is_album = item.is_album;
                            let item_album_count = item.album_count;
                            let preview_external_href: Option<String> = if item.payload_source.is_none()
                                && (item_is_encrypted || item_is_album)
                            {
                                item.standalone_contract_id.as_ref().map(|cid| {
                                    if let Some(ref k) = item.encryption_key_b64 {
                                        format!("{}#k={k}", standalone_page_local_url(cid))
                                    } else {
                                        standalone_page_local_url(cid)
                                    }
                                })
                            } else {
                                None
                            };
                            let item_for_preview = item.clone();
                            let item_for_share = item.clone();
                            let item_for_save = item.clone();

                            rsx! {
                                div {
                                    key: "{item_key}",
                                    class: "rounded-xl border border-border bg-panel overflow-hidden flex flex-col",
                                    // Clickable preview box (opens inline player/lightbox or standalone encrypted/album page)
                                    div {
                                        class: "group relative aspect-[16/10] bg-black/85 flex items-center justify-center overflow-hidden border-b border-border/60 cursor-pointer",
                                        role: "button",
                                        tabindex: "0",
                                        title: if is_vid {
                                            t("Play video")
                                        } else if item_is_album {
                                            t("Open album")
                                        } else {
                                            t("View media")
                                        },
                                        aria_label: if is_vid {
                                            t("Play video")
                                        } else if item_is_album {
                                            t("Open album")
                                        } else {
                                            t("View media")
                                        },
                                        onclick: move |_| {
                                            if let Some(ref ext_href) = preview_external_href {
                                                #[cfg(target_arch = "wasm32")]
                                                if let Some(win) = web_sys::window() {
                                                    let _ = win.open_with_url_and_target(ext_href, "_blank");
                                                }
                                                #[cfg(not(target_arch = "wasm32"))]
                                                let _ = ext_href;
                                                return;
                                            }
                                            let chosen = item_for_preview.clone();
                                            let chosen_key = chosen.key.clone();
                                            // Clean up any previous owned blob URL first.
                                            clear_lightbox();
                                            if let Some(ps) = chosen.payload_source.clone() {
                                                let mime = chosen.mime.clone();
                                                let fname = chosen.filename.clone();
                                                let is_v = is_video_mime_or_name(&mime, &fname);
                                                lightbox_item.set(Some(chosen));
                                                lightbox_loading.set(true);
                                                lightbox_error.set(None);
                                                spawn(async move {
                                                    match resolve_payload_bytes(&ps).await {
                                                        Ok(bytes) => {
                                                            let verified_mime = if is_v {
                                                                detect_video_mime_from_bytes(&fname, &bytes)
                                                                    .unwrap_or(mime.as_str())
                                                                    .to_string()
                                                            } else {
                                                                fora_media_page_core::detect_canonical_media_format(&bytes)
                                                                    .map(|f| f.mime.to_string())
                                                                    .unwrap_or(mime)
                                                            };
                                                            let still_same = lightbox_item
                                                                .peek()
                                                                .as_ref()
                                                                .is_some_and(|cur| cur.key == chosen_key);
                                                            if !still_same {
                                                                return;
                                                            }
                                                            if let Some(obj_url) = blob_object_url(&bytes, &verified_mime) {
                                                                lightbox_url.set(Some(obj_url));
                                                                lightbox_owns_url.set(true);
                                                                lightbox_bytes.set(Some(bytes));
                                                                lightbox_loading.set(false);
                                                                if is_v {
                                                                    autoplay_video_by_id("fora-media-lightbox-video");
                                                                }
                                                            } else {
                                                                lightbox_error.set(Some(t("Could not preview this media format in the browser.")));
                                                                lightbox_loading.set(false);
                                                            }
                                                        }
                                                        Err(err) => {
                                                            let still_same = lightbox_item
                                                                .peek()
                                                                .as_ref()
                                                                .is_some_and(|cur| cur.key == chosen_key);
                                                            if still_same {
                                                                lightbox_error.set(Some(err));
                                                                lightbox_loading.set(false);
                                                            }
                                                        }
                                                    }
                                                });
                                            } else if let Some(ref cid) = chosen.standalone_contract_id {
                                                let direct_url = standalone_asset_local_url(
                                                    cid,
                                                    &chosen.mime,
                                                    &chosen.filename,
                                                );
                                                let is_v = is_video_mime_or_name(&chosen.mime, &chosen.filename);
                                                lightbox_item.set(Some(chosen));
                                                lightbox_url.set(Some(direct_url));
                                                lightbox_owns_url.set(false);
                                                lightbox_loading.set(false);
                                                if is_v {
                                                    autoplay_video_by_id("fora-media-lightbox-video");
                                                }
                                            }
                                        },
                                        if let Some(ref src) = item.thumb_src {
                                            img {
                                                src: "{src}",
                                                alt: "{item.filename}",
                                                loading: "lazy",
                                                class: "w-full h-full object-contain block transition-transform duration-150 group-hover:scale-[1.02]",
                                            }
                                            if is_vid {
                                                div { class: "absolute inset-0 flex items-center justify-center bg-black/25 group-hover:bg-black/35 transition-colors pointer-events-none",
                                                    div { class: "w-10 h-10 rounded-full bg-black/75 group-hover:bg-accent text-white flex items-center justify-center shadow-lg transition-colors",
                                                        Ld { icon: LdPlay, size: 16, class: "translate-x-0.5" }
                                                    }
                                                }
                                            }
                                        } else {
                                            div { class: "flex flex-col items-center justify-center gap-1.5 text-text-muted px-4 text-center",
                                                if item_is_encrypted {
                                                    Ld { icon: LdLock, size: 26, class: "text-amber-400" }
                                                } else if is_vid {
                                                    div { class: "w-10 h-10 rounded-full bg-black/75 group-hover:bg-accent text-white flex items-center justify-center shadow-lg transition-colors",
                                                        Ld { icon: LdPlay, size: 16, class: "translate-x-0.5" }
                                                    }
                                                } else {
                                                    Ld { icon: LdImage, size: 26, class: "text-accent" }
                                                }
                                                span { class: "text-[11px] truncate max-w-full", "{display_heading}" }
                                            }
                                        }
                                        // Top-left badges (NSFW / Encrypted / Album / Standalone / Private / Unlisted)
                                        div { class: "absolute top-2 left-2 flex items-center gap-1 flex-wrap",
                                            if item.nsfw {
                                                span { class: "px-1.5 py-0.5 rounded bg-red-600/90 text-white text-[10px] font-bold shadow",
                                                    "NSFW"
                                                }
                                            }
                                            if item_is_encrypted {
                                                span { class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/75 text-amber-300 border border-amber-400/40 text-[10px] font-semibold",
                                                    Ld { icon: LdLock, size: 9 }
                                                    span { {t("Encrypted")} }
                                                }
                                            }
                                            if item_is_album {
                                                span { class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/75 text-sky-300 border border-sky-400/40 text-[10px] font-semibold",
                                                    Ld { icon: LdImage, size: 9 }
                                                    span { {tf("Album ({count})", &[("count", &item_album_count.max(1).to_string())])} }
                                                }
                                            }
                                            if item.in_my_shares && !item.sources.is_empty() {
                                                span { class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/75 text-emerald-300 border border-emerald-400/35 text-[10px] font-semibold",
                                                    Ld { icon: LdGlobe, size: 9 }
                                                    span { {t("Standalone page")} }
                                                }
                                            }
                                            if let Some(ref pbadge) = privacy_badge {
                                                span { class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/75 text-amber-300 border border-amber-400/35 text-[10px] font-semibold",
                                                    Ld { icon: LdLock, size: 9 }
                                                    span { "{pbadge}" }
                                                }
                                            }
                                        }
                                        // Bottom-right format + size badge
                                        if item.total_bytes > 0 {
                                            span { class: "absolute bottom-1.5 right-1.5 px-1.5 py-0.5 rounded bg-black/75 text-white/95 font-mono text-[10px] leading-none",
                                                if item_is_album {
                                                    {format!("{} · {size_label}", tf("{count} items", &[("count", &item_album_count.max(1).to_string())]))}
                                                } else {
                                                    "{badge} · {size_label}"
                                                }
                                            }
                                        }
                                    }

                                    // Info & actions
                                    div { class: "p-3 flex-1 flex flex-col justify-between gap-2.5 text-xs",
                                        div { class: "space-y-1 min-w-0",
                                            p {
                                                class: "font-semibold text-text line-clamp-2 break-words",
                                                title: "{display_heading}",
                                                "{display_heading}"
                                            }
                                            if let Some(prim) = primary_source {
                                                {
                                                    let nav_route = prim.route.clone();
                                                    let nav_label = prim.label.clone();
                                                    let is_priv_src = prim.is_private_or_unlisted;
                                                    rsx! {
                                                        div { class: "flex flex-col items-start gap-0.5 min-w-0",
                                                            div { class: "flex items-center gap-1.5 w-full min-w-0",
                                                                button {
                                                                    key: "{nav_route}",
                                                                    r#type: "button",
                                                                    class: "inline-flex items-center gap-1 min-w-0 max-w-full text-[11px] text-accent hover:underline text-left",
                                                                    title: "{nav_label}",
                                                                    onclick: move |_| navigate_hash(&nav_route),
                                                                    if is_priv_src {
                                                                        Ld { icon: LdLock, size: 10, class: "flex-shrink-0 text-amber-400" }
                                                                    }
                                                                    span { class: "truncate", "{nav_label}" }
                                                                }
                                                                if hidden_source_count > 0 {
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "px-1.5 py-0.5 rounded-full bg-surface hover:bg-surface-hover border border-border text-[10px] leading-none font-medium text-text-muted hover:text-text flex-shrink-0 transition-colors",
                                                                        title: if is_sources_expanded {
                                                                            t("Show less")
                                                                        } else {
                                                                            tf("+{count} more", &[("count", &hidden_source_count.to_string())])
                                                                        },
                                                                        onclick: move |_| {
                                                                            let k = item_key_expand.clone();
                                                                            expanded_sources.with_mut(|s| {
                                                                                if s.contains(&k) {
                                                                                    s.remove(&k);
                                                                                } else {
                                                                                    s.insert(k);
                                                                                }
                                                                            });
                                                                        },
                                                                        if is_sources_expanded {
                                                                            {t("Show less")}
                                                                        } else {
                                                                            "+{hidden_source_count}"
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            if is_sources_expanded {
                                                                for src in other_sources {
                                                                    {
                                                                        let extra_route = src.route.clone();
                                                                        let extra_label = src.label.clone();
                                                                        let extra_priv = src.is_private_or_unlisted;
                                                                        rsx! {
                                                                            button {
                                                                                key: "{extra_route}",
                                                                                r#type: "button",
                                                                                class: "inline-flex items-center gap-1 max-w-full text-[11px] text-accent hover:underline text-left",
                                                                                title: "{extra_label}",
                                                                                onclick: move |_| navigate_hash(&extra_route),
                                                                                if extra_priv {
                                                                                    Ld { icon: LdLock, size: 10, class: "flex-shrink-0 text-amber-400" }
                                                                                }
                                                                                span { class: "truncate", "{extra_label}" }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            } else if item.in_my_shares {
                                                span { class: "text-[11px] text-text-muted",
                                                    {t("Direct standalone upload")}
                                                }
                                            }
                                        }

                                        div { class: "flex items-center gap-1.5 flex-wrap pt-1 border-t border-border/50",
                                            if let Some(cid) = standalone_cid_open {
                                                {
                                                    let href = if let Some(ref k) = item_enc_key_open {
                                                        format!("{}#k={k}", standalone_page_local_url(&cid))
                                                    } else if item_is_album {
                                                        standalone_page_local_url(&cid)
                                                    } else {
                                                        let is_canonical = parse_sha256_hex_32(&item.sha256_hex)
                                                            .is_some_and(|sha| cid == canonical_media_page_contract_id(sha, item.nsfw));
                                                        let first_pub = item.first_public_source();
                                                        let only_priv = item.all_sources_private_or_unlisted();
                                                        if is_canonical && !only_priv {
                                                            standalone_page_local_url_with_context(
                                                                &cid,
                                                                &item.title,
                                                                first_pub.map(|s| s.route.as_str()),
                                                                first_pub.map(|s| s.label.as_str()),
                                                            )
                                                        } else {
                                                            standalone_page_local_url(&cid)
                                                        }
                                                    };
                                                    rsx! {
                                                        a {
                                                            href: "{href}",
                                                            target: "_blank",
                                                            rel: "noopener noreferrer",
                                                            class: "inline-flex items-center gap-1 h-7 px-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-[11px] font-semibold transition-colors",
                                                            title: t("Open standalone Freenet page"),
                                                            aria_label: t("Open page"),
                                                            Ld { icon: LdExternalLink, size: 11 }
                                                            span { {if item_is_album { t("Open album") } else { t("Open page") }} }
                                                        }
                                                    }
                                                }
                                            } else if item.payload_source.is_some() {
                                                button {
                                                    r#type: "button",
                                                    class: "inline-flex items-center gap-1 h-7 px-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-[11px] font-semibold transition-colors",
                                                    title: t("Publish as a standalone shareable Freenet page"),
                                                    aria_label: t("Share standalone page"),
                                                    onclick: move |_| {
                                                        let Some(ps) = item_for_share.payload_source.clone() else {
                                                            return;
                                                        };
                                                        let first_pub = item_for_share.first_public_source().cloned();
                                                        let only_private = item_for_share.all_sources_private_or_unlisted();
                                                        let kind_label = if item_for_share
                                                            .sources
                                                            .iter()
                                                            .any(|s| s.is_private_or_unlisted && s.is_forum)
                                                        {
                                                            t("Private forum")
                                                        } else {
                                                            t("Unlisted imageboard")
                                                        };
                                                        open_standalone_share_modal(PendingStandaloneShare {
                                                            sha256_hex: item_for_share.sha256_hex.clone(),
                                                            filename: item_for_share.filename.clone(),
                                                            mime: item_for_share.mime.clone(),
                                                            total_bytes: item_for_share.total_bytes,
                                                            width: item_for_share.width,
                                                            height: item_for_share.height,
                                                            default_title: if only_private {
                                                                String::new()
                                                            } else {
                                                                item_for_share.title.clone()
                                                            },
                                                            default_nsfw: item_for_share.nsfw,
                                                            thumb_webp_b64: item_for_share.thumb_webp_b64.clone(),
                                                            is_private_or_unlisted: only_private,
                                                            privacy_source_kind: kind_label,
                                                            public_source_route: first_pub.as_ref().map(|s| s.route.clone()),
                                                            public_source_label: first_pub.as_ref().map(|s| s.label.clone()),
                                                            payload_source: ps,
                                                        });
                                                    },
                                                    Ld { icon: LdGlobe, size: 11 }
                                                    span { {t("Share page")} }
                                                }
                                            }

                                            if let Some(cid) = standalone_cid_copy {
                                                {
                                                    let copy_url = if let Some(ref k) = item_enc_key_copy {
                                                        format!("{}#k={k}", standalone_page_share_url(&cid))
                                                    } else if item_is_album {
                                                        standalone_page_share_url(&cid)
                                                    } else {
                                                        let is_canonical = parse_sha256_hex_32(&item.sha256_hex)
                                                            .is_some_and(|sha| cid == canonical_media_page_contract_id(sha, item.nsfw));
                                                        let first_pub = item.first_public_source();
                                                        let only_priv = item.all_sources_private_or_unlisted();
                                                        if is_canonical && !only_priv {
                                                            standalone_page_share_url_with_context(
                                                                &cid,
                                                                &item.title,
                                                                first_pub.map(|s| s.route.as_str()),
                                                                first_pub.map(|s| s.label.as_str()),
                                                            )
                                                        } else {
                                                            standalone_page_share_url(&cid)
                                                        }
                                                    };
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "inline-flex items-center gap-1 h-7 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-[11px] font-medium transition-colors",
                                                            title: t("Copy standalone page link"),
                                                            aria_label: t("Copy page link"),
                                                            onclick: move |_| {
                                                                crate::util::copy_to_clipboard(&copy_url);
                                                                crate::components::app::toasts::show(t("Standalone page link copied."));
                                                            },
                                                            Ld { icon: LdCopy, size: 11 }
                                                            span { class: "hidden sm:inline", {t("Copy link")} }
                                                        }
                                                    }
                                                }
                                            }

                                            if let Some(cid_raw) = standalone_cid_raw {
                                                {
                                                    let raw_copy_url = standalone_asset_share_url(
                                                        &cid_raw,
                                                        &item.mime,
                                                        &item.filename,
                                                    );
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "inline-flex items-center gap-1 h-7 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-[11px] font-medium transition-colors",
                                                            title: t("Copy direct raw file link"),
                                                            aria_label: t("Copy raw"),
                                                            onclick: move |_| {
                                                                crate::util::copy_to_clipboard(&raw_copy_url);
                                                                crate::components::app::toasts::show(t("Raw media link copied."));
                                                            },
                                                            Ld { icon: LdImage, size: 11 }
                                                            span { class: "hidden sm:inline", {t("Raw")} }
                                                        }
                                                    }
                                                }
                                            }

                                            if let Some(route) = source_route_copy {
                                                button {
                                                    r#type: "button",
                                                    class: "inline-flex items-center gap-1 h-7 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-[11px] font-medium transition-colors",
                                                    title: t("Copy link to this discussion"),
                                                    aria_label: t("Copy thread link"),
                                                    onclick: move |_| {
                                                        let url = crate::util::freenet_open_url(&route);
                                                        crate::util::copy_to_clipboard(&url);
                                                        crate::components::app::toasts::show(t("Discussion link copied."));
                                                    },
                                                    Ld { icon: LdLink, size: 11 }
                                                }
                                            }

                                            // Save file button
                                            if let Some(dl_href) = standalone_asset_dl {
                                                a {
                                                    href: "{dl_href}",
                                                    download: "{item.filename}",
                                                    class: "inline-flex items-center gap-1 h-7 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-[11px] font-medium transition-colors",
                                                    title: t("Save"),
                                                    aria_label: t("Save"),
                                                    Ld { icon: LdDownload, size: 11 }
                                                }
                                            } else if item.payload_source.is_some() {
                                                button {
                                                    r#type: "button",
                                                    class: "inline-flex items-center gap-1 h-7 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-[11px] font-medium transition-colors disabled:opacity-50",
                                                    title: t("Save"),
                                                    aria_label: t("Save"),
                                                    disabled: is_saving,
                                                    onclick: move |_| {
                                                        let Some(ps) = item_for_save.payload_source.clone() else {
                                                            return;
                                                        };
                                                        let fname = item_for_save.filename.clone();
                                                        let mime = item_for_save.mime.clone();
                                                        let k = item_key_save.clone();
                                                        saving_item_key.set(Some(k));
                                                        spawn(async move {
                                                            match resolve_payload_bytes(&ps).await {
                                                                Ok(bytes) => {
                                                                    if let Err(err) = trigger_binary_download(&fname, &mime, &bytes) {
                                                                        crate::components::app::toasts::show_error(err);
                                                                    }
                                                                }
                                                                Err(err) => crate::components::app::toasts::show_error(err),
                                                            }
                                                            saving_item_key.set(None);
                                                        });
                                                    },
                                                    Ld { icon: LdDownload, size: 11 }
                                                }
                                            }

                                            // Remove from personal history (My Shares only)
                                            if let Some(cid_rem) = standalone_cid_remove {
                                                button {
                                                    r#type: "button",
                                                    class: "ml-auto inline-flex items-center justify-center h-7 w-7 rounded-lg bg-surface hover:bg-red-500/15 border border-border hover:border-red-500/40 text-text-muted hover:text-red-400 transition-colors",
                                                    title: t("Remove from your personal history (the published Freenet page remains immutable on the network)"),
                                                    aria_label: t("Remove from history"),
                                                    onclick: move |_| confirm_remove_cid.set(Some(cid_rem.clone())),
                                                    Ld { icon: LdTrash2, size: 11 }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Inline Media Lightbox / Video Player modal
            if let Some(lb_item) = lightbox_item.read().clone() {
                {
                    let lb_is_vid = is_video_mime_or_name(&lb_item.mime, &lb_item.filename);
                    let lb_badge = format_badge_for_media(&lb_item.mime, &lb_item.filename);
                    let lb_size = format_human_bytes(lb_item.total_bytes);
                    let lb_heading = if !lb_item.title.trim().is_empty() {
                        lb_item.title.clone()
                    } else {
                        lb_item.filename.clone()
                    };
                    let lb_loading = *lightbox_loading.read();
                    let lb_url = lightbox_url.read().clone();
                    let lb_err = lightbox_error.read().clone();
                    let lb_primary_src = lb_item.primary_source().cloned();
                    let lb_standalone_open = lb_item.standalone_contract_id.as_ref().map(|cid| {
                        if let Some(ref k) = lb_item.encryption_key_b64 {
                            format!("{}#k={k}", standalone_page_local_url(cid))
                        } else {
                            let is_canonical = parse_sha256_hex_32(&lb_item.sha256_hex)
                                .is_some_and(|sha| cid == &canonical_media_page_contract_id(sha, lb_item.nsfw));
                            let first_pub = lb_item.first_public_source();
                            let only_priv = lb_item.all_sources_private_or_unlisted();
                            if is_canonical && !only_priv {
                                standalone_page_local_url_with_context(
                                    cid,
                                    &lb_item.title,
                                    first_pub.map(|s| s.route.as_str()),
                                    first_pub.map(|s| s.label.as_str()),
                                )
                            } else {
                                standalone_page_local_url(cid)
                            }
                        }
                    });
                    let lb_item_share = lb_item.clone();
                    let lb_fname_dl = lb_item.filename.clone();
                    let lb_mime_dl = lb_item.mime.clone();
                    let lb_direct_dl_url = if lb_item.payload_source.is_none() {
                        lb_url.clone()
                    } else {
                        None
                    };
                    rsx! {
                        div {
                            class: "fixed inset-0 z-[140] bg-black/90 flex flex-col items-center justify-center p-3 sm:p-5 gap-3",
                            role: "dialog",
                            aria_modal: "true",
                            aria_label: "{lb_heading}",
                            tabindex: "0",
                            onmounted: move |evt| {
                                spawn(async move {
                                    let _ = evt.set_focus(true).await;
                                });
                            },
                            onkeydown: move |evt: KeyboardEvent| {
                                if evt.key() == Key::Escape {
                                    clear_lightbox();
                                }
                            },
                            onclick: move |_| clear_lightbox(),
                            // Top header
                            div {
                                class: "w-full max-w-4xl flex items-center justify-between gap-3 text-white text-xs",
                                onclick: move |e: MouseEvent| e.stop_propagation(),
                                div { class: "flex items-center gap-2 min-w-0",
                                    span { class: "font-semibold truncate", title: "{lb_heading}", "{lb_heading}" }
                                    span { class: "px-1.5 py-0.5 rounded bg-white/15 font-mono text-[10px] flex-shrink-0",
                                        "{lb_badge} · {lb_size}"
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-white/10 hover:bg-white/20 text-white flex-shrink-0 transition-colors",
                                    title: t("Close"),
                                    aria_label: t("Close"),
                                    onclick: move |_| clear_lightbox(),
                                    Ld { icon: LdX, size: 16 }
                                }
                            }
                            // Media stage
                            div {
                                class: "relative flex items-center justify-center max-w-full max-h-[75vh] min-h-[180px] min-w-[220px]",
                                onclick: move |e: MouseEvent| e.stop_propagation(),
                                if lb_loading {
                                    div { class: "flex flex-col items-center justify-center gap-3 p-6 rounded-2xl bg-panel/90 border border-border text-xs text-text",
                                        span { class: "h-6 w-6 animate-spin rounded-full border-2 border-accent border-t-transparent" }
                                        span { {t("Loading media from Freenet…")} }
                                    }
                                } else if let Some(ref err) = lb_err {
                                    div { class: "max-w-md p-4 rounded-xl bg-red-950/90 border border-red-500/40 text-xs text-red-200 text-center space-y-2",
                                        p { "{err}" }
                                    }
                                } else if let Some(ref url) = lb_url {
                                    if lb_is_vid {
                                        video {
                                            id: "fora-media-lightbox-video",
                                            src: "{url}",
                                            controls: true,
                                            autoplay: true,
                                            playsinline: true,
                                            class: "max-w-[94vw] max-h-[75vh] rounded-xl bg-black shadow-2xl",
                                        }
                                    } else {
                                        img {
                                            src: "{url}",
                                            alt: "{lb_item.filename}",
                                            class: "max-w-[94vw] max-h-[75vh] object-contain rounded-xl shadow-2xl bg-black",
                                        }
                                    }
                                }
                            }
                            // Bottom action bar
                            div {
                                class: "flex flex-wrap items-center justify-center gap-2 text-xs",
                                onclick: move |e: MouseEvent| e.stop_propagation(),
                                if let Some(src) = lb_primary_src {
                                    {
                                        let route = src.route.clone();
                                        let label = src.label.clone();
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-white/10 hover:bg-white/20 text-white font-medium transition-colors max-w-[240px]",
                                                title: "{label}",
                                                onclick: move |_| {
                                                    clear_lightbox();
                                                    navigate_hash(&route);
                                                },
                                                Ld { icon: LdLink, size: 13, class: "flex-shrink-0" }
                                                span { class: "truncate", "{label}" }
                                            }
                                        }
                                    }
                                }
                                if let Some(open_href) = lb_standalone_open {
                                    a {
                                        href: "{open_href}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold transition-colors",
                                        Ld { icon: LdExternalLink, size: 13 }
                                        span { {t("Open page")} }
                                    }
                                } else if lb_item_share.payload_source.is_some() {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold transition-colors",
                                        onclick: move |_| {
                                            let Some(ps) = lb_item_share.payload_source.clone() else {
                                                return;
                                            };
                                            let first_pub = lb_item_share.first_public_source().cloned();
                                            let only_private = lb_item_share.all_sources_private_or_unlisted();
                                            let kind_label = if lb_item_share
                                                .sources
                                                .iter()
                                                .any(|s| s.is_private_or_unlisted && s.is_forum)
                                            {
                                                t("Private forum")
                                            } else {
                                                t("Unlisted imageboard")
                                            };
                                            clear_lightbox();
                                            open_standalone_share_modal(PendingStandaloneShare {
                                                sha256_hex: lb_item_share.sha256_hex.clone(),
                                                filename: lb_item_share.filename.clone(),
                                                mime: lb_item_share.mime.clone(),
                                                total_bytes: lb_item_share.total_bytes,
                                                width: lb_item_share.width,
                                                height: lb_item_share.height,
                                                default_title: if only_private {
                                                    String::new()
                                                } else {
                                                    lb_item_share.title.clone()
                                                },
                                                default_nsfw: lb_item_share.nsfw,
                                                thumb_webp_b64: lb_item_share.thumb_webp_b64.clone(),
                                                is_private_or_unlisted: only_private,
                                                privacy_source_kind: kind_label,
                                                public_source_route: first_pub.as_ref().map(|s| s.route.clone()),
                                                public_source_label: first_pub.as_ref().map(|s| s.label.clone()),
                                                payload_source: ps,
                                            });
                                        },
                                        Ld { icon: LdGlobe, size: 13 }
                                        span { {t("Share page")} }
                                    }
                                }
                                if let Some(dl_href) = lb_direct_dl_url {
                                    a {
                                        href: "{dl_href}",
                                        download: "{lb_fname_dl}",
                                        class: "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-white/10 hover:bg-white/20 text-white font-medium transition-colors",
                                        Ld { icon: LdDownload, size: 13 }
                                        span { {t("Save")} }
                                    }
                                } else if lightbox_bytes.read().is_some() {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-white/10 hover:bg-white/20 text-white font-medium transition-colors",
                                        onclick: move |_| {
                                            if let Some(bytes) = lightbox_bytes.peek().as_ref() {
                                                if let Err(err) = trigger_binary_download(&lb_fname_dl, &lb_mime_dl, bytes) {
                                                    crate::components::app::toasts::show_error(err);
                                                }
                                            }
                                        },
                                        Ld { icon: LdDownload, size: 13 }
                                        span { {t("Save")} }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-white/10 hover:bg-white/20 text-white font-medium transition-colors",
                                    onclick: move |_| clear_lightbox(),
                                    {t("Close")}
                                }
                            }
                        }
                    }
                }
            }

            // Confirm remove from personal history modal
            if let Some(cid_to_remove) = confirm_remove_cid.read().clone() {
                div {
                    class: "fixed inset-0 z-[130] bg-black/70 flex items-center justify-center p-4",
                    role: "dialog",
                    aria_modal: "true",
                    aria_label: t("Remove from history"),
                    onclick: move |_| confirm_remove_cid.set(None),
                    div {
                        class: "w-full max-w-sm rounded-2xl border border-border bg-panel shadow-2xl p-4 space-y-3 text-xs",
                        onclick: move |e: MouseEvent| e.stop_propagation(),
                        h3 { class: "text-sm font-bold text-text", {t("Remove from your personal history?")} }
                        p { class: "text-text-muted leading-relaxed",
                            {t("This only hides the entry from your personal Media list. Because Freenet standalone pages are immutable, anyone who already has the link can still open it.")}
                        }
                        div { class: "flex items-center justify-end gap-2 pt-1",
                            button {
                                r#type: "button",
                                class: "h-8 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium",
                                onclick: move |_| confirm_remove_cid.set(None),
                                {t("Cancel")}
                            }
                            button {
                                r#type: "button",
                                class: "h-8 px-3 rounded-lg bg-red-600 hover:bg-red-700 text-white font-semibold",
                                onclick: move |_| {
                                    remove_media_share_from_history(&cid_to_remove);
                                    confirm_remove_cid.set(None);
                                    crate::components::app::toasts::show(t("Removed from your Media history."));
                                },
                                {t("Remove")}
                            }
                        }
                    }
                }
            }

            // Create Multi-Media Album modal
            if *album_modal_open.read() {
                {
                    let cur_items = album_items.read().clone();
                    let keep_orig = *album_keep_originals.read();
                    let total_album_bytes: u64 = cur_items
                        .iter()
                        .map(|it| it.effective_size(keep_orig) as u64)
                        .sum();
                    let album_busy = *album_preparing.read() || *album_publishing.read();
                    let over_limit = total_album_bytes > MAX_ALBUM_TOTAL_BYTES;
                    let pub_rec = album_published.read().clone();
                    rsx! {
                        div {
                            class: "fixed inset-0 z-[130] bg-black/70 flex items-center justify-center p-3 sm:p-4 overflow-y-auto",
                            role: "dialog",
                            aria_modal: "true",
                            aria_label: t("New album"),
                            onclick: move |_| {
                                if !*album_publishing.peek() {
                                    album_modal_open.set(false);
                                }
                            },
                            div {
                                class: "w-full max-w-lg rounded-2xl border border-border bg-panel shadow-2xl p-4 sm:p-5 space-y-3.5 text-xs my-auto max-h-[90vh] overflow-y-auto",
                                onclick: move |e: MouseEvent| e.stop_propagation(),
                                div { class: "flex items-center justify-between gap-2",
                                    h3 { class: "text-sm font-bold text-text", {t("Create standalone album")} }
                                    button {
                                        r#type: "button",
                                        class: "h-7 w-7 inline-flex items-center justify-center rounded-lg hover:bg-surface text-text-muted hover:text-text",
                                        disabled: album_busy,
                                        aria_label: t("Close"),
                                        onclick: move |_| album_modal_open.set(false),
                                        Ld { icon: LdX, size: 15 }
                                    }
                                }

                                if let Some(rec) = pub_rec {
                                    {
                                        let open_href = standalone_record_local_url(&rec);
                                        let copy_href = standalone_record_share_url(&rec);
                                        let is_enc = rec.encryption_key_b64.is_some();
                                        rsx! {
                                            div { class: "p-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 space-y-2.5",
                                                div { class: "flex items-center gap-2 text-emerald-400 font-semibold",
                                                    Ld { icon: LdCheck, size: 15 }
                                                    span {
                                                        {if is_enc {
                                                            t("Encrypted album published on Freenet.")
                                                        } else {
                                                            t("Album published on Freenet.")
                                                        }}
                                                    }
                                                }
                                                div { class: "flex items-center gap-2 flex-wrap",
                                                    a {
                                                        href: "{open_href}",
                                                        target: "_blank",
                                                        rel: "noopener noreferrer",
                                                        class: "flex-1 inline-flex items-center justify-center gap-1.5 h-8 px-3 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold",
                                                        Ld { icon: LdExternalLink, size: 13 }
                                                        span { {t("Open album")} }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "flex-1 inline-flex items-center justify-center gap-1.5 h-8 px-3 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text font-medium",
                                                        onclick: move |_| {
                                                            crate::util::copy_to_clipboard(&copy_href);
                                                            crate::components::app::toasts::show(t("Album link copied."));
                                                        },
                                                        Ld { icon: LdCopy, size: 13 }
                                                        span { {t("Copy link")} }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    input {
                                        r#type: "text",
                                        class: "w-full h-8 px-2.5 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                                        placeholder: t("Album title (optional)"),
                                        maxlength: "120",
                                        disabled: album_busy,
                                        value: "{album_title}",
                                        oninput: move |e| album_title.set(e.value()),
                                    }
                                    div { class: "flex flex-wrap items-center gap-x-4 gap-y-1.5",
                                        label { class: "inline-flex items-center gap-1.5 text-text cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "accent-accent",
                                                disabled: album_busy,
                                                checked: *album_encrypt.read(),
                                                onchange: move |e| album_encrypt.set(e.checked()),
                                            }
                                            Ld { icon: LdLock, size: 12, class: "text-amber-400" }
                                            span { {t("Encrypt album")} }
                                        }
                                        label { class: "inline-flex items-center gap-1.5 text-text cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "accent-accent",
                                                disabled: album_busy,
                                                checked: *album_nsfw.read(),
                                                onchange: move |e| album_nsfw.set(e.checked()),
                                            }
                                            span { "NSFW" }
                                        }
                                        label { class: "inline-flex items-center gap-1.5 text-text cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "accent-accent",
                                                disabled: album_busy,
                                                checked: *album_keep_originals.read(),
                                                onchange: move |e| album_keep_originals.set(e.checked()),
                                            }
                                            span { {t("Keep original files")} }
                                        }
                                    }

                                    label {
                                        class: "flex items-center justify-center gap-2 p-3.5 rounded-xl border border-dashed border-border hover:border-accent/60 bg-surface/60 hover:bg-surface transition-colors cursor-pointer",
                                        Ld { icon: LdUpload, size: 16, class: "text-accent" }
                                        span { class: "font-medium text-text",
                                            {if *album_preparing.read() {
                                                t("Preparing files…")
                                            } else {
                                                tf(
                                                    "Add images or videos ({cur}/{max} · max 15 MiB total)",
                                                    &[
                                                        ("cur", &cur_items.len().to_string()),
                                                        ("max", &MAX_ALBUM_ITEMS.to_string()),
                                                    ],
                                                )
                                            }}
                                        }
                                        input {
                                            r#type: "file",
                                            multiple: true,
                                            class: "hidden",
                                            accept: "image/png,image/jpeg,image/webp,image/gif,image/avif,video/webm,video/mp4,video/ogg,video/quicktime",
                                            disabled: album_busy || cur_items.len() >= MAX_ALBUM_ITEMS,
                                            onchange: move |evt| {
                                                let picked = evt.files();
                                                if picked.is_empty() {
                                                    return;
                                                }
                                                album_preparing.set(true);
                                                album_error.set(None);
                                                spawn(async move {
                                                    let mut errs: Vec<String> = Vec::new();
                                                    for file in picked {
                                                        if album_items.peek().len() >= MAX_ALBUM_ITEMS {
                                                            break;
                                                        }
                                                        let fname = file.name();
                                                        let mime = file.content_type().unwrap_or_default();
                                                        match file.read_bytes().await {
                                                            Ok(raw) => {
                                                                match prepare_direct_upload_bytes(fname, mime, raw.to_vec()).await {
                                                                    Ok(prep) => album_items.with_mut(|v| v.push(prep)),
                                                                    Err(err) => errs.push(err),
                                                                }
                                                            }
                                                            Err(err) => errs.push(format!("Could not read file: {err}")),
                                                        }
                                                    }
                                                    if !errs.is_empty() {
                                                        album_error.set(Some(errs.join(" · ")));
                                                    }
                                                    album_preparing.set(false);
                                                });
                                            },
                                        }
                                    }

                                    if !cur_items.is_empty() {
                                        div { class: "space-y-2 max-h-60 overflow-y-auto pr-1",
                                            for (idx, it) in cur_items.iter().enumerate() {
                                                {
                                                    let total_n = cur_items.len();
                                                    let eff_sz = format_human_bytes(it.effective_size(keep_orig) as u64);
                                                    let cap_val = it.caption.clone();
                                                    rsx! {
                                                        div {
                                                            key: "alb-item-{idx}-{it.filename}",
                                                            class: "flex items-center gap-2 p-2 rounded-lg bg-surface border border-border",
                                                            if let Some(ref prev) = it.preview_data_url {
                                                                img {
                                                                    src: "{prev}",
                                                                    alt: "{it.filename}",
                                                                    class: "w-11 h-11 rounded object-cover bg-black flex-shrink-0",
                                                                }
                                                            } else {
                                                                div { class: "w-11 h-11 rounded bg-panel border border-border flex items-center justify-center text-accent flex-shrink-0",
                                                                    Ld { icon: LdFilm, size: 16 }
                                                                }
                                                            }
                                                            div { class: "flex-1 min-w-0 space-y-1",
                                                                div { class: "flex items-center justify-between gap-2 text-[11px]",
                                                                    span { class: "truncate font-medium text-text", "{it.filename}" }
                                                                    span { class: "font-mono text-text-muted flex-shrink-0", "{eff_sz}" }
                                                                }
                                                                input {
                                                                    r#type: "text",
                                                                    class: "w-full h-7 px-2 rounded bg-panel border border-border text-[11px] text-text focus:outline-none focus:border-accent",
                                                                    placeholder: t("Caption (optional)"),
                                                                    maxlength: "120",
                                                                    disabled: album_busy,
                                                                    value: "{cap_val}",
                                                                    oninput: move |e| {
                                                                        let v = e.value();
                                                                        album_items.with_mut(|list| {
                                                                            if let Some(slot) = list.get_mut(idx) {
                                                                                slot.caption = v;
                                                                            }
                                                                        });
                                                                    },
                                                                }
                                                            }
                                                            div { class: "flex flex-col gap-0.5 flex-shrink-0",
                                                                button {
                                                                    r#type: "button",
                                                                    class: "h-5 w-5 inline-flex items-center justify-center rounded hover:bg-panel text-text-muted hover:text-text disabled:opacity-30",
                                                                    disabled: album_busy || idx == 0,
                                                                    aria_label: t("Move up"),
                                                                    onclick: move |_| {
                                                                        album_items.with_mut(|list| {
                                                                            if idx > 0 && idx < list.len() {
                                                                                list.swap(idx - 1, idx);
                                                                            }
                                                                        });
                                                                    },
                                                                    Ld { icon: LdArrowUp, size: 11 }
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "h-5 w-5 inline-flex items-center justify-center rounded hover:bg-panel text-text-muted hover:text-text disabled:opacity-30",
                                                                    disabled: album_busy || idx + 1 >= total_n,
                                                                    aria_label: t("Move down"),
                                                                    onclick: move |_| {
                                                                        album_items.with_mut(|list| {
                                                                            if idx + 1 < list.len() {
                                                                                list.swap(idx, idx + 1);
                                                                            }
                                                                        });
                                                                    },
                                                                    Ld { icon: LdArrowDown, size: 11 }
                                                                }
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "h-7 w-7 inline-flex items-center justify-center rounded-lg hover:bg-red-500/15 text-text-muted hover:text-red-400 flex-shrink-0",
                                                                disabled: album_busy,
                                                                aria_label: t("Remove"),
                                                                onclick: move |_| {
                                                                    album_items.with_mut(|list| {
                                                                        if idx < list.len() {
                                                                            list.remove(idx);
                                                                        }
                                                                    });
                                                                },
                                                                Ld { icon: LdTrash2, size: 12 }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "flex items-center justify-between text-[11px] font-mono",
                                            span { class: if over_limit { "text-red-400 font-semibold" } else { "text-text-muted" },
                                                "{cur_items.len()} / {MAX_ALBUM_ITEMS} · {format_human_bytes(total_album_bytes)} / {format_human_bytes(MAX_ALBUM_TOTAL_BYTES)}"
                                            }
                                        }
                                    }

                                    if let Some(msg) = album_status.read().clone() {
                                        div { class: "flex items-center gap-2 px-3 py-2 rounded-lg bg-surface border border-border text-text-muted",
                                            span { class: "h-3.5 w-3.5 animate-spin rounded-full border-2 border-accent border-t-transparent flex-shrink-0" }
                                            span { "{msg}" }
                                        }
                                    }
                                    if let Some(err) = album_error.read().clone() {
                                        div { class: "px-3 py-2 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 break-words",
                                            "{err}"
                                        }
                                    }

                                    div { class: "flex items-center justify-end gap-2 pt-1",
                                        button {
                                            r#type: "button",
                                            class: "h-8 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium",
                                            disabled: album_busy,
                                            onclick: move |_| album_modal_open.set(false),
                                            {t("Cancel")}
                                        }
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1.5 h-8 px-3.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white font-semibold",
                                            disabled: album_busy || cur_items.is_empty() || over_limit,
                                            onclick: move |_| {
                                                let staged_list = album_items.peek().clone();
                                                let keep_o = *album_keep_originals.peek();
                                                let items: Vec<AlbumItemInput> = staged_list
                                                    .into_iter()
                                                    .map(|it| {
                                                        let (bytes, filename, mime, width, height, _) =
                                                            it.effective_payload(keep_o);
                                                        AlbumItemInput {
                                                            bytes,
                                                            filename,
                                                            mime,
                                                            width,
                                                            height,
                                                            caption: it.caption,
                                                            thumb_webp_b64: it.thumb_webp_b64,
                                                        }
                                                    })
                                                    .collect();
                                                let req = AlbumPublishRequest {
                                                    title: album_title.peek().clone(),
                                                    nsfw: *album_nsfw.peek(),
                                                    encrypt: *album_encrypt.peek(),
                                                    items,
                                                };
                                                album_publishing.set(true);
                                                album_error.set(None);
                                                album_status.set(Some(t("Preparing Freenet web container…")));
                                                spawn(async move {
                                                    match publish_standalone_album(req, |step| {
                                                        album_status.set(Some(t(step)));
                                                    })
                                                    .await
                                                    {
                                                        Ok(res) => {
                                                            album_published.set(Some(res.record));
                                                            album_items.set(Vec::new());
                                                            album_title.set(String::new());
                                                            album_nsfw.set(false);
                                                            album_status.set(None);
                                                            album_publishing.set(false);
                                                        }
                                                        Err(err) => {
                                                            album_error.set(Some(err));
                                                            album_status.set(None);
                                                            album_publishing.set(false);
                                                        }
                                                    }
                                                });
                                            },
                                            if *album_encrypt.read() {
                                                Ld { icon: LdLock, size: 13 }
                                            } else {
                                                Ld { icon: LdGlobe, size: 13 }
                                            }
                                            span {
                                                {if *album_publishing.read() {
                                                    t("Publishing…")
                                                } else {
                                                    t("Publish album")
                                                }}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Save standalone link modal
            if *save_link_modal_open.read() {
                div {
                    class: "fixed inset-0 z-[130] bg-black/70 flex items-center justify-center p-4",
                    role: "dialog",
                    aria_modal: "true",
                    aria_label: t("Save link"),
                    onclick: move |_| save_link_modal_open.set(false),
                    div {
                        class: "w-full max-w-md rounded-2xl border border-border bg-panel shadow-2xl p-4 space-y-3 text-xs",
                        onclick: move |e: MouseEvent| e.stop_propagation(),
                        div { class: "flex items-center justify-between gap-2",
                            h3 { class: "text-sm font-bold text-text", {t("Save standalone Freenet media link")} }
                            button {
                                r#type: "button",
                                class: "h-7 w-7 inline-flex items-center justify-center rounded-lg hover:bg-surface text-text-muted hover:text-text",
                                aria_label: t("Close"),
                                onclick: move |_| save_link_modal_open.set(false),
                                Ld { icon: LdX, size: 14 }
                            }
                        }
                        p { class: "text-text-muted leading-relaxed",
                            {t("Paste any Freenet standalone page, encrypted #k= link, or album URL to keep it in your private Media list and Vault.")}
                        }
                        input {
                            r#type: "text",
                            class: "w-full h-8 px-2.5 rounded-lg bg-surface border border-border text-xs font-mono text-text focus:outline-none focus:border-accent",
                            placeholder: "http://127.0.0.1:7509/v1/contract/web/…",
                            value: "{save_link_url}",
                            oninput: move |e| save_link_url.set(e.value()),
                        }
                        input {
                            r#type: "text",
                            class: "w-full h-8 px-2.5 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                            placeholder: t("Title / label (optional)"),
                            maxlength: "120",
                            value: "{save_link_title}",
                            oninput: move |e| save_link_title.set(e.value()),
                        }
                        label { class: "inline-flex items-center gap-1.5 text-text cursor-pointer select-none",
                            input {
                                r#type: "checkbox",
                                class: "accent-accent",
                                checked: *save_link_is_album.read(),
                                onchange: move |e| save_link_is_album.set(e.checked()),
                            }
                            span { {t("This link is a multi-media album")} }
                        }
                        if let Some(err) = save_link_error.read().clone() {
                            div { class: "px-3 py-2 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 break-words",
                                "{err}"
                            }
                        }
                        div { class: "flex items-center justify-end gap-2 pt-1",
                            button {
                                r#type: "button",
                                class: "h-8 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium",
                                onclick: move |_| save_link_modal_open.set(false),
                                {t("Cancel")}
                            }
                            button {
                                r#type: "button",
                                class: "h-8 px-3.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold",
                                onclick: move |_| {
                                    let url = save_link_url.peek().clone();
                                    let title = save_link_title.peek().clone();
                                    let is_alb = *save_link_is_album.peek();
                                    match parse_standalone_media_url(&url, &title, is_alb) {
                                        Ok(rec) => {
                                            record_media_share(rec);
                                            save_link_modal_open.set(false);
                                            crate::components::app::toasts::show(t("Saved to your Media list."));
                                        }
                                        Err(err) => save_link_error.set(Some(err)),
                                    }
                                },
                                {t("Save")}
                            }
                        }
                    }
                }
            }
            }
            crate::components::app::AppFooter {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_item(sha: &str, ts: i64) -> UnifiedMediaItem {
        UnifiedMediaItem {
            key: format!("raw:{sha}:{ts}"),
            in_my_shares: false,
            in_imageboards: false,
            in_forums: false,
            has_custom_share_title: false,
            sha256_hex: sha.to_string(),
            filename: "cat.png".to_string(),
            mime: "image/png".to_string(),
            total_bytes: 62_976,
            width: 500,
            height: 500,
            title: String::new(),
            nsfw: false,
            created_at_ms: ts,
            thumb_src: None,
            standalone_contract_id: None,
            encryption_key_b64: None,
            is_album: false,
            album_count: 0,
            sources: Vec::new(),
            payload_source: None,
            thumb_webp_b64: None,
        }
    }

    #[test]
    fn merge_dedups_share_and_imageboard_into_single_card_with_both_tabs() {
        let mut share = mk_item("aabbcc", 200);
        share.in_my_shares = true;
        share.has_custom_share_title = true;
        share.title = "Custom Cat".to_string();
        share.standalone_contract_id = Some("CidCat1".to_string());
        share.sources.push(MediaSourceRef {
            route: "/ib/test/thread/1".to_string(),
            label: "/test/ · Testing".to_string(),
            is_private_or_unlisted: false,
            is_forum: false,
        });

        let mut ib = mk_item("AABBCC", 100);
        ib.in_imageboards = true;
        ib.title = "Give me access!".to_string();
        ib.thumb_src = Some("data:image/webp;base64,abc".to_string());
        ib.sources.push(MediaSourceRef {
            route: "/ib/test/thread/1".to_string(),
            label: "/test/ · Testing".to_string(),
            is_private_or_unlisted: false,
            is_forum: false,
        });

        let mut other = mk_item("112233", 150);
        other.in_imageboards = true;
        other.title = "Other".to_string();

        let merged = merge_unified_media_items(vec![share, ib, other]);
        assert_eq!(merged.len(), 2);
        let cat = &merged[0];
        assert_eq!(cat.key, "sha:aabbcc");
        assert!(cat.in_my_shares);
        assert!(cat.in_imageboards);
        assert!(!cat.in_forums);
        assert!(cat.matches_tab(MediaTab::All));
        assert!(cat.matches_tab(MediaTab::MyShares));
        assert!(cat.matches_tab(MediaTab::Imageboards));
        assert!(!cat.matches_tab(MediaTab::Forums));
        assert_eq!(cat.title, "Custom Cat");
        assert_eq!(cat.standalone_contract_id.as_deref(), Some("CidCat1"));
        assert_eq!(cat.thumb_src.as_deref(), Some("data:image/webp;base64,abc"));
        // Same route deduplicated to 1 source entry.
        assert_eq!(cat.sources.len(), 1);
        assert_eq!(cat.sources[0].route, "/ib/test/thread/1");
    }

    #[test]
    fn merge_aggregates_multiple_locations_and_preserves_privacy_boundaries() {
        let mut priv_forum = mk_item("deadbeef", 100);
        priv_forum.in_forums = true;
        priv_forum.sources.push(MediaSourceRef {
            route: "/forum/priv1/topic/t1".to_string(),
            label: "Secret Club · Thread".to_string(),
            is_private_or_unlisted: true,
            is_forum: true,
        });

        let mut pub_ib_1 = mk_item("deadbeef", 200);
        pub_ib_1.in_imageboards = true;
        pub_ib_1.sources.push(MediaSourceRef {
            route: "/ib/b1/thread/t2".to_string(),
            label: "/art/ · Art".to_string(),
            is_private_or_unlisted: false,
            is_forum: false,
        });

        let mut pub_ib_2 = mk_item("deadbeef", 300);
        pub_ib_2.in_imageboards = true;
        pub_ib_2.sources.push(MediaSourceRef {
            route: "/ib/b2/thread/t3".to_string(),
            label: "/test/ · Test".to_string(),
            is_private_or_unlisted: false,
            is_forum: false,
        });

        let merged = merge_unified_media_items(vec![priv_forum, pub_ib_1, pub_ib_2]);
        assert_eq!(merged.len(), 1);
        let item = &merged[0];
        assert_eq!(item.sources.len(), 3);
        assert!(item.in_forums && item.in_imageboards);
        assert_eq!(item.created_at_ms, 300);
        // Because public sources exist alongside the private forum, first_public_source
        // returns ONLY a public source and never leaks the private forum route.
        assert!(!item.all_sources_private_or_unlisted());
        let pub_src = item.first_public_source().expect("has public source");
        assert!(!pub_src.is_private_or_unlisted);
        assert_eq!(pub_src.route, "/ib/b1/thread/t2");
        assert_eq!(item.primary_source().unwrap().route, "/ib/b1/thread/t2");
    }

    #[test]
    fn merge_collapses_same_board_threads_and_duplicate_labels_to_single_link() {
        let mut thread_old = mk_item("cafebabe", 100);
        thread_old.in_imageboards = true;
        thread_old.sources.push(MediaSourceRef {
            route: "/ib/boardA/thread/t1".to_string(),
            label: "/test/ · Testing out a Fora imageboard".to_string(),
            is_private_or_unlisted: false,
            is_forum: false,
        });

        let mut thread_new = mk_item("cafebabe", 250);
        thread_new.in_imageboards = true;
        thread_new.sources.push(MediaSourceRef {
            route: "/ib/boardA/thread/t2".to_string(),
            label: "/test/ · Testing out a Fora imageboard".to_string(),
            is_private_or_unlisted: false,
            is_forum: false,
        });

        // Legacy My Shares record with different v1 board ID but identical label
        let mut legacy_share = mk_item("cafebabe", 150);
        legacy_share.in_my_shares = true;
        legacy_share.sources.push(MediaSourceRef {
            route: "/ib/legacyBoardV1/thread/t0".to_string(),
            label: "/test/ · Testing out a Fora imageboard".to_string(),
            is_private_or_unlisted: false,
            is_forum: false,
        });

        let merged = merge_unified_media_items(vec![thread_old, thread_new, legacy_share]);
        assert_eq!(merged.len(), 1);
        let item = &merged[0];
        assert_eq!(item.sources.len(), 1);
        // Newer thread route wins within the same board
        assert_eq!(item.sources[0].route, "/ib/boardA/thread/t2");
    }
}
