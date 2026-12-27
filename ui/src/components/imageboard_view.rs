//! Imageboards (Beta) UI views:
//! - `ImageboardsBetaView` (`/ib`): mini-directory with favorites ⭐, homonym
//!   disambiguation (color dot + short ID + age + Fork badge + presidio status),
//!   NSFW opt-in toggle, open-by-ID, and Create Imageboard modal.
//! - `ImageboardBoardView` (`/ib/:board_id`): Classic Board view by default
//!   (OP + last 3 replies expanded), switchable to Calliope-style Feed and
//!   4chan-style Catalog grid, plus Presidio / Safety Mods / Auto-Quarantine
//!   / 1-Click Fork.
//! - `ImageboardThreadView` (`/ib/:board_id/thread/:thread_id`): full thread
//!   with progressive `#N` numbers, clickable `>>N` citations + hover preview +
//!   backlinks, greentext `>`, `sage`, Media v2 inline images & videos
//!   (click-to-load), anonymous PoW reports, and Owner/Safety Mod physical retire.

use crate::components::app::file_contract::{
    autoplay_video_by_id, detect_video_mime_from_bytes, generate_image_thumbnail_webp,
    generate_video_thumbnail_webp, is_video_declared, trigger_binary_download, video_format_badge,
};
use crate::components::app::ib_time_machine::{
    dismiss_alert_and_accept_current, export_snapshot_json, record_board_observation,
    rescue_threads_for_fork, IB_TIME_MACHINE_RECORDS,
};
use crate::components::app::imageboard_contract::{
    add_safety_mod_to_board, assemble_thread_posts, auto_watch_ib_thread_if_enabled,
    board_color_hex, can_author_quick_edit_ib_post, cancel_ib_report,
    clear_active_ib_route_if_matches, create_imageboard,
    create_imageboard_with_replies, delist_ib_board_keep_owner, dismiss_ib_report_locally,
    edit_ib_pinned_op_as_owner, edit_ib_post_as_author, effective_ib_author_delete,
    effective_ib_board_notify_mode, effective_ib_post_edit, effective_ib_post_text,
    fetch_beta_directory,
    fetch_ib_board_with_migration, fetch_ib_thread_with_migration, forget_ib_board_permanently,
    get_local_media_upload_record, has_active_ib_author_salt, has_cancelable_report_for_post,
    heal_ib_thread_from_board_preview, ib_board_instance_from_parts, ib_instance_bytes,
    ib_pow_signal_target_id, is_ib_board_burned, is_ib_canary_due_soon, is_ib_canary_expired,
    is_ib_report_active, is_local_author_of_ib_post,
    is_media_hash_locally_blocked, is_post_locally_hidden, mark_ib_board_seen,
    mark_ib_thread_seen, now_ms,
    presidio_advance_and_cleanup, prune_ib_watched_threads, publish_ib_board_to_directory,
    publish_ib_reply, publish_ib_thread, read_ib_pow_signal_snapshot, repair_ib_media_from_file,
    reset_ib_anonymous_identity, resolve_board_record_reactive, resolve_current_board_instance,
    resolve_presidio_role, self_delete_ib_post, set_active_ib_route, set_ib_alias,
    set_ib_author_identity_mode, set_ib_auto_renew_presidio,
    set_ib_auto_watch, set_ib_board_notify_mode, set_ib_dir_layout, set_ib_media_open_mode,
    set_ib_popular_threads_filter,
    set_ib_pow_signal_engine,
    set_ib_pow_signal_filter, set_ib_show_abandoned, set_ib_show_nsfw, set_ib_show_spicy,
    set_ib_unblur_nsfw_in_nsfw_boards, set_ib_view_mode, short_id_b58,
    should_auto_renew_presidio_on_visit, stable_post_no,
    step_down_and_burn_imageboard, submit_ib_report, sync_directory_entry_if_owner,
    toggle_ib_favorite, toggle_ib_hidden, toggle_ib_hidden_thread, toggle_ib_saved_board,
    toggle_ib_watch_thread, toggle_pin_ib_thread, unhide_ib_threads_batch,
    unhide_reported_post_locally, unwatch_ib_thread, update_ib_board_settings,
    IbAuthorIdentityMode, IbBoardNotificationMode, IbDirLayout, IbMediaOpenMode,
    IbMediaUploadInput, IbPopularThreadsFilter, IbViewMode,
    WatchedIbThread, IB_ACTIVE_MIGRATIONS, IB_BOARDS, IB_DIRECTORY, IB_DIRECTORY_LOADING,
    IB_DIRECTORY_MIGRATING, IB_DIRECTORY_SYNCED, IB_POW_SIGNAL_FILTER_ON, IB_PREFS,
    IB_PREFS_LOADED_SIGNAL, IB_THREADS,
    IB_VIEW_MODE, STABLE_POST_NO_MIN,
};
use crate::components::app::media_v2_contract::{
    download_media_v2, media_v2_object_url, MediaV2DownloadStatus, MEDIA_V2_DOWNLOADS,
    MEDIA_V2_UPLOAD_STATUS,
};
use crate::components::app::mod_overlay_contract::{
    ensure_subscribed_overlays_loaded, evaluate_public_message_overlays,
    evaluate_public_topic_overlays, my_writable_public_overlays,
    publish_public_overlay_action_with_seed,
};
use crate::components::app::pow_signal_contract::{
    ensure_recent_pow_signal_shards_loaded, evaluate_signal, median_deboost_for_target,
    submit_pow_signal_vote, PowSignalEngine, POW_SIGNAL_MINING,
};
use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerStatus;
use crate::components::app::{
    navigate_hash, sync_current_hash, AppFooter, BoardSwitcherLayout, BOARD_SWITCHER_LAYOUT,
    MOD_OVERLAY_PREFS, READING_WIDTH, SYNC_STATUS, WEB_API,
};
use crate::components::file_attachments::format_file_size;
use crate::components::icons::Ld;
use crate::components::mod_overlay_modal::open_ib_mod_overlay_modal;
use crate::i18n::{t, tf};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArrowDown, LdArrowLeft, LdArrowRight, LdBell, LdBookOpen, LdBookmark, LdCheck, LdChevronDown,
    LdChevronUp, LdCopy,
    LdCrown, LdDownload, LdEllipsisVertical, LdExternalLink, LdEye, LdEyeOff, LdFilm, LdFlag,
    LdFlame, LdGitFork, LdGlobe, LdHistory, LdImage, LdInfo, LdLayoutGrid, LdLink, LdList, LdLock,
    LdMaximize2, LdMessageSquare, LdMessagesSquare, LdMinimize2, LdPencil, LdPin, LdPlay, LdPlus,
    LdRefreshCw,
    LdShield, LdShieldAlert, LdShieldCheck, LdSlidersHorizontal, LdSparkles, LdStar, LdTrash2,
    LdTriangleAlert, LdUserX, LdX,
};
use fora_core::crypto::KeySetId;
use fora_imageboard_core::{
    derive_tripcode, per_thread_author_tag, AnonymityMode, BoardConfigV1, ContentRatingV2,
    IbAuthorDeleteKindV1, IbBoardStateV1, IbPostEditKindV1, IbPostV1, ImageboardParamsV1,
    MediaRefV2, PROTOCOL_VERSION,
};
use fora_media_v2_core::is_video_mime;
use fora_mod_overlay_core::OverlayActionKindV1;
use fora_pow_signal_core::{
    PowSignalDirection, PowSignalEvaluation, PowSignalScope, PowSignalStatus,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};

fn parse_32_b58(s: &str) -> Option<[u8; 32]> {
    let raw = bs58::decode(s.trim()).into_vec().ok()?;
    raw.try_into().ok()
}

fn format_age_short(ts_ms: u64, _now: u64) -> String {
    if ts_ms == 0 {
        return String::new();
    }
    crate::util::format_dm_message_time(ts_ms as i64)
}

const MS_PER_DAY: u64 = 86_400_000;
/// Grace period after Canary expiry when another healthy (non-deboosted) board
/// with the same slug is already active in the directory.
const UNATTENDED_GRACE_WITH_REPLACEMENT_DAYS: u64 = 3;
/// Grace period after Canary expiry when no healthy replacement exists for that
/// slug yet, giving the community time to notice and fork.
const UNATTENDED_GRACE_WITHOUT_REPLACEMENT_DAYS: u64 = 14;

fn canary_overdue_ms(last_heartbeat_ms: u64, window_days: u16, now: u64) -> u64 {
    let window_ms = (window_days as u64).saturating_mul(MS_PER_DAY);
    now.saturating_sub(last_heartbeat_ms).saturating_sub(window_ms)
}

fn is_canary_expired(last_heartbeat_ms: u64, window_days: u16, now: u64) -> bool {
    canary_overdue_ms(last_heartbeat_ms, window_days, now) > 0
}

/// Returns `true` when an imageboard has been unattended past its Canary
/// deadline long enough to collapse into `Abandoned / Unattended`:
/// - 3 days past Canary expiry if a healthy same-slug replacement exists;
/// - 14 days past Canary expiry if no healthy replacement exists yet.
fn is_long_unattended_board(
    last_heartbeat_ms: u64,
    window_days: u16,
    now: u64,
    has_healthy_same_slug_replacement: bool,
) -> bool {
    let overdue = canary_overdue_ms(last_heartbeat_ms, window_days, now);
    if overdue == 0 {
        return false;
    }
    let grace_days = if has_healthy_same_slug_replacement {
        UNATTENDED_GRACE_WITH_REPLACEMENT_DAYS
    } else {
        UNATTENDED_GRACE_WITHOUT_REPLACEMENT_DAYS
    };
    overdue >= grace_days.saturating_mul(MS_PER_DAY)
}

/// Returns the currently selected non-empty text on the page (if any).
fn active_text_selection() -> Option<String> {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        if let Some(win) = web_sys::window() {
            if let Ok(get_sel) =
                js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("getSelection"))
            {
                if let Some(f) = get_sel.dyn_ref::<js_sys::Function>() {
                    if let Ok(sel) = f.call0(&win) {
                        if !sel.is_null() && !sel.is_undefined() {
                            if let Ok(to_str) = js_sys::Reflect::get(
                                &sel,
                                &wasm_bindgen::JsValue::from_str("toString"),
                            ) {
                                if let Some(tf) = to_str.dyn_ref::<js_sys::Function>() {
                                    if let Ok(val) = tf.call0(&sel) {
                                        if let Some(text) = val.as_string() {
                                            let trimmed = text.trim();
                                            if !trimmed.is_empty() {
                                                return Some(trimmed.to_string());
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
    }
    None
}

/// Format a `>>post_no` quote insertion, automatically quoting any highlighted
/// text underneath as `>greentext` lines (4chan X style).
fn format_ib_quote_insertion(post_no: u64, selected_text: Option<&str>) -> String {
    let mut out = format!(">>{post_no}\n");
    if let Some(sel) = selected_text {
        let trimmed = sel.trim();
        if !trimmed.is_empty() {
            let clipped: String = trimmed.chars().take(800).collect();
            for line in clipped.lines() {
                let l = line.trim();
                if !l.is_empty() {
                    if l.starts_with('>') {
                        out.push_str(l);
                    } else {
                        out.push_str("> ");
                        out.push_str(l);
                    }
                    out.push('\n');
                }
            }
        }
    }
    out
}

/// Prefix on `MediaRefV2::filename` marking an imageboard attachment as a
/// click-to-reveal spoiler (Discord-style, zero contract changes or re-keys).
const IB_SPOILER_FILENAME_PREFIX: &str = "SPOILER_";

fn is_ib_spoiler_filename(filename: &str) -> bool {
    filename.starts_with(IB_SPOILER_FILENAME_PREFIX)
}

fn strip_ib_spoiler_filename(filename: &str) -> &str {
    filename
        .strip_prefix(IB_SPOILER_FILENAME_PREFIX)
        .unwrap_or(filename)
}

fn apply_ib_spoiler_filename(filename: &str, spoiler: bool) -> String {
    let clean = strip_ib_spoiler_filename(filename);
    if spoiler {
        format!("{IB_SPOILER_FILENAME_PREFIX}{clean}")
    } else {
        clean.to_string()
    }
}

/// Strip a single matching outer `[tag]...[/tag]` wrapper (case-insensitive) only when
/// the entire trimmed body is enclosed by that single wrapper (never merging two separate
/// inline tags like `[spoiler]a[/spoiler] mid [spoiler]b[/spoiler]`).
fn strip_outer_ib_tag<'a>(s: &'a str, tag: &str) -> Option<&'a str> {
    let trimmed = s.trim();
    let open = format!("[{tag}]");
    let close = format!("[/{tag}]");
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with(&open) || !lower.ends_with(&close) {
        return None;
    }
    if trimmed.len() <= open.len() + close.len() {
        return None;
    }
    let inner = &trimmed[open.len()..trimmed.len() - close.len()];
    if inner.to_ascii_lowercase().contains(&close) {
        return None;
    }
    Some(inner)
}

/// Extract post-level `(is_nsfw, is_spoiler, inner_text)` from outer `[nsfw]` / `[spoiler]`
/// wrappers (supports either nesting order, zero contract changes).
fn unwrap_ib_post_body_flags(text: &str) -> (bool, bool, &str) {
    let mut is_nsfw = false;
    let mut is_spoiler = false;
    let mut cur = text;
    for _ in 0..2 {
        if !is_nsfw {
            if let Some(inner) = strip_outer_ib_tag(cur, "nsfw") {
                is_nsfw = true;
                cur = inner;
                continue;
            }
        }
        if !is_spoiler {
            if let Some(inner) = strip_outer_ib_tag(cur, "spoiler") {
                is_spoiler = true;
                cur = inner;
                continue;
            }
        }
        break;
    }
    (is_nsfw, is_spoiler, cur)
}

/// Wrap non-empty Imageboard post text with post-level `[nsfw]` and/or `[spoiler]` tags
/// so text-only posts (and posts with media) respect both checkboxes for all readers,
/// including the author. Never wraps empty bodies or double-wraps existing tags.
fn wrap_ib_post_body_flags(body: &str, nsfw: bool, spoiler: bool) -> String {
    if (!nsfw && !spoiler) || body.trim().is_empty() {
        return body.to_string();
    }
    let (had_nsfw, had_spoiler, inner) = unwrap_ib_post_body_flags(body);
    if inner.trim().is_empty() {
        return body.to_string();
    }
    let eff_nsfw = nsfw || had_nsfw;
    let eff_spoiler = spoiler || had_spoiler;
    let mut out = inner.to_string();
    if eff_spoiler {
        out = format!("[spoiler]{out}[/spoiler]");
    }
    if eff_nsfw {
        out = format!("[nsfw]{out}[/nsfw]");
    }
    out
}

/// Safe preview text for Catalog/Feed/Hover previews: never leaks hidden `[nsfw]` or
/// `[spoiler]` post bodies or raw wrapper tags.
fn ib_post_preview_summary(text: &str) -> (bool, bool, String) {
    let (is_nsfw, is_spoiler, inner) = unwrap_ib_post_body_flags(text);
    if is_nsfw || is_spoiler {
        (is_nsfw, is_spoiler, String::new())
    } else {
        (false, false, inner.to_string())
    }
}

/// Returns true when the user currently has a non-empty text selection on the page,
/// so dragging to select / copy text inside a clickable thread card does not navigate.
fn has_active_text_selection() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        if let Some(win) = web_sys::window() {
            if let Ok(get_sel) =
                js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("getSelection"))
            {
                if let Some(f) = get_sel.dyn_ref::<js_sys::Function>() {
                    if let Ok(sel) = f.call0(&win) {
                        if !sel.is_null() && !sel.is_undefined() {
                            if let Ok(collapsed) = js_sys::Reflect::get(
                                &sel,
                                &wasm_bindgen::JsValue::from_str("isCollapsed"),
                            ) {
                                if collapsed.as_bool() == Some(false) {
                                    return true;
                                }
                            }
                            if let Ok(to_str) = js_sys::Reflect::get(
                                &sel,
                                &wasm_bindgen::JsValue::from_str("toString"),
                            ) {
                                if let Some(tf) = to_str.dyn_ref::<js_sys::Function>() {
                                    if let Ok(val) = tf.call0(&sel) {
                                        if let Some(text) = val.as_string() {
                                            if !text.trim().is_empty() {
                                                return true;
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
    }
    false
}

/// Deterministic high-contrast colored pill style derived from the 6-hex-char
/// per-thread anonymous author tag so each poster is visually distinct within a thread.
fn per_thread_id_pill_style(tag: &str) -> String {
    let bytes = tag.as_bytes();
    let hex_byte = |hi: u8, lo: u8| -> u8 {
        let val = |c: u8| match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        };
        (val(hi) << 4) | val(lo)
    };
    let (r, g, b) = if bytes.len() >= 6 {
        (
            hex_byte(bytes[0], bytes[1]),
            hex_byte(bytes[2], bytes[3]),
            hex_byte(bytes[4], bytes[5]),
        )
    } else {
        (99, 102, 241)
    };
    let lum = (r as u32 * 299 + g as u32 * 587 + b as u32 * 114) / 1000;
    let fg = if lum >= 145 { "#111827" } else { "#ffffff" };
    format!(
        "background-color: rgb({r}, {g}, {b}); color: {fg}; border-color: rgba({r}, {g}, {b}, 0.85);"
    )
}

const MAX_TRIP_NICK_BYTES: usize = 15;

fn sanitize_trip_nick(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && *c != '!' && *c != '#')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("anonymous") {
        return String::new();
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        if out.len() + ch.len_utf8() > MAX_TRIP_NICK_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim_end().to_string()
}

/// Derive the wire `tripcode` value (`!xxxxxxxx` or `Nick!xxxxxxxx`, always <= 24 bytes).
/// Accepts both the progressive optional nickname field and classic `Name#secret` input.
pub(crate) fn build_tripcode_field(secret_raw: &str, nick_raw: &str) -> Option<String> {
    let s = secret_raw.trim();
    if s.is_empty() {
        return None;
    }
    let explicit_nick = sanitize_trip_nick(nick_raw);
    let (nick, actual_secret) = if explicit_nick.is_empty() {
        if let Some((n_part, sec_part)) = s.split_once('#') {
            let sec_t = sec_part.trim();
            if !sec_t.is_empty() {
                (sanitize_trip_nick(n_part), sec_t)
            } else {
                (String::new(), s)
            }
        } else {
            (String::new(), s)
        }
    } else {
        (explicit_nick, s)
    };
    let hash = derive_tripcode(actual_secret);
    if nick.is_empty() {
        Some(hash)
    } else {
        Some(format!("{nick}{hash}"))
    }
}

/// Split a stored `tripcode` (`!xxxxxxxx` or `Nick!xxxxxxxx`) into `(Option<nick>, "!xxxxxxxx")`.
pub(crate) fn split_display_tripcode(raw: &str) -> (Option<&str>, &str) {
    if let Some(idx) = raw.rfind('!') {
        let name = raw[..idx].trim();
        let code = &raw[idx..];
        if !name.is_empty() {
            return (Some(name), code);
        }
        return (None, code);
    }
    (None, raw)
}

#[derive(Clone, Debug, PartialEq)]
pub struct IbLightboxItem {
    pub media: MediaRefV2,
    pub link_path: Option<String>,
    pub is_unlisted: bool,
    pub source_label: Option<String>,
    pub default_title: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IbLightboxState {
    pub items: Vec<IbLightboxItem>,
    pub index: usize,
}

pub static IB_LIGHTBOX: GlobalSignal<Option<IbLightboxState>> = Global::new(|| None);

fn open_ib_lightbox(
    media: MediaRefV2,
    link_path: Option<String>,
    is_unlisted: bool,
    source_label: Option<String>,
    default_title: Option<String>,
    gallery: Vec<IbLightboxItem>,
) {
    if gallery.is_empty() {
        *IB_LIGHTBOX.write() = Some(IbLightboxState {
            items: vec![IbLightboxItem {
                media,
                link_path,
                is_unlisted,
                source_label,
                default_title,
            }],
            index: 0,
        });
    } else {
        let idx = gallery
            .iter()
            .position(|it| it.media.instance == media.instance)
            .unwrap_or(0);
        *IB_LIGHTBOX.write() = Some(IbLightboxState {
            items: gallery,
            index: idx,
        });
    }
}

fn hex_sha256_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn build_ib_standalone_share_request(
    media: &MediaRefV2,
    ready_bytes: Option<Vec<u8>>,
    link_path: Option<String>,
    is_unlisted: bool,
    source_label: Option<String>,
    default_title: Option<String>,
) -> crate::util::media_share::PendingStandaloneShare {
    let sha_hex = hex_sha256_32(&media.sha256);
    let thumb_b64 = media
        .thumb_webp
        .as_ref()
        .filter(|b| fora_media_v2_core::is_valid_webp_thumb(b))
        .map(|b| BASE64.encode(b));
    let payload_source = match ready_bytes {
        Some(b) => crate::util::media_share::StandalonePayloadSource::ReadyBytes(b),
        None => crate::util::media_share::StandalonePayloadSource::ImageboardMediaV2(media.clone()),
    };
    crate::util::media_share::PendingStandaloneShare {
        sha256_hex: sha_hex,
        filename: media.filename.clone(),
        mime: media.mime.clone(),
        total_bytes: media.total_bytes,
        width: media.width,
        height: media.height,
        default_title: if is_unlisted {
            String::new()
        } else {
            default_title.unwrap_or_default()
        },
        default_nsfw: media.nsfw,
        thumb_webp_b64: thumb_b64,
        is_private_or_unlisted: is_unlisted,
        privacy_source_kind: t("Unlisted imageboard"),
        public_source_route: if is_unlisted { None } else { link_path },
        public_source_label: if is_unlisted { None } else { source_label },
        payload_source,
    }
}

fn move_ib_lightbox(delta: isize) {
    let mut state = IB_LIGHTBOX.write();
    if let Some(st) = state.as_mut() {
        let len = st.items.len();
        if len > 0 {
            st.index = (st.index as isize + delta).rem_euclid(len as isize) as usize;
        }
    }
}

/// Full-viewport Calliope-style Media v2 lightbox for Imageboards, with thread gallery
/// navigation (`←` / `→`), click-to-zoom, save, copy link, and a subtle preference toggle
/// between 2-step inline-then-lightbox and 1-click direct lightbox.
#[component]
pub fn IbLightbox() -> Element {
    let mut zoomed = use_signal(|| false);
    let mut blob_url = use_signal(|| None::<String>);
    let mut active_inst = use_signal(|| None::<[u8; 32]>);
    let mut last_viewed = use_signal(|| None::<([u8; 32], usize)>);

    use_effect(move || {
        let state = IB_LIGHTBOX.read().clone();
        let Some(state) = state else {
            zoomed.set(false);
            last_viewed.set(None);
            active_inst.set(None);
            let prev = blob_url.peek().clone();
            if let Some(prev) = prev {
                blob_url.set(None);
                #[cfg(target_arch = "wasm32")]
                let _ = web_sys::Url::revoke_object_url(&prev);
                #[cfg(not(target_arch = "wasm32"))]
                let _ = prev;
            }
            return;
        };
        if state.items.is_empty() {
            return;
        }
        let idx = state.index.min(state.items.len() - 1);
        let item = &state.items[idx];
        let inst = item.media.instance;
        let viewed = (inst, idx);
        if *last_viewed.peek() != Some(viewed) {
            last_viewed.set(Some(viewed));
            zoomed.set(false);
        }
        let st = MEDIA_V2_DOWNLOADS.read().get(&inst).cloned();
        match st {
            Some(MediaV2DownloadStatus::Ready(bytes)) => {
                if *active_inst.peek() == Some(inst) && blob_url.peek().is_some() {
                    return;
                }
                let prev = blob_url.peek().clone();
                if let Some(created) = media_v2_object_url(&bytes, &item.media.mime) {
                    blob_url.set(Some(created));
                    active_inst.set(Some(inst));
                } else {
                    blob_url.set(None);
                    active_inst.set(None);
                }
                if let Some(prev) = prev {
                    #[cfg(target_arch = "wasm32")]
                    let _ = web_sys::Url::revoke_object_url(&prev);
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = prev;
                }
            }
            Some(MediaV2DownloadStatus::Loading { .. }) => {
                if *active_inst.peek() != Some(inst) {
                    active_inst.set(None);
                    let prev = blob_url.peek().clone();
                    if let Some(prev) = prev {
                        blob_url.set(None);
                        #[cfg(target_arch = "wasm32")]
                        let _ = web_sys::Url::revoke_object_url(&prev);
                        #[cfg(not(target_arch = "wasm32"))]
                        let _ = prev;
                    }
                }
            }
            None => {
                active_inst.set(None);
                let prev = blob_url.peek().clone();
                if let Some(prev) = prev {
                    blob_url.set(None);
                    #[cfg(target_arch = "wasm32")]
                    let _ = web_sys::Url::revoke_object_url(&prev);
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = prev;
                }
                let mreq = item.media.clone();
                spawn(async move {
                    if let Err(err) = download_media_v2(&mreq).await {
                        crate::components::app::toasts::show_error(err);
                    }
                });
            }
            Some(MediaV2DownloadStatus::Failed { .. } | MediaV2DownloadStatus::Retired) => {
                active_inst.set(None);
                let prev = blob_url.peek().clone();
                if let Some(prev) = prev {
                    blob_url.set(None);
                    #[cfg(target_arch = "wasm32")]
                    let _ = web_sys::Url::revoke_object_url(&prev);
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = prev;
                }
            }
        }
    });

    use_drop(move || {
        #[cfg(target_arch = "wasm32")]
        if let Ok(slot) = blob_url.try_peek() {
            if let Some(url) = slot.as_ref() {
                let _ = web_sys::Url::revoke_object_url(url);
            }
        }
    });

    // Lightweight canonical media page discovery on public imageboards ONLY
    // (never probes the network automatically for unlisted boards).
    let mut probed_canonical = use_signal(|| Option::<([u8; 32], bool)>::None);
    use_effect(move || {
        let Some(state) = IB_LIGHTBOX.read().clone() else {
            probed_canonical.set(None);
            return;
        };
        if state.items.is_empty() {
            return;
        }
        let idx = state.index.min(state.items.len() - 1);
        let item = &state.items[idx];
        if item.is_unlisted {
            return;
        }
        let key = (item.media.sha256, item.media.nsfw);
        if *probed_canonical.peek() == Some(key) {
            return;
        }
        if crate::util::media_share::lookup_discovered_canonical_page(key.0, key.1).is_some() {
            probed_canonical.set(Some(key));
            return;
        }
        probed_canonical.set(Some(key));
        spawn(async move {
            let _ = crate::util::media_share::probe_canonical_media_page(key.0, key.1).await;
        });
    });

    let state = IB_LIGHTBOX.read().clone();
    let Some(state) = state else {
        return rsx! {};
    };
    if state.items.is_empty() {
        return rsx! {};
    }

    let len = state.items.len();
    let idx = state.index.min(len - 1);
    let current = state.items[idx].clone();
    let inst = current.media.instance;
    let is_vid = is_video_mime(&current.media.mime);
    let status = MEDIA_V2_DOWNLOADS.read().get(&inst).cloned();
    let current_url = blob_url.read().clone();
    let direct_mode = IB_PREFS.read().media_open_mode == IbMediaOpenMode::DirectLightbox;
    let size_label = format_file_size(current.media.total_bytes);
    let meta_label = if current.media.width > 0 && current.media.height > 0 {
        format!("{}×{} · {size_label}", current.media.width, current.media.height)
    } else {
        size_label.clone()
    };
    let media_for_retry = current.media.clone();
    let media_for_dl = current.media.clone();
    let media_for_share = current.media.clone();
    let link_for_copy = current.link_path.clone();
    let link_for_share = current.link_path.clone();
    let share_is_unlisted = current.is_unlisted;
    let share_source_label = current.source_label.clone();
    let share_default_title = current.default_title.clone();
    let cur_sha_hex = hex_sha256_32(&current.media.sha256);
    let existing_standalone = crate::util::media_share::find_existing_share_by_sha256(
        &cur_sha_hex,
        if share_is_unlisted {
            None
        } else {
            current.link_path.as_deref()
        },
    );
    let discovered_cid = if share_is_unlisted {
        None
    } else {
        crate::util::media_share::lookup_discovered_canonical_page(
            current.media.sha256,
            current.media.nsfw,
        )
    };
    let existing_standalone_cid = existing_standalone
        .as_ref()
        .map(|r| r.contract_id.clone())
        .or(discovered_cid);
    let canonical_cid_expected = crate::util::media_share::canonical_media_page_contract_id(
        current.media.sha256,
        current.media.nsfw,
    );

    let mut close = move || {
        zoomed.set(false);
        *IB_LIGHTBOX.write() = None;
    };

    rsx! {
        div {
            class: "fixed inset-0 z-[120] bg-black/92 flex items-center justify-center p-2 sm:p-6",
            role: "dialog",
            aria_modal: "true",
            aria_label: t("Image viewer"),
            tabindex: "0",
            onmounted: move |evt| {
                let el = evt.data();
                crate::util::safe_spawn_local(async move {
                    let _ = el.set_focus(true).await;
                });
            },
            onkeydown: move |event: KeyboardEvent| match event.key() {
                Key::Escape => {
                    event.prevent_default();
                    close();
                }
                Key::ArrowLeft if len > 1 => {
                    event.prevent_default();
                    zoomed.set(false);
                    move_ib_lightbox(-1);
                }
                Key::ArrowRight if len > 1 => {
                    event.prevent_default();
                    zoomed.set(false);
                    move_ib_lightbox(1);
                }
                _ => {}
            },
            onclick: move |_| close(),
            // Framed Calliope-style viewer shell
            div {
                class: "relative flex flex-col max-w-[95vw] max-h-[94vh] rounded-xl border border-white/15 bg-[#121316] shadow-2xl overflow-hidden",
                onclick: move |e: MouseEvent| e.stop_propagation(),
                // Media stage
                div { class: "relative flex-1 min-h-[200px] min-w-[260px] flex items-center justify-center bg-black overflow-auto",
                    if let Some(created) = current_url {
                        if is_vid {
                            video {
                                controls: true,
                                playsinline: true,
                                autoplay: true,
                                preload: "auto",
                                class: "max-w-[93vw] max-h-[calc(92vh-56px)] bg-black block",
                                src: "{created}",
                            }
                        } else {
                            img {
                                src: "{created}",
                                alt: "{strip_ib_spoiler_filename(&current.media.filename)}",
                                class: if zoomed() {
                                    "max-w-none cursor-zoom-out select-none"
                                } else {
                                    "max-w-[93vw] max-h-[calc(92vh-56px)] object-contain cursor-zoom-in select-none"
                                },
                                style: if zoomed() { "transform: scale(1.65); transform-origin: center;" } else { "" },
                                onclick: move |event: MouseEvent| {
                                    event.stop_propagation();
                                    zoomed.set(!zoomed());
                                },
                            }
                        }
                    } else if let Some(MediaV2DownloadStatus::Failed { message, not_found }) = status.clone() {
                        div { class: "p-6 flex flex-col items-center gap-3 text-center max-w-sm",
                            p { class: "text-xs text-red-400",
                                {if not_found {
                                    t("Media not found on Freenet peers (incomplete upload or peers offline).")
                                } else {
                                    message
                                }}
                            }
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white/10 hover:bg-white/20 text-white text-xs",
                                onclick: move |_| {
                                    let mreq = media_for_retry.clone();
                                    spawn(async move {
                                        if let Err(err) = download_media_v2(&mreq).await {
                                            crate::components::app::toasts::show_error(err);
                                        }
                                    });
                                },
                                Ld { icon: LdRefreshCw, size: 12 }
                                span { {t("Retry")} }
                            }
                        }
                    } else if matches!(status, Some(MediaV2DownloadStatus::Retired)) {
                        div { class: "p-6 text-xs text-amber-400",
                            {t("This media was physically retired by moderation.")}
                        }
                    } else {
                        div { class: "p-10 flex flex-col items-center gap-2.5 text-white/75 text-xs",
                            div { class: "animate-spin w-6 h-6 border-2 border-white/25 border-t-white rounded-full" }
                            if let Some(MediaV2DownloadStatus::Loading { done, total }) = status.clone() {
                                span { class: "font-mono text-[11px]", "{done}/{total}" }
                            } else {
                                span { {t("Loading image…")} }
                            }
                        }
                    }
                    if len > 1 {
                        button {
                            r#type: "button",
                            aria_label: t("Previous image"),
                            title: t("Previous image"),
                            class: "absolute left-2.5 top-1/2 -translate-y-1/2 w-10 h-10 rounded-full bg-black/55 hover:bg-black/80 border border-white/15 text-white text-2xl flex items-center justify-center transition-colors",
                            onclick: move |event: MouseEvent| {
                                event.stop_propagation();
                                zoomed.set(false);
                                move_ib_lightbox(-1);
                            },
                            "‹"
                        }
                        button {
                            r#type: "button",
                            aria_label: t("Next image"),
                            title: t("Next image"),
                            class: "absolute right-2.5 top-1/2 -translate-y-1/2 w-10 h-10 rounded-full bg-black/55 hover:bg-black/80 border border-white/15 text-white text-2xl flex items-center justify-center transition-colors",
                            onclick: move |event: MouseEvent| {
                                event.stop_propagation();
                                zoomed.set(false);
                                move_ib_lightbox(1);
                            },
                            "›"
                        }
                    }
                }
                // Calliope-style bottom metadata + actions bar
                div { class: "px-3 py-2 bg-[#16171b] border-t border-white/10 flex flex-wrap items-center justify-between gap-2 text-xs text-white/75",
                    div { class: "flex items-center gap-2 min-w-0",
                        span { class: "font-mono text-[11px] text-white/70 flex-shrink-0", "{meta_label}" }
                        span { class: "truncate max-w-[180px] sm:max-w-[260px] text-white/90 text-[11px]", title: "{strip_ib_spoiler_filename(&current.media.filename)}",
                            "{strip_ib_spoiler_filename(&current.media.filename)}"
                        }
                        if len > 1 {
                            span { class: "px-2 py-0.5 rounded-full bg-white/10 text-white/80 font-mono text-[10px] flex-shrink-0",
                                "{idx + 1} / {len}"
                            }
                        }
                    }
                    div { class: "flex items-center gap-1.5 flex-wrap",
                        label {
                            class: "inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-white/5 hover:bg-white/10 border border-white/10 text-[11px] text-white/75 cursor-pointer select-none",
                            title: t("Open images directly in lightbox on first click"),
                            input {
                                r#type: "checkbox",
                                class: "accent-accent",
                                checked: direct_mode,
                                onchange: move |e| {
                                    set_ib_media_open_mode(if e.checked() {
                                        IbMediaOpenMode::DirectLightbox
                                    } else {
                                        IbMediaOpenMode::InlineFirst
                                    });
                                },
                            }
                            span { {t("Direct lightbox")} }
                        }
                        if let Some(MediaV2DownloadStatus::Ready(bytes)) = status.clone() {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 border border-white/10 text-white text-[11px] font-medium transition-colors",
                                onclick: move |_| {
                                    let _ = trigger_binary_download(
                                        &media_for_dl.filename,
                                        &media_for_dl.mime,
                                        &bytes,
                                    );
                                },
                                Ld { icon: LdDownload, size: 12 }
                                span { {t("Save")} }
                            }
                        }
                        if let Some(path) = link_for_copy {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 border border-white/10 text-white text-[11px] font-medium transition-colors",
                                title: t("Copy link to this discussion"),
                                onclick: move |_| {
                                    let url = crate::util::freenet_open_url(&path);
                                    crate::util::copy_to_clipboard(&url);
                                    crate::components::app::toasts::show(t("Discussion link copied."));
                                },
                                Ld { icon: LdLink, size: 12 }
                                span { {t("Copy thread link")} }
                            }
                        }
                        if let Some(ref cid_existing) = existing_standalone_cid {
                            {
                                let is_canonical = cid_existing == &canonical_cid_expected;
                                let (ctx_title, ctx_route, ctx_label) = if !is_canonical || share_is_unlisted {
                                    (String::new(), None, None)
                                } else if let Some(ref rec) = existing_standalone {
                                    (
                                        rec.title.clone(),
                                        rec.source_route.clone().or_else(|| link_for_share.clone()),
                                        rec.source_label.clone().or_else(|| share_source_label.clone()),
                                    )
                                } else {
                                    (
                                        share_default_title.clone().unwrap_or_default(),
                                        link_for_share.clone(),
                                        share_source_label.clone(),
                                    )
                                };
                                let open_href = crate::util::media_share::standalone_page_local_url_with_context(
                                    cid_existing,
                                    &ctx_title,
                                    ctx_route.as_deref(),
                                    ctx_label.as_deref(),
                                );
                                let share_url_copy = crate::util::media_share::standalone_page_share_url_with_context(
                                    cid_existing,
                                    &ctx_title,
                                    ctx_route.as_deref(),
                                    ctx_label.as_deref(),
                                );
                                rsx! {
                                    a {
                                        href: "{open_href}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-accent/85 hover:bg-accent border border-accent text-white text-[11px] font-medium transition-colors",
                                        title: t("Open standalone Freenet page"),
                                        Ld { icon: LdExternalLink, size: 12 }
                                        span { {t("Open page")} }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 border border-white/10 text-white text-[11px] font-medium transition-colors",
                                        title: t("Copy standalone page link"),
                                        onclick: move |_| {
                                            crate::util::copy_to_clipboard(&share_url_copy);
                                            crate::components::app::toasts::show(t("Standalone page link copied."));
                                        },
                                        Ld { icon: LdCopy, size: 12 }
                                        span { {t("Copy page link")} }
                                    }
                                }
                            }
                        } else {
                            {
                                let ready_for_share = match status.clone() {
                                    Some(MediaV2DownloadStatus::Ready(b)) => Some(b),
                                    _ => None,
                                };
                                let m_share = media_for_share.clone();
                                let l_share = link_for_share.clone();
                                let lbl_share = share_source_label.clone();
                                let ttl_share = share_default_title.clone();
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 border border-white/10 text-white text-[11px] font-medium transition-colors",
                                        title: t("Publish as a standalone shareable Freenet page"),
                                        onclick: move |_| {
                                            let req = build_ib_standalone_share_request(
                                                &m_share,
                                                ready_for_share.clone(),
                                                l_share.clone(),
                                                share_is_unlisted,
                                                lbl_share.clone(),
                                                ttl_share.clone(),
                                            );
                                            crate::util::media_share::open_standalone_share_modal(req);
                                        },
                                        Ld { icon: LdGlobe, size: 12 }
                                        span { {t("Share page")} }
                                    }
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            aria_label: t("Close"),
                            title: t("Close"),
                            class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-white/10 hover:bg-white/20 border border-white/10 text-white text-[11px] font-medium transition-colors",
                            onclick: move |_| close(),
                            Ld { icon: LdX, size: 12 }
                            span { {t("Close")} }
                        }
                    }
                }
            }
        }
    }
}

/// Reusable tripcode secret input with show/hide eye toggle, progressive optional
/// nickname field (shown once a secret is entered), and live `!xxxxxxxx` preview.
#[component]
fn IbTripcodeInput(
    mut secret: Signal<String>,
    mut nick: Signal<String>,
    #[props(default = false)] panel_bg: bool,
) -> Element {
    let mut show_secret = use_signal(|| false);
    let secret_val = secret.read().clone();
    let nick_val = nick.read().clone();
    let has_secret = !secret_val.trim().is_empty();
    let preview = build_tripcode_field(&secret_val, &nick_val);
    let input_bg = if panel_bg { "bg-panel" } else { "bg-surface" };

    rsx! {
        div { class: "flex flex-wrap items-center gap-2",
            div { class: "relative w-full sm:w-56",
                input {
                    r#type: if *show_secret.read() { "text" } else { "password" },
                    class: "w-full h-8 pl-2.5 pr-8 rounded-lg {input_bg} border border-border text-xs text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                    placeholder: t("Optional tripcode secret…"),
                    value: "{secret_val}",
                    oninput: move |e| secret.set(e.value()),
                }
                button {
                    r#type: "button",
                    class: "absolute right-1 top-1/2 -translate-y-1/2 h-6 w-6 inline-flex items-center justify-center rounded text-text-muted hover:text-text hover:bg-surface-hover transition-colors",
                    title: if *show_secret.read() { t("Hide tripcode secret") } else { t("Show tripcode secret") },
                    aria_label: if *show_secret.read() { t("Hide tripcode secret") } else { t("Show tripcode secret") },
                    onclick: move |_| {
                        let cur = *show_secret.peek();
                        show_secret.set(!cur);
                    },
                    if *show_secret.read() {
                        Ld { icon: LdEyeOff, size: 13 }
                    } else {
                        Ld { icon: LdEye, size: 13 }
                    }
                }
            }
            if has_secret {
                input {
                    r#type: "text",
                    maxlength: "15",
                    class: "w-full sm:w-40 h-8 px-2.5 rounded-lg {input_bg} border border-border text-xs text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                    placeholder: t("Optional name…"),
                    title: t("Optional nickname shown next to your tripcode (max 15 bytes)"),
                    value: "{nick_val}",
                    oninput: move |e| nick.set(e.value()),
                }
                if let Some(ref full_tc) = preview {
                    {
                        let (disp_nick, disp_code) = split_display_tripcode(full_tc);
                        let author_name = disp_nick.unwrap_or("Anonymous");
                        rsx! {
                            span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-surface border border-border/70 text-[11px]",
                                strong { class: "text-text", "{author_name}" }
                                span { class: "font-mono text-emerald-500", "{disp_code}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct PreparedIbMedia {
    filename: String,
    mime: String,
    width: u32,
    height: u32,
    nsfw: bool,
    thumb_webp: Option<Vec<u8>>,
    thumb_data_url: Option<String>,
    bytes: Vec<u8>,
    is_video: bool,
    duplicates: Vec<crate::util::media_dedup::MediaDuplicateHit>,
    reuse_existing: bool,
}

impl PreparedIbMedia {
    fn into_upload_input(self, nsfw: bool, spoiler: bool) -> IbMediaUploadInput {
        if self.reuse_existing {
            if let Some(mut mref) = self
                .duplicates
                .into_iter()
                .find_map(|h| h.reusable_media_v2)
            {
                mref.nsfw = nsfw;
                mref.filename = apply_ib_spoiler_filename(&mref.filename, spoiler);
                if mref.thumb_webp.is_none() && self.thumb_webp.is_some() {
                    mref.thumb_webp = self.thumb_webp;
                }
                if mref.width == 0 && self.width > 0 {
                    mref.width = self.width;
                    mref.height = self.height;
                }
                return IbMediaUploadInput::Reuse(mref);
            }
        }
        IbMediaUploadInput::Fresh {
            filename: apply_ib_spoiler_filename(&self.filename, spoiler),
            mime: self.mime,
            width: self.width,
            height: self.height,
            nsfw,
            thumb_webp: self.thumb_webp,
            bytes: self.bytes,
        }
    }
}

fn ib_owner_founding_for_board(board_inst: [u8; 32]) -> Option<[u8; 32]> {
    let bid_b58 = bs58::encode(board_inst).into_string();
    IB_PREFS
        .peek()
        .known_boards
        .get(&bid_b58)
        .map(|r| r.owner_founding)
        .or_else(|| IB_DIRECTORY.peek().entries.get(&board_inst).map(|e| e.owner_founding))
}

/// Validate image/video bytes, extract a compact WebP thumbnail + dimensions,
/// and scan locally known Forums & Imageboards by SHA-256 for duplicates / reuse.
async fn prepare_media_v2_bytes(
    fname: String,
    raw_mime: String,
    bytes: Vec<u8>,
    nsfw: bool,
    target_ib_owner: Option<[u8; 32]>,
) -> Result<PreparedIbMedia, String> {
    let lower = fname.to_ascii_lowercase();
    if raw_mime.eq_ignore_ascii_case("image/svg+xml") || lower.ends_with(".svg") {
        return Err(t("SVG files are excluded for security. Export as PNG or WebP first."));
    }
    if bytes.is_empty() {
        return Err(t("Cannot upload an empty media file."));
    }
    if bytes.len() as u64 > fora_media_v2_core::MAX_TOTAL_MEDIA_BYTES {
        return Err(t("Media file exceeds the 20 MiB maximum limit."));
    }
    let sha = crate::util::media_dedup::sha256_bytes(&bytes);
    let duplicates = crate::util::media_dedup::find_media_duplicates(sha, None, target_ib_owner);
    let has_reusable = duplicates.iter().any(|h| h.reusable_media_v2.is_some());

    if is_video_declared(&fname, &raw_mime) {
        let verified = detect_video_mime_from_bytes(&fname, &bytes).ok_or_else(|| {
            t("Unrecognized or corrupted video file. Supported inline videos: WebM, MP4, M4V, OGV, MOV.")
        })?;
        let (thumb_webp, vw, vh) = match generate_video_thumbnail_webp(&bytes, verified).await {
            Some((tbytes, w, h)) => (Some(tbytes), w, h),
            None => (None, 0, 0),
        };
        let thumb_data_url = thumb_webp
            .as_ref()
            .map(|b| format!("data:image/webp;base64,{}", BASE64.encode(b)));
        return Ok(PreparedIbMedia {
            filename: fname,
            mime: verified.to_string(),
            width: vw,
            height: vh,
            nsfw,
            thumb_webp,
            thumb_data_url,
            bytes,
            is_video: true,
            duplicates,
            reuse_existing: has_reusable,
        });
    }
    // Images: verify safe raster MIME (PNG, JPEG, WebP, GIF, AVIF)
    let safe_img_mime = match raw_mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "image/png" => Some("image/png"),
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        "image/avif" => Some("image/avif"),
        _ => {
            if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
                Some("image/png")
            } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
                Some("image/jpeg")
            } else if bytes.starts_with(b"GIF8") {
                Some("image/gif")
            } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
                Some("image/webp")
            } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" && &bytes[8..12] == b"avif" {
                Some("image/avif")
            } else {
                None
            }
        }
    }
    .ok_or_else(|| {
        t("Unsupported media type. Use PNG, JPEG, WebP, GIF, AVIF, WebM, MP4, M4V, OGV, or MOV.")
    })?;
    let (thumb_webp, iw, ih) = match generate_image_thumbnail_webp(&bytes, safe_img_mime).await {
        Some((tbytes, w, h)) => (Some(tbytes), w, h),
        None => (None, 0, 0),
    };
    let thumb_data_url = thumb_webp
        .as_ref()
        .map(|b| format!("data:image/webp;base64,{}", BASE64.encode(b)));
    Ok(PreparedIbMedia {
        filename: fname,
        mime: safe_img_mime.to_string(),
        width: iw,
        height: ih,
        nsfw,
        thumb_webp,
        thumb_data_url,
        bytes,
        is_video: false,
        duplicates,
        reuse_existing: has_reusable,
    })
}

/// Prepare a picked Dioxus `FileData` for Media v2 upload:
/// validates image/video bytes, extracts a compact WebP thumbnail + dimensions,
/// and scans locally known Forums & Imageboards by SHA-256 for duplicates / reuse.
async fn prepare_media_v2_upload(
    file: dioxus::html::FileData,
    nsfw: bool,
    target_ib_owner: Option<[u8; 32]>,
) -> Result<PreparedIbMedia, String> {
    let fname = file.name();
    let raw_mime = file.content_type().unwrap_or_default();
    let bytes = file
        .read_bytes()
        .await
        .map_err(|e| format!("Could not read file: {e}"))?
        .to_vec();
    prepare_media_v2_bytes(fname, raw_mime, bytes, nsfw, target_ib_owner).await
}

/// Live preview + duplicate notice + instant Freenet reuse toggle for staged Imageboard media.
#[component]
fn IbStagedMediaPreview(
    mut media: Signal<Option<PreparedIbMedia>>,
    #[props(default = false)] nsfw: bool,
    #[props(default = false)] spoiler: bool,
) -> Element {
    let Some(staged) = media.read().clone() else {
        return rsx! {};
    };
    let size_label = format_file_size(staged.bytes.len() as u64);
    let has_reusable = staged
        .duplicates
        .iter()
        .any(|h| h.reusable_media_v2.is_some());
    let dims = if staged.width > 0 && staged.height > 0 {
        format!(" · {}×{}", staged.width, staged.height)
    } else {
        String::new()
    };

    rsx! {
        div { class: "rounded-lg border border-border bg-surface/70 p-2 space-y-2 text-[11px]",
            div { class: "flex items-start gap-2.5",
                if let Some(ref url) = staged.thumb_data_url {
                    img {
                        src: "{url}",
                        alt: "{staged.filename}",
                        class: "max-w-[96px] max-h-[84px] w-auto h-auto object-contain rounded border border-border/60 bg-black/60 flex-shrink-0",
                    }
                }
                div { class: "flex-1 min-w-0 space-y-0.5",
                    div { class: "flex items-center justify-between gap-2",
                        span { class: "font-medium text-text truncate", title: "{staged.filename}", "{staged.filename}" }
                        button {
                            r#type: "button",
                            class: "px-1.5 py-0.5 rounded hover:bg-red-500/15 text-text-muted hover:text-red-400 flex-shrink-0",
                            title: t("Remove"),
                            aria_label: t("Remove"),
                            onclick: move |_| media.set(None),
                            "✕"
                        }
                    }
                    div { class: "flex items-center gap-1.5 flex-wrap text-text-muted",
                        span { "{size_label}{dims}" }
                        if nsfw {
                            span { class: "px-1.5 py-0.5 rounded-full bg-red-600/90 text-white text-[9px] font-semibold leading-none",
                                "NSFW"
                            }
                        }
                        if spoiler {
                            span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black text-[9px] font-bold uppercase leading-none",
                                {t("Spoiler")}
                            }
                        }
                    }
                    if staged.is_video && staged.thumb_data_url.is_none() {
                        p { class: "text-amber-500 leading-snug",
                            {t("Your browser could not decode a preview frame for this video codec (it can still be uploaded).")}
                        }
                    }
                }
            }
            if !staged.duplicates.is_empty() {
                div { class: "rounded-md border border-amber-500/40 bg-warning-bg px-2.5 py-1.5 space-y-1 text-warn-fg",
                    div { class: "font-semibold",
                        {t("This file was already posted in:")}
                    }
                    ul { class: "list-disc list-inside space-y-0.5",
                        for hit in staged.duplicates.iter() {
                            li { class: "truncate",
                                a {
                                    href: "{hit.hash_route}",
                                    class: "underline hover:opacity-80",
                                    "{hit.label}"
                                }
                                if hit.is_private {
                                    span { class: "ml-1.5 px-1 py-0.2 rounded bg-surface/80 border border-border text-[10px] text-text-muted",
                                        {t("Private")}
                                    }
                                }
                            }
                        }
                    }
                    if has_reusable {
                        label { class: "inline-flex items-center gap-1.5 pt-0.5 cursor-pointer select-none font-medium",
                            input {
                                r#type: "checkbox",
                                class: "accent-accent",
                                checked: staged.reuse_existing,
                                onchange: move |e| {
                                    let checked = e.checked();
                                    media.with_mut(|slot| {
                                        if let Some(s) = slot.as_mut() {
                                            s.reuse_existing = checked;
                                        }
                                    });
                                },
                            }
                            span { {t("Reuse existing file on Freenet (instant, no re-upload)")} }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IbMediaLayout {
    /// Natural-aspect thumbnail for Classic Board & Thread posts (floats left on desktop `sm:+`
    /// while collapsed so text wraps beside it like Calliope, and expands cleanly when clicked).
    Inline,
    /// Fixed square thumbnail (`76×76` mobile / `96×96` desktop) for Calliope-style Feed rows.
    FeedSquare,
    /// Full-width 4:3 cover tile for Catalog grid cards.
    CatalogTile,
}

/// Click-to-load Media v2 card (Calliope-style borderless thumbnail when collapsed,
/// auto-expanding inline image or HTML5 video player when clicked; respects Auto-Quarantine,
/// local hash blocks, author self-repair, and revokes `blob:` URLs on unmount).
#[component]
fn IbMediaCard(
    media: MediaRefV2,
    quarantined: bool,
    board_blocked: bool,
    compact: bool,
    #[props(default = false)] hide_preview: bool,
    #[props(default = IbMediaLayout::Inline)] layout: IbMediaLayout,
    #[props(default = false)] float_desktop: bool,
    #[props(default)] gallery: Vec<IbLightboxItem>,
    #[props(default)] link_path: Option<String>,
    #[props(default = false)] is_unlisted: bool,
    #[props(default)] source_label: Option<String>,
    #[props(default)] default_title: Option<String>,
    #[props(default = false)] unblur_nsfw: bool,
) -> Element {
    let mut revealed = use_signal(|| false);
    let mut autoplay_requested = use_signal(|| false);
    let mut blob_url = use_signal(|| None::<String>);
    let mut blob_for_inst = use_signal(|| None::<[u8; 32]>);
    let mut repairing = use_signal(|| false);

    let instance = media.instance;
    let sha = media.sha256;
    let mime = media.mime.clone();
    let filename = media.filename.clone();
    let is_vid = is_video_mime(&mime);
    let size_label = format_file_size(media.total_bytes);
    let locally_blocked = is_media_hash_locally_blocked(&sha);
    let blocked = board_blocked || locally_blocked;

    let mime_for_url = mime.clone();
    use_effect(move || {
        if !*revealed.read() || blocked || quarantined {
            return;
        }
        let st = MEDIA_V2_DOWNLOADS.read().get(&instance).cloned();
        if let Some(MediaV2DownloadStatus::Ready(bytes)) = st {
            if *blob_for_inst.peek() == Some(instance) && blob_url.peek().is_some() {
                return;
            }
            if let Some(url) = media_v2_object_url(&bytes, &mime_for_url) {
                #[cfg(target_arch = "wasm32")]
                if let Some(old) = blob_url.peek().as_ref() {
                    let _ = web_sys::Url::revoke_object_url(old);
                }
                blob_url.set(Some(url));
                blob_for_inst.set(Some(instance));
            }
        }
    });

    use_drop(move || {
        #[cfg(target_arch = "wasm32")]
        if let Ok(guard) = blob_url.try_peek() {
            if let Some(url) = guard.as_ref() {
                let _ = web_sys::Url::revoke_object_url(url);
            }
        }
    });

    if blocked {
        return rsx! {
            div { class: "px-2.5 py-1.5 rounded-lg border border-red-500/30 bg-red-500/10 text-[11px] text-red-400",
                {t("Media blocked by moderation or local report.")}
            }
        };
    }

    if quarantined {
        return rsx! {
            div { class: "px-2.5 py-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 text-[11px] text-amber-500",
                {t("Temporarily quarantined (unreviewed media batch) — hidden until Owner or Safety Mod reviews this epoch.")}
            }
        };
    }

    let status = MEDIA_V2_DOWNLOADS.read().get(&instance).cloned();
    let current_url = blob_url.read().clone();
    let is_revealed = *revealed.read();
    let media_for_load = media.clone();
    let media_for_load2 = media.clone();
    let media_for_lb = media.clone();
    let media_for_lb2 = media.clone();
    let media_for_lb_btn = media.clone();
    let media_for_retry = media.clone();
    let media_for_repair = media.clone();
    let media_for_dl = media.clone();
    let media_for_share = media.clone();
    let gallery_for_thumb = gallery.clone();
    let gallery_for_fallback = gallery.clone();
    let gallery_for_btn = gallery.clone();
    let link_for_thumb = link_path.clone();
    let link_for_fallback = link_path.clone();
    let link_for_btn = link_path.clone();
    let link_for_share = link_path.clone();
    let src_lbl_thumb = source_label.clone();
    let src_lbl_fallback = source_label.clone();
    let src_lbl_btn = source_label.clone();
    let src_lbl_share = source_label.clone();
    let ttl_thumb = default_title.clone();
    let ttl_fallback = default_title.clone();
    let ttl_btn = default_title.clone();
    let ttl_share = default_title.clone();
    let sha_hex = hex_sha256_32(&sha);
    let existing_standalone = crate::util::media_share::find_existing_share_by_sha256(
        &sha_hex,
        if is_unlisted {
            None
        } else {
            link_path.as_deref()
        },
    );
    let discovered_cid = if is_unlisted {
        None
    } else {
        crate::util::media_share::lookup_discovered_canonical_page(sha, media.nsfw)
    };
    let existing_standalone_cid = existing_standalone
        .as_ref()
        .map(|r| r.contract_id.clone())
        .or(discovered_cid);
    let canonical_cid_expected =
        crate::util::media_share::canonical_media_page_contract_id(sha, media.nsfw);
    let can_repair_as_author = get_local_media_upload_record(&instance).is_some();
    let short_sha = short_id_b58(&sha);
    let thumb_data_url: Option<String> = if hide_preview {
        None
    } else {
        media.thumb_webp.as_ref().and_then(|bytes| {
            if fora_media_v2_core::is_valid_webp_thumb(bytes) {
                Some(format!("data:image/webp;base64,{}", BASE64.encode(bytes)))
            } else {
                None
            }
        })
    };
    let is_spoiler = is_ib_spoiler_filename(&filename);
    let display_filename = strip_ib_spoiler_filename(&filename).to_string();
    let badge = if is_vid {
        video_format_badge(&display_filename, &mime)
    } else {
        "IMG"
    };
    let dims_suffix = if media.width > 0 && media.height > 0 {
        format!(" · {}×{}", media.width, media.height)
    } else {
        String::new()
    };
    let tooltip = format!("{display_filename} ({size_label}{dims_suffix})");
    let is_loading = is_revealed && matches!(status, Some(MediaV2DownloadStatus::Loading { .. }));
    let is_failed = matches!(
        status,
        Some(MediaV2DownloadStatus::Failed { .. } | MediaV2DownloadStatus::Retired)
    );
    let is_ready_shown = is_revealed && current_url.is_some();
    let hide_thumb_visually = is_spoiler || (media.nsfw && !unblur_nsfw);

    let outer_class = if !is_ready_shown && !is_failed && float_desktop {
        "sm:float-left sm:mr-3.5 sm:mb-1.5 mb-2 max-w-full"
    } else if layout == IbMediaLayout::FeedSquare {
        if !is_ready_shown && !is_failed {
            "flex-shrink-0"
        } else {
            "w-full"
        }
    } else if layout == IbMediaLayout::CatalogTile {
        "w-full"
    } else {
        "mb-2 max-w-full"
    };

    // In Catalog view (Option 1), clicking anywhere on the tile — including its
    // preview thumbnail — opens the thread directly instead of expanding media inline.
    if layout == IbMediaLayout::CatalogTile {
        return rsx! {
            div { class: "w-full space-y-1",
                if let Some(poster_url) = thumb_data_url {
                    div {
                        title: "{tooltip}",
                        class: "relative block w-full aspect-[4/3] rounded-lg overflow-hidden bg-black/80 border border-border/60",
                        img {
                            src: "{poster_url}",
                            alt: "{display_filename}",
                            class: if hide_thumb_visually {
                                "w-full h-full object-cover blur-xl opacity-35 block"
                            } else {
                                "w-full h-full object-cover group-hover:opacity-90 transition-opacity block"
                            },
                        }
                        if hide_thumb_visually {
                            div { class: "absolute inset-0 flex flex-wrap items-center justify-center gap-1 bg-black/40 px-2",
                                if media.nsfw {
                                    span { class: "px-2 py-0.5 rounded-full bg-red-600/90 text-white text-[10px] font-semibold shadow",
                                        "NSFW"
                                    }
                                }
                                if is_spoiler {
                                    span { class: "px-2 py-0.5 rounded-full bg-amber-500/90 text-black text-[10px] font-bold uppercase tracking-wide shadow",
                                        {t("Spoiler")}
                                    }
                                }
                            }
                        } else if is_vid {
                            div { class: "absolute inset-0 flex items-center justify-center bg-black/15 group-hover:bg-black/30 transition-colors",
                                div { class: "w-10 h-10 rounded-full bg-black/65 text-white flex items-center justify-center shadow-lg",
                                    Ld { icon: LdPlay, size: 17, class: "translate-x-0.5" }
                                }
                            }
                        }
                    }
                    div { class: "flex items-center justify-between gap-1 text-[10px] font-mono text-text-muted px-0.5",
                        div { class: "flex items-center gap-1 min-w-0",
                            span { class: "truncate", title: "{display_filename}", "{badge} · {size_label}" }
                            if media.nsfw && unblur_nsfw && !is_spoiler {
                                span { class: "px-1 py-0.2 rounded bg-red-500/20 text-red-400 font-sans text-[9px] font-semibold leading-none flex-shrink-0",
                                    "NSFW"
                                }
                            }
                        }
                        if media.width > 0 && media.height > 0 {
                            span { class: "flex-shrink-0 opacity-80", "{media.width}×{media.height}" }
                        }
                    }
                } else {
                    div {
                        title: "{tooltip}",
                        class: if hide_preview {
                            "w-full aspect-[4/3] rounded-lg border border-amber-500/40 bg-amber-500/5 group-hover:bg-amber-500/10 flex flex-col items-center justify-center gap-1 text-amber-500 transition-colors px-2 text-center"
                        } else {
                            "w-full aspect-[4/3] rounded-lg border border-border bg-surface group-hover:bg-surface-hover flex flex-col items-center justify-center gap-1 text-text-muted group-hover:text-text transition-colors"
                        },
                        if hide_preview {
                            Ld { icon: LdTriangleAlert, size: 16, class: "text-amber-500 flex-shrink-0" }
                            span { class: "text-[10px] font-semibold", {t("Preview hidden")} }
                        } else if is_vid {
                            Ld { icon: LdPlay, size: 16, class: "text-accent flex-shrink-0" }
                        } else {
                            Ld { icon: LdImage, size: 16, class: "text-accent flex-shrink-0" }
                        }
                        span { class: "font-mono text-[10px] truncate max-w-[140px]", "{badge} · {size_label}" }
                    }
                }
            }
        };
    }

    rsx! {
        div {
            class: "{outer_class}",
            onclick: move |evt| evt.stop_propagation(),
            // 1. Collapsed or downloading thumbnail (clean Calliope-style, zero wasted box!)
            if !is_ready_shown && !is_failed {
                if let Some(poster_url) = thumb_data_url {
                    div { class: "inline-flex flex-col items-start max-w-full gap-1",
                        button {
                            r#type: "button",
                            title: "{tooltip}",
                            aria_label: if media.nsfw {
                                t("Reveal NSFW media")
                            } else if is_spoiler {
                                t("Reveal spoiler")
                            } else if is_vid {
                                t("Load video")
                            } else {
                                t("Load image")
                            },
                            class: match layout {
                                IbMediaLayout::FeedSquare => "relative block w-[76px] h-[76px] sm:w-[96px] sm:h-[96px] rounded-lg overflow-hidden bg-black/80 border border-border/60 group cursor-pointer flex-shrink-0",
                                IbMediaLayout::CatalogTile => "relative block w-full aspect-[4/3] rounded-lg overflow-hidden bg-black/80 border border-border/60 group cursor-pointer",
                                IbMediaLayout::Inline => "relative inline-block rounded-lg overflow-hidden bg-black/80 border border-border/60 group cursor-pointer align-top max-w-full",
                            },
                            onclick: move |_| {
                                let direct_lb = !is_vid
                                    && IB_PREFS.peek().media_open_mode == IbMediaOpenMode::DirectLightbox;
                                if direct_lb {
                                    open_ib_lightbox(
                                        media_for_lb.clone(),
                                        link_for_thumb.clone(),
                                        is_unlisted,
                                        src_lbl_thumb.clone(),
                                        ttl_thumb.clone(),
                                        gallery_for_thumb.clone(),
                                    );
                                    return;
                                }
                                revealed.set(true);
                                autoplay_requested.set(true);
                                if !matches!(
                                    MEDIA_V2_DOWNLOADS.peek().get(&instance),
                                    Some(MediaV2DownloadStatus::Ready(_) | MediaV2DownloadStatus::Loading { .. })
                                ) {
                                    let mreq = media_for_load.clone();
                                    spawn(async move {
                                        if let Err(err) = download_media_v2(&mreq).await {
                                            crate::components::app::toasts::show_error(err);
                                        }
                                    });
                                }
                            },
                            img {
                                src: "{poster_url}",
                                alt: "{display_filename}",
                                class: match (layout, compact, hide_thumb_visually) {
                                    (IbMediaLayout::FeedSquare, _, true) | (IbMediaLayout::CatalogTile, _, true) => {
                                        "w-full h-full object-cover blur-xl opacity-35 block"
                                    }
                                    (IbMediaLayout::FeedSquare, _, false) | (IbMediaLayout::CatalogTile, _, false) => {
                                        "w-full h-full object-cover group-hover:opacity-90 transition-opacity block"
                                    }
                                    (IbMediaLayout::Inline, true, true) => {
                                        "max-w-[180px] sm:max-w-[210px] max-h-[160px] sm:max-h-[180px] w-auto h-auto object-contain blur-xl opacity-35 block"
                                    }
                                    (IbMediaLayout::Inline, true, false) => {
                                        "max-w-[180px] sm:max-w-[210px] max-h-[160px] sm:max-h-[180px] w-auto h-auto object-contain group-hover:opacity-90 transition-opacity block"
                                    }
                                    (IbMediaLayout::Inline, false, true) => {
                                        "max-w-[210px] sm:max-w-[240px] max-h-[180px] sm:max-h-[200px] w-auto h-auto object-contain blur-xl opacity-35 block"
                                    }
                                    (IbMediaLayout::Inline, false, false) => {
                                        "max-w-[210px] sm:max-w-[240px] max-h-[180px] sm:max-h-[200px] w-auto h-auto object-contain group-hover:opacity-90 transition-opacity block"
                                    }
                                },
                            }
                            if is_loading {
                                div { class: "absolute inset-0 flex flex-col items-center justify-center gap-1 bg-black/60 text-white text-[10px] font-medium px-1 text-center",
                                    span { class: "h-4 w-4 animate-spin rounded-full border-2 border-accent border-t-transparent" }
                                    if let Some(MediaV2DownloadStatus::Loading { done, total }) = status.clone() {
                                        span { "{done}/{total}" }
                                    }
                                }
                            } else if hide_thumb_visually {
                                div { class: "absolute inset-0 flex flex-wrap items-center justify-center gap-1 bg-black/40 px-2 text-center",
                                    if media.nsfw {
                                        span { class: "px-2 py-0.5 rounded-full bg-red-600/90 text-white text-[10px] font-semibold shadow",
                                            "NSFW"
                                        }
                                    }
                                    if is_spoiler {
                                        span { class: "px-2 py-0.5 rounded-full bg-amber-500/90 text-black text-[10px] font-bold uppercase tracking-wide shadow",
                                            {t("Spoiler")}
                                        }
                                    }
                                }
                            } else if is_vid {
                                div { class: "absolute inset-0 flex items-center justify-center bg-black/15 group-hover:bg-black/30 transition-colors",
                                    div {
                                        class: if layout == IbMediaLayout::FeedSquare {
                                            "w-8 h-8 rounded-full bg-black/65 text-white flex items-center justify-center shadow-lg"
                                        } else {
                                            "w-10 h-10 rounded-full bg-black/65 text-white flex items-center justify-center shadow-lg"
                                        },
                                        Ld { icon: LdPlay, size: if layout == IbMediaLayout::FeedSquare { 14 } else { 17 }, class: "translate-x-0.5" }
                                    }
                                }
                            }
                        }
                        // Media type & size caption underneath the thumbnail (never covering the image)
                        if !is_loading {
                            div {
                                class: if layout == IbMediaLayout::FeedSquare {
                                    "w-[76px] sm:w-[96px] text-center font-mono text-[9px] text-text-muted truncate leading-tight"
                                } else {
                                    "flex items-center gap-1 font-mono text-[10px] text-text-muted leading-tight max-w-[240px]"
                                },
                                title: "{tooltip}",
                                span { class: "truncate",
                                    {if layout == IbMediaLayout::FeedSquare {
                                        format!("{badge} · {size_label}")
                                    } else {
                                        format!("{badge} · {size_label}{dims_suffix}")
                                    }}
                                }
                                if layout != IbMediaLayout::FeedSquare && media.nsfw && unblur_nsfw && !is_spoiler {
                                    span { class: "px-1 py-0.2 rounded bg-red-500/20 text-red-400 font-sans text-[9px] font-semibold leading-none flex-shrink-0",
                                        "NSFW"
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // Fallback when media has no inline WebP thumbnail (or preview is hidden on a contested board)
                    button {
                        r#type: "button",
                        title: if hide_preview { t("Contested board — click to load media") } else { tooltip.clone() },
                        class: match (layout, hide_preview) {
                            (IbMediaLayout::FeedSquare, true) => "w-[76px] h-[76px] sm:w-[96px] sm:h-[96px] rounded-lg border border-amber-500/40 bg-amber-500/5 hover:bg-amber-500/10 flex flex-col items-center justify-center gap-1 text-amber-500 transition-colors cursor-pointer flex-shrink-0 px-1 text-center",
                            (IbMediaLayout::FeedSquare, false) => "w-[76px] h-[76px] sm:w-[96px] sm:h-[96px] rounded-lg border border-border bg-surface hover:bg-surface-hover flex flex-col items-center justify-center gap-1 text-text-muted hover:text-text transition-colors cursor-pointer flex-shrink-0",
                            (IbMediaLayout::CatalogTile, true) => "w-full aspect-[4/3] rounded-lg border border-amber-500/40 bg-amber-500/5 hover:bg-amber-500/10 flex flex-col items-center justify-center gap-1 text-amber-500 transition-colors cursor-pointer px-2 text-center",
                            (IbMediaLayout::CatalogTile, false) => "w-full aspect-[4/3] rounded-lg border border-border bg-surface hover:bg-surface-hover flex flex-col items-center justify-center gap-1 text-text-muted hover:text-text transition-colors cursor-pointer",
                            (IbMediaLayout::Inline, true) => "inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-amber-500/40 bg-amber-500/5 hover:bg-amber-500/10 text-xs text-amber-500 transition-colors cursor-pointer max-w-full",
                            (IbMediaLayout::Inline, false) => "inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-text transition-colors cursor-pointer max-w-full",
                        },
                        onclick: move |_| {
                            let direct_lb = !is_vid
                                && !hide_preview
                                && IB_PREFS.peek().media_open_mode == IbMediaOpenMode::DirectLightbox;
                            if direct_lb {
                                open_ib_lightbox(
                                    media_for_lb2.clone(),
                                    link_for_fallback.clone(),
                                    is_unlisted,
                                    src_lbl_fallback.clone(),
                                    ttl_fallback.clone(),
                                    gallery_for_fallback.clone(),
                                );
                                return;
                            }
                            revealed.set(true);
                            autoplay_requested.set(true);
                            if !matches!(
                                MEDIA_V2_DOWNLOADS.peek().get(&instance),
                                Some(MediaV2DownloadStatus::Ready(_) | MediaV2DownloadStatus::Loading { .. })
                            ) {
                                let mreq = media_for_load2.clone();
                                spawn(async move {
                                    if let Err(err) = download_media_v2(&mreq).await {
                                        crate::components::app::toasts::show_error(err);
                                    }
                                });
                            }
                        },
                        if is_loading {
                            span { class: "h-4 w-4 animate-spin rounded-full border-2 border-accent border-t-transparent" }
                        } else if hide_preview {
                            Ld { icon: LdTriangleAlert, size: 15, class: "text-amber-500 flex-shrink-0" }
                        } else if is_vid {
                            Ld { icon: LdPlay, size: 16, class: "text-accent flex-shrink-0" }
                        } else {
                            Ld { icon: LdImage, size: 16, class: "text-accent flex-shrink-0" }
                        }
                        if hide_preview && !is_loading {
                            span { class: "text-[10px] font-semibold truncate max-w-[140px]", {t("Preview hidden")} }
                        }
                        if !is_loading && (media.nsfw || is_spoiler) {
                            div { class: "inline-flex items-center gap-1 flex-wrap justify-center",
                                if media.nsfw {
                                    span { class: "px-1.5 py-0.5 rounded-full bg-red-600/90 text-white text-[9px] font-semibold leading-none",
                                        "NSFW"
                                    }
                                }
                                if is_spoiler {
                                    span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black text-[9px] font-bold uppercase leading-none",
                                        {t("Spoiler")}
                                    }
                                }
                            }
                        }
                        span { class: "font-mono text-[10px] truncate max-w-[140px]", "{badge} · {size_label}" }
                    }
                }
            }

            // 2. Retired or Failed download state (with Retry + Author Self-Repair)
            if let Some(MediaV2DownloadStatus::Retired) = status.clone() {
                div { class: "px-2.5 py-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 text-[11px] text-amber-500",
                    {t("This media was physically retired by moderation.")}
                }
            } else if let Some(MediaV2DownloadStatus::Failed { message, not_found }) = status.clone() {
                div { class: "px-2.5 py-2 rounded-lg bg-red-500/10 border border-red-500/30 space-y-1.5 text-[11px] max-w-md",
                    p { class: "text-red-400 font-medium break-words",
                        {if not_found {
                            t("Media not found on Freenet peers (incomplete upload or peers offline).")
                        } else {
                            message
                        }}
                    }
                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                        span { class: "font-mono text-[10px] text-text-muted", "SHA-256 {short_sha}" }
                        div { class: "flex items-center gap-1.5 flex-wrap",
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text font-medium",
                                onclick: move |_| {
                                    revealed.set(true);
                                    let mreq = media_for_retry.clone();
                                    spawn(async move {
                                        if let Err(err) = download_media_v2(&mreq).await {
                                            crate::components::app::toasts::show_error(err);
                                        }
                                    });
                                },
                                Ld { icon: LdRefreshCw, size: 11 }
                                span { {t("Retry")} }
                            }
                            if can_repair_as_author {
                                label {
                                    class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-accent hover:bg-accent-hover text-white font-medium cursor-pointer",
                                    title: t("Re-select the exact original file to re-upload missing chunks to Freenet"),
                                    Ld { icon: LdRefreshCw, size: 11 }
                                    span {
                                        {if *repairing.read() {
                                            t("Repairing…")
                                        } else {
                                            t("Repair from original file")
                                        }}
                                    }
                                    input {
                                        r#type: "file",
                                        class: "hidden",
                                        disabled: *repairing.read(),
                                        onchange: move |evt| {
                                            let Some(file) = evt.files().into_iter().next() else { return; };
                                            let mref = media_for_repair.clone();
                                            repairing.set(true);
                                            spawn(async move {
                                                match file.read_bytes().await {
                                                    Ok(raw) => {
                                                        match repair_ib_media_from_file(&mref, raw.to_vec()).await {
                                                            Ok(()) => {
                                                                revealed.set(true);
                                                                crate::components::app::toasts::show(t("Media repaired and re-uploaded to Freenet."));
                                                            }
                                                            Err(err) => crate::components::app::toasts::show_error(err),
                                                        }
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(format!("Could not read file: {err}")),
                                                }
                                                repairing.set(false);
                                            });
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. Expanded player / full-size image (with compact footer bar underneath)
            if is_ready_shown {
                if let Some(url) = current_url {
                    div { class: "rounded-lg border border-border/70 bg-black/85 overflow-hidden inline-flex flex-col max-w-full",
                        if is_vid {
                            {
                                let dom_id = format!(
                                    "fora-vid-ib-{}",
                                    bs58::encode(&instance[..8]).into_string()
                                );
                                let dom_id_mount = dom_id.clone();
                                let should_autoplay = *autoplay_requested.read();
                                rsx! {
                                    video {
                                        id: "{dom_id}",
                                        controls: true,
                                        playsinline: true,
                                        autoplay: should_autoplay,
                                        preload: "auto",
                                        class: if compact {
                                            "max-h-[340px] max-w-full bg-black block"
                                        } else {
                                            "max-h-[540px] max-w-full bg-black block"
                                        },
                                        src: "{url}",
                                        onmounted: move |_| {
                                            if *autoplay_requested.peek() {
                                                autoplay_video_by_id(&dom_id_mount);
                                            }
                                        },
                                    }
                                }
                            }
                        } else {
                            img {
                                src: "{url}",
                                alt: "{display_filename}",
                                class: if compact {
                                    "max-h-[65vh] max-w-full object-contain block cursor-zoom-out"
                                } else {
                                    "max-h-[75vh] max-w-full object-contain block cursor-zoom-out"
                                },
                                title: t("Click to shrink back to thumbnail"),
                                onclick: move |_| {
                                    revealed.set(false);
                                    autoplay_requested.set(false);
                                },
                            }
                        }
                        div { class: "px-2 py-1 bg-panel/95 border-t border-border/50 flex items-center justify-between gap-2 text-[11px]",
                            div { class: "flex items-center gap-1.5 min-w-0 text-text-muted",
                                if is_vid {
                                    Ld { icon: LdFilm, size: 12, class: "text-accent flex-shrink-0" }
                                } else {
                                    Ld { icon: LdImage, size: 12, class: "text-accent flex-shrink-0" }
                                }
                                span { class: "truncate max-w-[160px] text-text", title: "{display_filename}", "{display_filename}" }
                                span { class: "flex-shrink-0", "{size_label}" }
                                if media.nsfw {
                                    span { class: "px-1.5 py-0.5 rounded-full bg-red-600/85 text-white text-[9px] font-semibold leading-none flex-shrink-0",
                                        "NSFW"
                                    }
                                }
                                if is_spoiler {
                                    span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black text-[9px] font-bold uppercase leading-none flex-shrink-0",
                                        {t("Spoiler")}
                                    }
                                }
                            }
                            div { class: "flex items-center gap-1 flex-shrink-0",
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text",
                                    title: t("Shrink back to thumbnail"),
                                    aria_label: t("Shrink"),
                                    onclick: move |_| {
                                        revealed.set(false);
                                        autoplay_requested.set(false);
                                    },
                                    Ld { icon: LdMinimize2, size: 11 }
                                    span { class: "hidden sm:inline", {t("Shrink")} }
                                }
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text",
                                    title: t("Open full-screen lightbox"),
                                    aria_label: t("Open full-screen lightbox"),
                                    onclick: move |_| {
                                        open_ib_lightbox(
                                            media_for_lb_btn.clone(),
                                            link_for_btn.clone(),
                                            is_unlisted,
                                            src_lbl_btn.clone(),
                                            ttl_btn.clone(),
                                            gallery_for_btn.clone(),
                                        );
                                    },
                                    Ld { icon: LdMaximize2, size: 11 }
                                    span { class: "hidden sm:inline", {t("Expand")} }
                                }
                                if let Some(ref cid_existing) = existing_standalone_cid {
                                    {
                                        let is_canonical = cid_existing == &canonical_cid_expected;
                                        let (ctx_title, ctx_route, ctx_label) = if !is_canonical || is_unlisted {
                                            (String::new(), None, None)
                                        } else if let Some(ref rec) = existing_standalone {
                                            (
                                                rec.title.clone(),
                                                rec.source_route.clone().or_else(|| link_for_share.clone()),
                                                rec.source_label.clone().or_else(|| src_lbl_share.clone()),
                                            )
                                        } else {
                                            (
                                                ttl_share.clone().unwrap_or_default(),
                                                link_for_share.clone(),
                                                src_lbl_share.clone(),
                                            )
                                        };
                                        let open_href = crate::util::media_share::standalone_page_local_url_with_context(
                                            cid_existing,
                                            &ctx_title,
                                            ctx_route.as_deref(),
                                            ctx_label.as_deref(),
                                        );
                                        let share_url_copy = crate::util::media_share::standalone_page_share_url_with_context(
                                            cid_existing,
                                            &ctx_title,
                                            ctx_route.as_deref(),
                                            ctx_label.as_deref(),
                                        );
                                        rsx! {
                                            a {
                                                href: "{open_href}",
                                                target: "_blank",
                                                rel: "noopener noreferrer",
                                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-accent/15 hover:bg-accent/25 border border-accent/40 text-accent",
                                                title: t("Open standalone Freenet page"),
                                                aria_label: t("Open standalone Freenet page"),
                                                Ld { icon: LdExternalLink, size: 11 }
                                                span { class: "hidden sm:inline", {t("Open page")} }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text",
                                                title: t("Copy standalone page link"),
                                                aria_label: t("Copy standalone page link"),
                                                onclick: move |_| {
                                                    crate::util::copy_to_clipboard(&share_url_copy);
                                                    crate::components::app::toasts::show(t("Standalone page link copied."));
                                                },
                                                Ld { icon: LdCopy, size: 11 }
                                            }
                                        }
                                    }
                                } else {
                                    {
                                        let ready_bytes = match status.clone() {
                                            Some(MediaV2DownloadStatus::Ready(b)) => Some(b),
                                            _ => None,
                                        };
                                        let m_share = media_for_share.clone();
                                        let l_share = link_for_share.clone();
                                        let lbl_share = src_lbl_share.clone();
                                        let t_share = ttl_share.clone();
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text",
                                                title: t("Publish as a standalone shareable Freenet page"),
                                                aria_label: t("Share standalone page"),
                                                onclick: move |_| {
                                                    let req = build_ib_standalone_share_request(
                                                        &m_share,
                                                        ready_bytes.clone(),
                                                        l_share.clone(),
                                                        is_unlisted,
                                                        lbl_share.clone(),
                                                        t_share.clone(),
                                                    );
                                                    crate::util::media_share::open_standalone_share_modal(req);
                                                },
                                                Ld { icon: LdGlobe, size: 11 }
                                                span { class: "hidden sm:inline", {t("Share page")} }
                                            }
                                        }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text",
                                    onclick: move |_| {
                                        revealed.set(false);
                                        autoplay_requested.set(false);
                                    },
                                    Ld { icon: LdEyeOff, size: 11 }
                                    span { {t("Hide")} }
                                }
                                if let Some(MediaV2DownloadStatus::Ready(bytes)) = status.clone() {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 px-2 py-0.5 rounded bg-accent hover:bg-accent-hover text-white",
                                        onclick: move |_| {
                                            let _ = trigger_binary_download(&media_for_dl.filename, &media_for_dl.mime, &bytes);
                                        },
                                        Ld { icon: LdDownload, size: 11 }
                                        span { {t("Save file")} }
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

/// Context for resolving `>>N` citations inside an imageboard post body
/// (annotating `(OP)`, marking mod-removed targets as `(Removed)`, and preserving
/// legacy small sequential `>>1`, `>>2` quotes on pre-v933 threads).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct IbQuoteContext {
    op_post_no: Option<u64>,
    present_post_nos: Option<BTreeSet<u64>>,
    removed_post_nos: BTreeSet<u64>,
    legacy_index_to_no: Vec<u64>,
    my_post_nos: BTreeSet<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IbQuoteTarget {
    Live { post_no: u64, is_op: bool, is_you: bool },
    Removed,
    Unresolved(u64),
}

impl IbQuoteContext {
    fn resolve_quote(&self, raw: u64) -> IbQuoteTarget {
        if raw >= 1 && raw < STABLE_POST_NO_MIN {
            if let Some(mapped) = self.legacy_index_to_no.get((raw - 1) as usize).copied() {
                return IbQuoteTarget::Live {
                    post_no: mapped,
                    is_op: self.op_post_no == Some(mapped),
                    is_you: self.my_post_nos.contains(&mapped),
                };
            }
            if raw == 1 {
                if let Some(op_no) = self.op_post_no {
                    return IbQuoteTarget::Live {
                        post_no: op_no,
                        is_op: true,
                        is_you: self.my_post_nos.contains(&op_no),
                    };
                }
            }
            return if self.present_post_nos.is_some() {
                IbQuoteTarget::Removed
            } else {
                IbQuoteTarget::Unresolved(raw)
            };
        }
        if self.removed_post_nos.contains(&raw) {
            return IbQuoteTarget::Removed;
        }
        if let Some(ref present) = self.present_post_nos {
            if present.contains(&raw) {
                IbQuoteTarget::Live {
                    post_no: raw,
                    is_op: self.op_post_no == Some(raw),
                    is_you: self.my_post_nos.contains(&raw),
                }
            } else {
                IbQuoteTarget::Removed
            }
        } else if self.op_post_no == Some(raw) || self.my_post_nos.contains(&raw) {
            IbQuoteTarget::Live {
                post_no: raw,
                is_op: self.op_post_no == Some(raw),
                is_you: self.my_post_nos.contains(&raw),
            }
        } else {
            IbQuoteTarget::Unresolved(raw)
        }
    }

    fn quotes_you(&self, body: &str) -> bool {
        if self.my_post_nos.is_empty() {
            return false;
        }
        extract_quote_numbers(body).into_iter().any(|q| {
            matches!(
                self.resolve_quote(q),
                IbQuoteTarget::Live { is_you: true, .. }
            )
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum IbLineSegment {
    Plain(String),
    Spoiler(String),
}

/// Split a single imageboard line into plain and spoiler (`||...||` or
/// case-insensitive `[spoiler]...[/spoiler]`) segments.
fn parse_ib_line_segments(line: &str) -> Vec<IbLineSegment> {
    let mut out = Vec::new();
    let mut cursor = line;
    while !cursor.is_empty() {
        let lower = cursor.to_ascii_lowercase();
        let next_pipe = cursor.find("||");
        let next_bb = lower.find("[spoiler]");
        let chosen = match (next_pipe, next_bb) {
            (Some(p), Some(b)) => Some(if p <= b { (p, false) } else { (b, true) }),
            (Some(p), None) => Some((p, false)),
            (None, Some(b)) => Some((b, true)),
            (None, None) => None,
        };
        let Some((open, is_bb)) = chosen else {
            out.push(IbLineSegment::Plain(cursor.to_string()));
            break;
        };
        if open > 0 {
            out.push(IbLineSegment::Plain(cursor[..open].to_string()));
        }
        if is_bb {
            let open_len = "[spoiler]".len();
            let close_len = "[/spoiler]".len();
            let after_open = &cursor[open + open_len..];
            let after_lower = &lower[open + open_len..];
            if let Some(close) = after_lower.find("[/spoiler]") {
                let inner = &after_open[..close];
                if !inner.trim().is_empty() {
                    out.push(IbLineSegment::Spoiler(inner.to_string()));
                } else {
                    out.push(IbLineSegment::Plain(
                        cursor[open..open + open_len + close + close_len].to_string(),
                    ));
                }
                cursor = &after_open[close + close_len..];
            } else {
                out.push(IbLineSegment::Plain(cursor[open..open + open_len].to_string()));
                cursor = after_open;
            }
        } else {
            let after_open = &cursor[open + 2..];
            if let Some(close) = after_open.find("||") {
                let inner = &after_open[..close];
                if !inner.trim().is_empty() {
                    out.push(IbLineSegment::Spoiler(inner.to_string()));
                } else {
                    out.push(IbLineSegment::Plain("||||".to_string()));
                }
                cursor = &after_open[close + 2..];
            } else {
                out.push(IbLineSegment::Plain("||".to_string()));
                cursor = after_open;
            }
        }
    }
    out
}

/// Render an imageboard post body with `>greentext` lines, clickable `>>N`
/// citations (with `(OP)` / `(You)` tags), and click/tap-toggleable spoilers
/// (`||...||` and `[spoiler]...[/spoiler]`).
#[component]
fn IbPostBody(
    text: String,
    on_hover_quote: Option<EventHandler<Option<u64>>>,
    on_click_quote: Option<EventHandler<u64>>,
    #[props(default)] quote_ctx: Option<IbQuoteContext>,
) -> Element {
    let mut revealed_flagged = use_signal(|| false);
    let (post_nsfw, post_spoiler, inner_text) = unwrap_ib_post_body_flags(&text);
    let has_post_cover = post_nsfw || post_spoiler;
    let is_revealed = *revealed_flagged.read();

    if has_post_cover && !is_revealed {
        return rsx! {
            button {
                r#type: "button",
                class: if post_nsfw {
                    "inline-flex flex-wrap items-center gap-2 px-3 py-2 rounded-lg border border-red-500/35 bg-red-500/[0.07] hover:bg-red-500/[0.12] text-left transition-colors cursor-pointer"
                } else {
                    "inline-flex flex-wrap items-center gap-2 px-3 py-2 rounded-lg border border-amber-500/35 bg-amber-500/[0.07] hover:bg-amber-500/[0.12] text-left transition-colors cursor-pointer"
                },
                onclick: move |evt| {
                    evt.stop_propagation();
                    revealed_flagged.set(true);
                },
                if post_nsfw {
                    span { class: "px-1.5 py-0.5 rounded-full bg-red-600/90 text-white text-[10px] font-semibold leading-none",
                        "NSFW"
                    }
                }
                if post_spoiler {
                    span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black text-[10px] font-bold uppercase tracking-wide leading-none",
                        {t("Spoiler")}
                    }
                }
                span { class: "text-xs text-text-muted font-medium",
                    {t("Click to reveal")}
                }
            }
        };
    }

    let lines: Vec<String> = inner_text.lines().map(|l| l.to_string()).collect();
    rsx! {
        div { class: "text-xs sm:text-sm text-text leading-relaxed space-y-0.5 break-words whitespace-pre-wrap",
            if has_post_cover {
                div {
                    class: "flex items-center gap-1.5 pb-1 text-[10px]",
                    onclick: move |evt| evt.stop_propagation(),
                    if post_nsfw {
                        span { class: "px-1.5 py-0.5 rounded-full bg-red-600/85 text-white font-semibold leading-none",
                            "NSFW"
                        }
                    }
                    if post_spoiler {
                        span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black font-bold uppercase tracking-wide leading-none",
                            {t("Spoiler")}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "px-1.5 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text font-medium cursor-pointer",
                        onclick: move |_| revealed_flagged.set(false),
                        {t("Hide")}
                    }
                }
            }
            for (idx, line) in lines.into_iter().enumerate() {
                {
                    if line.trim().is_empty() {
                        rsx! {
                            div { key: "l-{idx}", class: "h-3", aria_hidden: "true" }
                        }
                    } else {
                    let is_green = line.starts_with('>') && !line.starts_with(">>");
                    let segments = parse_ib_line_segments(&line);
                    rsx! {
                        div {
                            key: "l-{idx}",
                            class: if is_green { "text-emerald-500" } else { "" },
                            for (sidx, seg) in segments.into_iter().enumerate() {
                                {
                                    match seg {
                                        IbLineSegment::Spoiler(secret) => rsx! {
                                            label {
                                                key: "sp-{sidx}",
                                                class: "fora-spoiler",
                                                title: t("Click to reveal spoiler"),
                                                onclick: move |evt| evt.stop_propagation(),
                                                input {
                                                    r#type: "checkbox",
                                                    class: "fora-spoiler-toggle",
                                                }
                                                span { class: "fora-spoiler-body", "{secret}" }
                                            }
                                        },
                                        IbLineSegment::Plain(chunk) => {
                                            let tokens: Vec<String> = chunk.split(' ').map(|s| s.to_string()).collect();
                                            rsx! {
                                                for (tidx, tok) in tokens.into_iter().enumerate() {
                                                    {
                                                        let sep = if tidx == 0 { "" } else { " " };
                                                        let parsed_quote = tok.strip_prefix(">>").and_then(|rest| {
                                                            let digits: String =
                                                                rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                                                            let num = digits.parse::<u64>().ok()?;
                                                            let suffix = rest[digits.len()..].to_string();
                                                            Some((num, digits, suffix))
                                                        });
                                                        if let Some((qnum, digits, suffix)) = parsed_quote {
                                                            let target = quote_ctx
                                                                .as_ref()
                                                                .map(|ctx| ctx.resolve_quote(qnum))
                                                                .unwrap_or(IbQuoteTarget::Unresolved(qnum));
                                                            match target {
                                                                IbQuoteTarget::Removed => {
                                                                    let removed_lbl = t("Removed");
                                                                    rsx! {
                                                                        span { key: "q-{sidx}-{tidx}",
                                                                            "{sep}"
                                                                            span {
                                                                                class: "font-mono text-text-muted/70 line-through",
                                                                                title: t("Removed post"),
                                                                                ">>{digits} ({removed_lbl})"
                                                                            }
                                                                            "{suffix}"
                                                                        }
                                                                    }
                                                                }
                                                                IbQuoteTarget::Live { post_no, is_op, is_you } => {
                                                                    let on_h = on_hover_quote;
                                                                    let on_c = on_click_quote;
                                                                    let label = match (is_op, is_you) {
                                                                        (true, true) => format!(">>{digits} (OP) ({})", t("You")),
                                                                        (false, true) => format!(">>{digits} ({})", t("You")),
                                                                        (true, false) => format!(">>{digits} (OP)"),
                                                                        (false, false) => format!(">>{digits}"),
                                                                    };
                                                                    let q_cls = if is_you {
                                                                        "font-mono text-amber-400 font-semibold underline underline-offset-2 hover:opacity-80"
                                                                    } else {
                                                                        "font-mono text-accent underline underline-offset-2 hover:opacity-80"
                                                                    };
                                                                    rsx! {
                                                                        span { key: "q-{sidx}-{tidx}",
                                                                            "{sep}"
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "{q_cls}",
                                                                                onmouseenter: move |_| {
                                                                                    if let Some(h) = on_h {
                                                                                        h.call(Some(post_no));
                                                                                    }
                                                                                },
                                                                                onmouseleave: move |_| {
                                                                                    if let Some(h) = on_h {
                                                                                        h.call(None);
                                                                                    }
                                                                                },
                                                                                onclick: move |_| {
                                                                                    if let Some(c) = on_c {
                                                                                        c.call(post_no);
                                                                                    }
                                                                                },
                                                                                "{label}"
                                                                            }
                                                                            "{suffix}"
                                                                        }
                                                                    }
                                                                }
                                                                IbQuoteTarget::Unresolved(raw_no) => {
                                                                    let on_h = on_hover_quote;
                                                                    let on_c = on_click_quote;
                                                                    rsx! {
                                                                        span { key: "q-{sidx}-{tidx}",
                                                                            "{sep}"
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "font-mono text-accent underline underline-offset-2 hover:opacity-80",
                                                                                onmouseenter: move |_| {
                                                                                    if let Some(h) = on_h {
                                                                                        h.call(Some(raw_no));
                                                                                    }
                                                                                },
                                                                                onmouseleave: move |_| {
                                                                                    if let Some(h) = on_h {
                                                                                        h.call(None);
                                                                                    }
                                                                                },
                                                                                onclick: move |_| {
                                                                                    if let Some(c) = on_c {
                                                                                        c.call(raw_no);
                                                                                    }
                                                                                },
                                                                                ">>{digits}"
                                                                            }
                                                                            "{suffix}"
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        } else {
                                                            rsx! {
                                                                span { key: "s-{sidx}-{tidx}", "{sep}{tok}" }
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
                    }
                    }
                }
            }
        }
    }
}

/// Extract all `>>N` quote numbers referenced inside `text`.
fn extract_quote_numbers(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    for tok in text.split_whitespace() {
        if let Some(rest) = tok.strip_prefix(">>") {
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u64>() {
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        }
    }
    out
}

/// Shared collapsible Board Info (`ⓘ`) state between the unified desktop Top Bar
/// (`board_list.rs`) and `ImageboardBoardView`.
pub static IB_BOARD_INFO_OPEN: GlobalSignal<bool> = Global::new(|| false);

/// One-shot actions dispatched from the unified desktop Top Bar (`board_list.rs`)
/// into the active `ImageboardBoardView`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IbHeaderCmd {
    ToggleNewThread,
    ToggleRules,
    ToggleSettings,
    TogglePresidio,
    OpenFork,
}

pub static IB_HEADER_CMD: GlobalSignal<Option<([u8; 32], IbHeaderCmd)>> = Global::new(|| None);

/// Live header metadata for the currently open `/ib/:board_id` board view so the
/// unified Top Bar (`board_list.rs`) can display desktop actions and mobile status
/// indicators without duplicating board state logic.
#[derive(Clone)]
pub(crate) struct ActiveIbBoardHeaderMeta {
    pub board_inst: [u8; 32],
    pub board_id_b58: String,
    pub short_id: String,
    pub has_rules: bool,
    pub raid_active: bool,
    pub is_listed: bool,
    pub is_fav: bool,
    pub is_saved: bool,
    pub is_owner: bool,
    pub can_presidio: bool,
    pub active_report_count: usize,
    pub active_mod_filter_count: usize,
    pub pow_eval: PowSignalEvaluation,
}

pub(crate) fn active_ib_board_header_meta(active_hash: &str) -> Option<ActiveIbBoardHeaderMeta> {
    let rest = active_hash.strip_prefix("/ib/")?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    let raw_inst = parse_32_b58(rest)?;
    let board_inst = resolve_current_board_instance(raw_inst);
    let board = IB_BOARDS.read().get(&board_inst).cloned()?;
    let cur_board_id = bs58::encode(board_inst).into_string();
    let prefs = IB_PREFS.read();
    let is_fav = prefs.favorites.contains(&cur_board_id) || prefs.favorites.contains(rest);
    let is_saved = prefs.saved_boards.contains(&cur_board_id) || prefs.saved_boards.contains(rest);
    let pow_engine = prefs.pow_signal_engine;
    let dismissed_reports = prefs.dismissed_reports.clone();
    drop(prefs);
    let rec_opt = resolve_board_record_reactive(board_inst);

    let presidio_role = resolve_presidio_role(board_inst, &board);
    let can_presidio = presidio_role.is_some();
    let is_owner = presidio_role == Some(true);
    let is_listed = {
        let dir = IB_DIRECTORY.read();
        dir.entries.contains_key(&board_inst)
            || rec_opt.as_ref().is_some_and(|rec| {
                dir.entries.values().any(|e| {
                    e.owner_founding == rec.owner_founding
                        && e.salt == rec.salt
                        && e.fork_of == rec.fork_of
                })
            })
    };
    let active_report_count = board
        .reports
        .values()
        .filter(|r| is_ib_report_active(&board, r, &dismissed_reports))
        .count();
    let scope_b58 = KeySetId::from_bytes(board_inst).to_base58();
    let active_mod_filter_count = MOD_OVERLAY_PREFS
        .read()
        .get(&scope_b58)
        .map(|p| p.subscribed_founders.len())
        .unwrap_or(0);
    let pow_eval = {
        let (snapshot, dir_targets) = read_ib_pow_signal_snapshot(pow_engine);
        let pow_tid = ib_pow_signal_target_id(board_inst);
        let median_deboost = median_deboost_for_target(&snapshot, &dir_targets, pow_tid);
        evaluate_signal(
            PowSignalScope::ImageboardsDirectory,
            &snapshot,
            pow_tid,
            0,
            median_deboost,
        )
    };

    Some(ActiveIbBoardHeaderMeta {
        board_inst,
        board_id_b58: cur_board_id,
        short_id: short_id_b58(&board_inst),
        has_rules: !board.config.rules.trim().is_empty(),
        raid_active: board.config.pow_epoch > 0,
        is_listed,
        is_fav,
        is_saved,
        is_owner,
        can_presidio,
        active_report_count,
        active_mod_filter_count,
        pow_eval,
    })
}

/// Shared open state for the Community PoW Signal explanation modal (`(i)` button on `/#/ib` and `/explore`).
pub static POW_SIGNAL_INFO_MODAL: GlobalSignal<bool> = Global::new(|| false);

/// Concise explanation modal for how the Community PoW Signal filter (`Contested` / `Deboosted`) works.
#[component]
pub fn PowSignalInfoModal() -> Element {
    if !*POW_SIGNAL_INFO_MODAL.read() {
        return rsx! {};
    }
    let btc_status = crate::components::app::freenet_bitcoin::btc_beacon_status();
    let ib_engine = IB_PREFS.read().pow_signal_engine;
    let forum_engine = crate::components::app::DIRECTORY_FILTER_PREFS
        .read()
        .pow_signal_engine;
    let (ib_anc, ib_tot) =
        crate::components::app::pow_signal_contract::btc_anchored_ballot_counts(
            PowSignalScope::ImageboardsDirectory,
            ib_engine,
        );
    let (fm_anc, fm_tot) =
        crate::components::app::pow_signal_contract::btc_anchored_ballot_counts(
            PowSignalScope::ForumsDirectory,
            forum_engine,
        );
    let total_anchored = ib_anc.saturating_add(fm_anc);
    let total_ballots = ib_tot.saturating_add(fm_tot);
    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60 backdrop-blur-sm",
            role: "dialog",
            aria_modal: "true",
            aria_label: t("How the Community PoW filter works"),
            onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = false,
            div {
                class: "w-full max-w-lg rounded-2xl border border-border bg-panel shadow-2xl overflow-hidden flex flex-col max-h-[85vh]",
                onclick: move |e| e.stop_propagation(),
                div { class: "flex items-center justify-between gap-2 px-4 py-3 border-b border-border",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdInfo, size: 16, class: "text-accent flex-shrink-0" }
                        h3 { class: "text-sm font-semibold text-text truncate",
                            {t("How the Community PoW filter works")}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface transition-colors cursor-pointer",
                        aria_label: t("Close"),
                        title: t("Close"),
                        onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = false,
                        Ld { icon: LdX, size: 16 }
                    }
                }
                div { class: "p-4 overflow-y-auto space-y-3 text-xs text-text-muted leading-relaxed",
                    p { class: "text-text",
                        {t("Fora has no central moderators. Community Proof-of-Work (PoW) signals let users collectively lower spam or illegal boards in public directories without ever deleting them.")}
                    }
                    ul { class: "space-y-2.5 list-disc pl-4",
                        li {
                            strong { class: "text-text", {t("Adaptive threshold:")} }
                            " "
                            {t("At least 6 work units (~3 clicks) are needed to contest a listing, scaling with network activity so a single click never hides a board.")}
                        }
                        li {
                            strong { class: "text-text", {t("Immediate protection (Contested):")} }
                            " "
                            {t("Once contested, the board stays visible with a Contested badge while media previews are hidden automatically until clicked.")}
                        }
                        li {
                            strong { class: "text-text", {t("When it moves to Deboosted:")} }
                            " "
                            {t("Overwhelming uncontested reports (256+ units / 4× threshold, 12+ votes, no real defense) collapse to Deboosted / Contested immediately. Otherwise, sustained contestation across 3 consecutive 72-hour epochs (3–6 days) moves it there.")}
                        }
                        li {
                            strong { class: "text-text", {t("2× Defense & always reversible:")} }
                            " "
                            {t("Defend votes carry 2× weight and restore Normal status immediately. Favorites and joined forums are never hidden, and you can view the unfiltered directory anytime.")}
                        }
                        li {
                            strong { class: "text-text", {t("Public listings only:")} }
                            " "
                            {t("Unlisted boards and your Favorites keep media previews unlocked, and unlisted boards hide PoW controls. Past votes stay recorded if a board is listed again.")}
                        }
                        li {
                            strong { class: "text-text", {t("Bitcoin anti-pre-mining anchor:")} }
                            " "
                            {t("New votes embed a recent Bitcoin mainnet block hash read from Freenet's freenet-bitcoin contract, preventing attackers from pre-mining votes ahead of time. If the bridge is offline or stale, Fora falls back to standard PoW automatically.")}
                        }
                    }
                    div { class: "rounded-xl border border-border bg-surface/70 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px]",
                        div { class: "flex items-center gap-2 min-w-0 flex-wrap",
                            match btc_status {
                                crate::components::app::freenet_bitcoin::BtcBeaconStatus::Fresh { tip_height, block_count, .. } => rsx! {
                                    span { class: "w-2 h-2 rounded-full bg-emerald-500 flex-shrink-0" }
                                    span { class: "font-mono font-semibold text-text", "₿ #{tip_height}" }
                                    span { class: "text-text-muted",
                                        {tf("Live via freenet-bitcoin ({blocks} blocks cached)", &[("blocks", &block_count.to_string())])}
                                    }
                                },
                                crate::components::app::freenet_bitcoin::BtcBeaconStatus::Stale { tip_height, block_count, .. } => rsx! {
                                    span { class: "w-2 h-2 rounded-full bg-amber-500 flex-shrink-0" }
                                    span { class: "font-mono font-semibold text-text", "₿ #{tip_height}" }
                                    span { class: "text-text-muted",
                                        {tf("Stale ({blocks} blocks cached) · standard PoW fallback active", &[("blocks", &block_count.to_string())])}
                                    }
                                },
                                crate::components::app::freenet_bitcoin::BtcBeaconStatus::Unavailable => rsx! {
                                    span { class: "w-2 h-2 rounded-full bg-text-muted/50 flex-shrink-0" }
                                    span { class: "text-text-muted",
                                        {t("freenet-bitcoin not synced yet · standard PoW fallback active")}
                                    }
                                },
                            }
                        }
                        div { class: "flex items-center gap-1.5 flex-wrap",
                            if total_ballots > 0 {
                                span { class: "text-text-muted",
                                    {tf(
                                        "Anchored votes: {anchored}/{total}",
                                        &[
                                            ("anchored", &total_anchored.to_string()),
                                            ("total", &total_ballots.to_string()),
                                        ],
                                    )}
                                }
                                span { class: "text-text-muted/60", "·" }
                            }
                            a {
                                href: "{crate::components::app::freenet_bitcoin::freenet_bitcoin_app_href()}",
                                target: "_blank",
                                rel: "noopener noreferrer",
                                class: "text-accent hover:underline font-medium",
                                "freenet-bitcoin ↗"
                            }
                        }
                    }
                }
                div { class: "px-4 py-2.5 border-t border-border flex justify-end",
                    button {
                        r#type: "button",
                        class: "h-8 px-3.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors cursor-pointer",
                        onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = false,
                        {t("Got it")}
                    }
                }
            }
        }
    }
}

/// Decide whether media previews inside an Imageboard (or thread) should stay
/// click-to-load due to community PoW Signal (`Contested` / `Deboosted`).
///
/// - Favorites (`is_fav`) always keep previews unlocked (the user explicitly trusted the board).
/// - Unlisted/private boards (`!is_listed_in_dir`) keep previews unlocked once the
///   public directory has synced (`dir_synced`), while staying conservative during
///   the brief cold-start window on direct links.
fn should_hide_ib_contested_previews(
    is_listed_in_dir: bool,
    dir_synced: bool,
    is_fav: bool,
    pow_status: PowSignalStatus,
) -> bool {
    if is_fav || pow_status == PowSignalStatus::Normal {
        return false;
    }
    is_listed_in_dir || !dir_synced
}

pub(crate) fn pow_signal_tooltip(eval: &PowSignalEvaluation) -> String {
    match eval.status {
        PowSignalStatus::Contested => tf(
            "Contested (72h review window) · Deboost {d} / Threshold {t} · Defend {f} (2× weight)",
            &[
                ("d", &eval.deboost_units.to_string()),
                ("t", &eval.threshold_units.to_string()),
                ("f", &eval.defend_units.to_string()),
            ],
        ),
        PowSignalStatus::Deboosted => tf(
            "Deboosted by community PoW · Deboost {d} / Threshold {t} · Defend {f} (2× weight)",
            &[
                ("d", &eval.deboost_units.to_string()),
                ("t", &eval.threshold_units.to_string()),
                ("f", &eval.defend_units.to_string()),
            ],
        ),
        PowSignalStatus::Normal => tf(
            "Community PoW Signal · Deboost {d} / Threshold {t} · Defend {f}",
            &[
                ("d", &eval.deboost_units.to_string()),
                ("t", &eval.threshold_units.to_string()),
                ("f", &eval.defend_units.to_string()),
            ],
        ),
    }
}

/// Compact Contest / Defend PoW signal buttons for Imageboards.
#[component]
fn IbPowSignalActions(
    target_id: [u8; 32],
    eval: PowSignalEvaluation,
    #[props(default = false)] always_show_defend: bool,
    #[props(default = false)] icon_only: bool,
) -> Element {
    let vote_target = ib_pow_signal_target_id(target_id);
    let mining = *POW_SIGNAL_MINING.read();
    let any_mining = mining.is_some();
    let mining_deboost = mining
        == Some((
            PowSignalScope::ImageboardsDirectory,
            vote_target,
            PowSignalDirection::Deboost,
        ));
    let mining_defend = mining
        == Some((
            PowSignalScope::ImageboardsDirectory,
            vote_target,
            PowSignalDirection::Defend,
        ));
    let show_defend = always_show_defend
        || eval.deboost_units > 0
        || eval.status != PowSignalStatus::Normal;

    let contest_btn_class = if icon_only {
        if eval.deboost_units > 0 {
            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/40 text-amber-500 disabled:opacity-50 transition-colors cursor-pointer"
        } else {
            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-amber-500/15 border border-border hover:border-amber-500/40 text-text-muted hover:text-amber-500 disabled:opacity-50 transition-colors cursor-pointer"
        }
    } else {
        "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-surface hover:bg-amber-500/15 border border-border hover:border-amber-500/40 text-[11px] text-text-muted hover:text-amber-500 disabled:opacity-50 transition-colors cursor-pointer"
    };
    let defend_btn_class = if icon_only {
        if eval.defend_units > 0 {
            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/40 text-emerald-500 disabled:opacity-50 transition-colors cursor-pointer"
        } else {
            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-emerald-500/15 border border-border hover:border-emerald-500/40 text-text-muted hover:text-emerald-500 disabled:opacity-50 transition-colors cursor-pointer"
        }
    } else {
        "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-surface hover:bg-emerald-500/15 border border-border hover:border-emerald-500/40 text-[11px] text-text-muted hover:text-emerald-500 disabled:opacity-50 transition-colors cursor-pointer"
    };
    let contest_title = if eval.deboost_units > 0 {
        format!(
            "{} ({})",
            t("Contest directory prominence with Proof-of-Work"),
            eval.deboost_units
        )
    } else {
        t("Contest directory prominence with Proof-of-Work")
    };
    let defend_title = if eval.defend_units > 0 {
        format!(
            "{} ({})",
            t("Defend directory prominence with Proof-of-Work (2× weight)"),
            eval.defend_units
        )
    } else {
        t("Defend directory prominence with Proof-of-Work (2× weight)")
    };

    rsx! {
        div { class: "inline-flex items-center gap-1 flex-shrink-0",
            button {
                r#type: "button",
                disabled: any_mining,
                class: "{contest_btn_class}",
                title: "{contest_title}",
                aria_label: t("Contest"),
                onclick: move |evt| {
                    evt.stop_propagation();
                    let engine = IB_PREFS.peek().pow_signal_engine;
                    spawn(async move {
                        match submit_pow_signal_vote(
                            PowSignalScope::ImageboardsDirectory,
                            engine,
                            vote_target,
                            PowSignalDirection::Deboost,
                            None,
                        )
                        .await
                        {
                            Ok(bits) => crate::components::app::toasts::show(tf(
                                "Contest signal published ({bits}b PoW).",
                                &[("bits", &bits.to_string())],
                            )),
                            Err(e) => crate::components::app::toasts::show_error(e),
                        }
                    });
                },
                if mining_deboost {
                    span { class: "h-3 w-3 animate-spin rounded-full border border-current border-t-transparent" }
                    if !icon_only {
                        span { {t("Mining…")} }
                    }
                } else {
                    Ld { icon: LdFlag, size: if icon_only { 13 } else { 11 } }
                    if !icon_only {
                        span { {t("Contest")} }
                        if eval.deboost_units > 0 {
                            span { class: "font-mono opacity-80", "{eval.deboost_units}" }
                        }
                    }
                }
            }
            if show_defend {
                button {
                    r#type: "button",
                    disabled: any_mining,
                    class: "{defend_btn_class}",
                    title: "{defend_title}",
                    aria_label: t("Defend"),
                    onclick: move |evt| {
                        evt.stop_propagation();
                        let engine = IB_PREFS.peek().pow_signal_engine;
                        spawn(async move {
                            match submit_pow_signal_vote(
                                PowSignalScope::ImageboardsDirectory,
                                engine,
                                vote_target,
                                PowSignalDirection::Defend,
                                None,
                            )
                            .await
                            {
                                Ok(bits) => crate::components::app::toasts::show(tf(
                                    "Defense signal published ({bits}b PoW).",
                                    &[("bits", &bits.to_string())],
                                )),
                                Err(e) => crate::components::app::toasts::show_error(e),
                            }
                        });
                    },
                    if mining_defend {
                        span { class: "h-3 w-3 animate-spin rounded-full border border-current border-t-transparent" }
                        if !icon_only {
                            span { {t("Mining…")} }
                        }
                    } else {
                        Ld { icon: LdShieldCheck, size: if icon_only { 13 } else { 11 } }
                        if !icon_only {
                            span { {t("Defend")} }
                            if eval.defend_units > 0 {
                                span { class: "font-mono opacity-80", "{eval.defend_units}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Maximum number of cards rendered in the `#/ib` "Popular Threads" box.
const MAX_POPULAR_THREADS_SHOWN: usize = 8;
/// Initial per-board cap in "Popular Threads" so a single busy board doesn't crowd out others.
const MAX_POPULAR_THREADS_PER_BOARD: usize = 2;

#[derive(Clone, Debug, PartialEq)]
struct PopularThreadCard {
    board_inst: [u8; 32],
    board_b58: String,
    board_slug: String,
    board_title: String,
    board_color: String,
    board_rating: ContentRatingV2,
    thread_id: [u8; 32],
    thread_b58: String,
    subject: String,
    excerpt: String,
    reply_count: u32,
    last_bump_ms: u64,
    thumb_data_url: Option<String>,
    is_video: bool,
    is_spoiler: bool,
    is_quarantined: bool,
    is_nsfw_post: bool,
    has_media: bool,
    score: f64,
}

fn popular_thread_matches_filter(
    filter: IbPopularThreadsFilter,
    board_rating: ContentRatingV2,
    op_is_nsfw: bool,
) -> bool {
    match filter {
        IbPopularThreadsFilter::WorksafeOnly => {
            matches!(board_rating, ContentRatingV2::General | ContentRatingV2::Unset) && !op_is_nsfw
        }
        IbPopularThreadsFilter::WorksafeAndSpicy => {
            !matches!(board_rating, ContentRatingV2::Nsfw) && !op_is_nsfw
        }
        IbPopularThreadsFilter::NsfwOnly => {
            matches!(board_rating, ContentRatingV2::Nsfw) || op_is_nsfw
        }
        IbPopularThreadsFilter::All => true,
    }
}

fn compact_popular_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut char_count = 0usize;
    let mut truncated = false;
    for word in raw.split_whitespace() {
        let wlen = word.chars().count();
        let sep = usize::from(!out.is_empty());
        if char_count + sep + wlen > max_chars {
            if out.is_empty() {
                out.extend(word.chars().take(max_chars.saturating_sub(1)));
            }
            truncated = true;
            break;
        }
        if sep == 1 {
            out.push(' ');
            char_count += 1;
        }
        out.push_str(word);
        char_count += wlen;
    }
    if truncated {
        out.push('…');
    }
    out
}

fn compute_popular_thread_score(
    reply_count: u32,
    last_bump_ms: u64,
    now_ms: u64,
    has_media: bool,
) -> f64 {
    let age_hours = (now_ms.saturating_sub(last_bump_ms) as f64) / 3_600_000.0;
    let base = (reply_count as f64) + 1.0 + if has_media { 0.4 } else { 0.0 };
    base / (age_hours + 2.0).powf(1.2)
}

fn select_popular_threads_with_board_cap(
    mut candidates: Vec<PopularThreadCard>,
    max_total: usize,
    max_per_board: usize,
) -> Vec<PopularThreadCard> {
    // 4chan-style visual uniformity (A1): show only threads with media whenever
    // at least one media thread exists, falling back to text-only only when 0 exist.
    if candidates.iter().any(|c| c.has_media) {
        candidates.retain(|c| c.has_media);
    }
    candidates.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| b.reply_count.cmp(&a.reply_count))
            .then_with(|| b.last_bump_ms.cmp(&a.last_bump_ms))
            .then_with(|| a.thread_id.cmp(&b.thread_id))
    });
    let mut selected = Vec::with_capacity(max_total.min(candidates.len()));
    let mut per_board: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut overflow = Vec::new();
    for card in candidates {
        let count = per_board.entry(card.board_inst).or_insert(0);
        if *count < max_per_board {
            *count += 1;
            selected.push(card);
            if selected.len() >= max_total {
                return selected;
            }
        } else {
            overflow.push(card);
        }
    }
    for card in overflow {
        if selected.len() >= max_total {
            break;
        }
        selected.push(card);
    }
    selected
}

/// Beta Directory View (`/ib`) — homonym-friendly directory + Favorites ⭐ + Create modal.
#[component]
pub fn ImageboardsBetaView() -> Element {
    let mut show_hidden = use_signal(|| false);
    let mut show_deboosted = use_signal(|| false);
    let mut show_popular_options = use_signal(|| false);
    let mut search_q = use_signal(String::new);
    let mut open_id_input = use_signal(String::new);
    let mut show_create = use_signal(|| false);
    let mut suggested_origin_slug = use_signal(|| None::<String>);
    let mut creating = use_signal(|| false);
    let mut publish_to_dir = use_signal(|| true);

    // Create board form state (v2 defaults: General rating, tripcodes ON, per-thread IDs ON)
    let mut slug = use_signal(String::new);
    let mut title = use_signal(String::new);
    let mut description = use_signal(String::new);
    let mut rules = use_signal(String::new);
    let mut content_rating = use_signal(|| ContentRatingV2::General);
    let mut max_threads = use_signal(|| 100u16);
    let bump_limit = use_signal(|| 300u16);
    let mut require_media = use_signal(|| true);
    let mut allow_tripcodes = use_signal(|| true);
    let mut per_thread_ids = use_signal(|| true);
    let mut pow_reply = use_signal(|| 18u8);
    let mut pow_thread = use_signal(|| 20u8);
    let mut pow_media = use_signal(|| 20u8);
    let mut quarantine_after = use_signal(|| 30u16);
    let mut freeze_after = use_signal(|| 60u16);
    let mut canary_days = use_signal(|| 14u16);
    let mut mod_quorum = use_signal(|| 1u8);
    let mut editing_alias_for = use_signal(|| None::<String>);
    let mut alias_draft = use_signal(String::new);
    let mut prefetched_boards = use_signal(HashSet::<[u8; 32]>::new);
    let mut confirm_forget_for = use_signal(|| None::<String>);

    use_effect(move || {
        sync_current_hash("/ib");
        set_active_ib_route(None, None);
    });

    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if ready {
            spawn(async {
                fetch_beta_directory().await;
            });
        }
    });

    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        let pow_engine = IB_PREFS.read().pow_signal_engine;
        if ready {
            ensure_recent_pow_signal_shards_loaded(
                PowSignalScope::ImageboardsDirectory,
                pow_engine,
            );
        }
    });

    // Lightweight metadata prefetch for currently visible directory boards so live
    // thread/reply counts refresh automatically (including NSFW/Spicy boards ONLY
    // after the user explicitly checks Show NSFW / Show Spicy — zero media downloads).
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if !ready {
            return;
        }
        let prefs_snap = IB_PREFS.read().clone();
        let pop_filter = prefs_snap.popular_threads_filter;
        let allow_sp = prefs_snap.show_spicy || pop_filter.allows_spicy();
        let allow_ns = prefs_snap.show_nsfw || pop_filter.allows_nsfw();
        let inc_hid = *show_hidden.read();
        let dir_snap = IB_DIRECTORY.read().clone();
        let live_snap = IB_BOARDS.read().clone();
        let show_ab = prefs_snap.show_abandoned;

        let mut to_fetch: Vec<[u8; 32]> = Vec::new();
        let already = prefetched_boards.peek().clone();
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
            if !inc_hid && prefs_snap.hidden_boards.contains(&b58) {
                continue;
            }
            let rating = live_snap
                .get(&live_inst)
                .map(|lb| lb.config.effective_content_rating())
                .unwrap_or_else(|| entry.effective_content_rating());
            if matches!(rating, ContentRatingV2::Nsfw) && !allow_ns {
                continue;
            }
            if matches!(rating, ContentRatingV2::Spicy) && !allow_sp {
                continue;
            }
            if entry.owner_stepped_down && !show_ab && !prefs_snap.favorites.contains(&b58) {
                continue;
            }
            if !live_snap.contains_key(&live_inst)
                && !already.contains(&live_inst)
                && !to_fetch.contains(&live_inst)
            {
                to_fetch.push(live_inst);
                if to_fetch.len() >= 20 {
                    break;
                }
            }
        }
        if !to_fetch.is_empty() {
            prefetched_boards.with_mut(|s| {
                for inst in &to_fetch {
                    s.insert(*inst);
                }
            });
            crate::util::safe_spawn_local(async move {
                for inst in to_fetch {
                    let _ = fetch_ib_board_with_migration(inst, false).await;
                    sync_directory_entry_if_owner(inst).await;
                }
            });
        }
    });

    let width_class = READING_WIDTH.read().container_class();
    let dir = IB_DIRECTORY.read().clone();
    let prefs = IB_PREFS.read().clone();
    let live_boards = IB_BOARDS.read().clone();
    let now = now_ms();
    let q = search_q.read().trim().to_ascii_lowercase();
    let allow_spicy = prefs.show_spicy;
    let allow_nsfw = prefs.show_nsfw;
    let include_hidden = *show_hidden.read();
    let show_abandoned = prefs.show_abandoned;
    let is_compact_dir = prefs.dir_layout == IbDirLayout::Compact;

    // Deduplicate directory entries by logical board identity `(owner_founding, salt, fork_of)`
    // preferring any entry already keyed by the live v2 `board_instance`, so v1->v2 carry-forward
    // never shows duplicate cards.
    let mut deduped: BTreeMap<([u8; 32], [u8; 16], Option<[u8; 32]>), ([u8; 32], fora_imageboard_core::IbDirectoryEntryV1)> =
        BTreeMap::new();
    for entry in dir.entries.values() {
        let live_inst =
            ib_board_instance_from_parts(entry.owner_founding, entry.salt, entry.fork_of);
        if dir.delisted.contains_key(&entry.board_instance)
            || dir.delisted.contains_key(&live_inst)
            || is_ib_board_burned(&prefs, live_inst)
            || is_ib_board_burned(&prefs, entry.board_instance)
        {
            continue;
        }
        let logical_key = (entry.owner_founding, entry.salt, entry.fork_of);
        let replace = match deduped.get(&logical_key) {
            None => true,
            Some((_, prev)) => {
                (entry.board_instance == live_inst && prev.board_instance != live_inst)
                    || (entry.board_instance == live_inst && entry.updated_at_ms > prev.updated_at_ms)
                    || (prev.board_instance != live_inst && entry.updated_at_ms > prev.updated_at_ms)
            }
        };
        if replace {
            deduped.insert(logical_key, (live_inst, entry.clone()));
        }
    }
    let existing_dir_slugs: HashSet<String> = deduped
        .values()
        .map(|(_, entry)| entry.slug.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let total_dir_boards = deduped.len();
    let dir_logical_keys: HashSet<([u8; 32], [u8; 16], Option<[u8; 32]>)> =
        deduped.keys().copied().collect();
    let dir_synced =
        cfg!(feature = "no-sync") || *IB_DIRECTORY_SYNCED.read() || !dir.entries.is_empty();
    let mut dir_insts: HashSet<[u8; 32]> = HashSet::new();
    for (live_inst, entry) in deduped.values() {
        dir_insts.insert(*live_inst);
        dir_insts.insert(entry.board_instance);
    }
    let mut entries: Vec<([u8; 32], fora_imageboard_core::IbDirectoryEntryV1)> =
        deduped.into_values().collect();
    let all_public_dir_entries = entries.clone();

    // Private / unlisted boards kept by this user: owned unlisted, explicitly saved, or favorited unlisted.
    // Public boards already listed in IB_DIRECTORY are excluded; favorites are only classified as
    // private once IB_DIRECTORY has hydrated so public favorites never flash here on cold load.
    #[derive(Clone)]
    struct PrivateBoardItem {
        inst: [u8; 32],
        b58: String,
        slug: Option<String>,
        is_owner: bool,
        is_saved: bool,
        is_fav: bool,
    }
    let mut private_by_inst: BTreeMap<[u8; 32], PrivateBoardItem> = BTreeMap::new();
    let lookup_slug = |inst: [u8; 32], b58: &str| -> Option<String> {
        live_boards
            .get(&inst)
            .map(|st| st.config.slug.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                prefs
                    .known_boards
                    .get(b58)
                    .and_then(|r| r.slug.as_deref())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| {
                prefs
                    .board_slugs
                    .get(b58)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    };
    for rec in prefs.known_boards.values() {
        if rec.owner_seed.is_none() {
            continue;
        }
        let logical_key = (rec.owner_founding, rec.salt, rec.fork_of);
        if dir_logical_keys.contains(&logical_key) {
            continue;
        }
        let live_inst =
            ib_board_instance_from_parts(rec.owner_founding, rec.salt, rec.fork_of);
        if dir_insts.contains(&live_inst)
            || dir_insts.contains(&rec.board_instance)
            || is_ib_board_burned(&prefs, live_inst)
            || is_ib_board_burned(&prefs, rec.board_instance)
        {
            continue;
        }
        let live_b58 = bs58::encode(live_inst).into_string();
        let slug = lookup_slug(live_inst, &live_b58).or_else(|| {
            rec.slug
                .as_deref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
        let is_saved = prefs.saved_boards.contains(&live_b58);
        let is_fav = prefs.favorites.contains(&live_b58);
        private_by_inst
            .entry(live_inst)
            .and_modify(|item| {
                item.is_owner = true;
                item.is_saved |= is_saved;
                item.is_fav |= is_fav;
                if item.slug.is_none() && slug.is_some() {
                    item.slug = slug.clone();
                }
            })
            .or_insert(PrivateBoardItem {
                inst: live_inst,
                b58: live_b58,
                slug,
                is_owner: true,
                is_saved,
                is_fav,
            });
    }
    for saved_id in prefs.saved_boards.iter() {
        let Some(raw_inst) = parse_32_b58(saved_id) else {
            continue;
        };
        let live_inst = resolve_current_board_instance(raw_inst);
        if dir_insts.contains(&live_inst)
            || dir_insts.contains(&raw_inst)
            || is_ib_board_burned(&prefs, live_inst)
            || is_ib_board_burned(&prefs, raw_inst)
        {
            continue;
        }
        if let Some(rec) = prefs
            .known_boards
            .get(saved_id)
            .or_else(|| prefs.known_boards.get(&bs58::encode(live_inst).into_string()))
        {
            if dir_logical_keys.contains(&(rec.owner_founding, rec.salt, rec.fork_of)) {
                continue;
            }
        }
        let live_b58 = bs58::encode(live_inst).into_string();
        let slug = lookup_slug(live_inst, &live_b58).or_else(|| lookup_slug(raw_inst, saved_id));
        let is_fav = prefs.favorites.contains(&live_b58) || prefs.favorites.contains(saved_id);
        private_by_inst
            .entry(live_inst)
            .and_modify(|item| {
                item.is_saved = true;
                item.is_fav |= is_fav;
                if item.slug.is_none() && slug.is_some() {
                    item.slug = slug.clone();
                }
            })
            .or_insert(PrivateBoardItem {
                inst: live_inst,
                b58: live_b58,
                slug,
                is_owner: false,
                is_saved: true,
                is_fav,
            });
    }
    if dir_synced {
        for fav_id in prefs.favorites.iter() {
            let Some(raw_inst) = parse_32_b58(fav_id) else {
                continue;
            };
            let live_inst = resolve_current_board_instance(raw_inst);
            if dir_insts.contains(&live_inst)
                || dir_insts.contains(&raw_inst)
                || is_ib_board_burned(&prefs, live_inst)
                || is_ib_board_burned(&prefs, raw_inst)
            {
                continue;
            }
            if let Some(rec) = prefs
                .known_boards
                .get(fav_id)
                .or_else(|| prefs.known_boards.get(&bs58::encode(live_inst).into_string()))
            {
                if dir_logical_keys.contains(&(rec.owner_founding, rec.salt, rec.fork_of)) {
                    continue;
                }
            }
            let live_b58 = bs58::encode(live_inst).into_string();
            let slug = lookup_slug(live_inst, &live_b58).or_else(|| lookup_slug(raw_inst, fav_id));
            let is_saved =
                prefs.saved_boards.contains(&live_b58) || prefs.saved_boards.contains(fav_id);
            private_by_inst
                .entry(live_inst)
                .and_modify(|item| {
                    item.is_fav = true;
                    item.is_saved |= is_saved;
                    if item.slug.is_none() && slug.is_some() {
                        item.slug = slug.clone();
                    }
                })
                .or_insert(PrivateBoardItem {
                    inst: live_inst,
                    b58: live_b58,
                    slug,
                    is_owner: false,
                    is_saved,
                    is_fav: true,
                });
        }
    }
    let mut private_boards_all: Vec<PrivateBoardItem> = private_by_inst.into_values().collect();
    private_boards_all.sort_by(|a, b| {
        b.is_fav
            .cmp(&a.is_fav)
            .then_with(|| b.is_owner.cmp(&a.is_owner))
            .then_with(|| a.slug.cmp(&b.slug))
            .then_with(|| a.b58.cmp(&b.b58))
    });
    let hidden_unlisted_count = private_boards_all
        .iter()
        .filter(|item| prefs.hidden_boards.contains(&item.b58))
        .count();
    let private_boards: Vec<(PrivateBoardItem, String, bool)> = private_boards_all
        .into_iter()
        .filter_map(|item| {
            let is_hidden = prefs.hidden_boards.contains(&item.b58);
            if !include_hidden && is_hidden {
                return None;
            }
            let alias = prefs.aliases.get(&item.b58).cloned();
            let label = alias.unwrap_or_else(|| match item.slug.as_deref() {
                Some(s) if !s.is_empty() => format!("/{s}/"),
                _ => {
                    if item.b58.len() > 8 {
                        format!("#{}…", &item.b58[..6])
                    } else {
                        item.b58.clone()
                    }
                }
            });
            if !q.is_empty() {
                let live_title = live_boards
                    .get(&item.inst)
                    .map(|lb| lb.config.title.as_str())
                    .unwrap_or("");
                let live_desc = live_boards
                    .get(&item.inst)
                    .map(|lb| lb.config.description.as_str())
                    .unwrap_or("");
                let hay = format!(
                    "{} {} {} {} {}",
                    label.to_ascii_lowercase(),
                    item.slug.as_deref().unwrap_or("").to_ascii_lowercase(),
                    live_title.to_ascii_lowercase(),
                    live_desc.to_ascii_lowercase(),
                    item.b58.to_ascii_lowercase()
                );
                if !hay.contains(&q) {
                    return None;
                }
            }
            Some((item, label, is_hidden))
        })
        .collect();
    let hidden_spicy_count = entries
        .iter()
        .filter(|(inst, e)| {
            let rating = live_boards
                .get(inst)
                .map(|lb| lb.config.effective_content_rating())
                .unwrap_or_else(|| e.effective_content_rating());
            matches!(rating, ContentRatingV2::Spicy) && !allow_spicy
        })
        .count();
    let hidden_nsfw_count = entries
        .iter()
        .filter(|(inst, e)| {
            let rating = live_boards
                .get(inst)
                .map(|lb| lb.config.effective_content_rating())
                .unwrap_or_else(|| e.effective_content_rating());
            matches!(rating, ContentRatingV2::Nsfw) && !allow_nsfw
        })
        .count();
    let hidden_local_count = entries
        .iter()
        .filter(|(inst, _)| prefs.hidden_boards.contains(&bs58::encode(inst).into_string()))
        .count()
        + hidden_unlisted_count;
    // Pre-evaluate community PoW Signal (`Deboosted / Contested`) so we can
    // tell which slugs already have a healthy, non-deboosted active board
    // before computing the 3-day vs 14-day unattended grace period.
    let pow_engine = prefs.pow_signal_engine;
    let (pow_snapshot, all_dir_targets) = read_ib_pow_signal_snapshot(pow_engine);
    let pow_filter_on = *IB_POW_SIGNAL_FILTER_ON.read();
    let mut healthy_slug_boards: BTreeMap<String, Vec<[u8; 32]>> = BTreeMap::new();
    for (inst, e) in &entries {
        let eff_stepped = e.owner_stepped_down
            || live_boards
                .get(inst)
                .is_some_and(|lb| lb.config.owner_stepped_down);
        let eff_frozen = live_boards
            .get(inst)
            .map(|lb| lb.is_media_frozen())
            .unwrap_or(e.media_frozen);
        let eff_last_hb = live_boards
            .get(inst)
            .map(|lb| lb.presidio.last_heartbeat_ms.max(e.last_heartbeat_ms))
            .unwrap_or(e.last_heartbeat_ms);
        let eff_window_days = live_boards
            .get(inst)
            .map(|lb| lb.config.canary_window_days)
            .unwrap_or(e.canary_window_days);
        if eff_stepped || eff_frozen || is_canary_expired(eff_last_hb, eff_window_days, now) {
            continue;
        }
        let pow_tid = ib_pow_signal_target_id(*inst);
        let median_deboost =
            median_deboost_for_target(&pow_snapshot, &all_dir_targets, pow_tid);
        let eval = evaluate_signal(
            PowSignalScope::ImageboardsDirectory,
            &pow_snapshot,
            pow_tid,
            0,
            median_deboost,
        );
        if pow_filter_on && eval.status == PowSignalStatus::Deboosted {
            continue;
        }
        healthy_slug_boards
            .entry(e.slug.to_ascii_lowercase())
            .or_default()
            .push(*inst);
    }

    let is_entry_abandoned_or_unattended =
        |inst: &[u8; 32], e: &fora_imageboard_core::IbDirectoryEntryV1| -> bool {
            let eff_stepped = e.owner_stepped_down
                || live_boards
                    .get(inst)
                    .is_some_and(|lb| lb.config.owner_stepped_down);
            if eff_stepped {
                return true;
            }
            let eff_last_hb = live_boards
                .get(inst)
                .map(|lb| lb.presidio.last_heartbeat_ms.max(e.last_heartbeat_ms))
                .unwrap_or(e.last_heartbeat_ms);
            let eff_window_days = live_boards
                .get(inst)
                .map(|lb| lb.config.canary_window_days)
                .unwrap_or(e.canary_window_days);
            let has_healthy_replacement = healthy_slug_boards
                .get(&e.slug.to_ascii_lowercase())
                .is_some_and(|ids| ids.iter().any(|id| id != inst));
            is_long_unattended_board(eff_last_hb, eff_window_days, now, has_healthy_replacement)
        };

    let hidden_abandoned_count = entries
        .iter()
        .filter(|(inst, e)| {
            let b58 = bs58::encode(inst).into_string();
            let rating = live_boards
                .get(inst)
                .map(|lb| lb.config.effective_content_rating())
                .unwrap_or_else(|| e.effective_content_rating());
            let abandoned_or_unattended = is_entry_abandoned_or_unattended(inst, e);
            let rating_visible = match rating {
                ContentRatingV2::Nsfw => allow_nsfw,
                ContentRatingV2::Spicy => allow_spicy,
                ContentRatingV2::General | ContentRatingV2::Unset => true,
            };
            abandoned_or_unattended
                && !show_abandoned
                && !prefs.favorites.contains(&b58)
                && (include_hidden || !prefs.hidden_boards.contains(&b58))
                && rating_visible
        })
        .count();
    entries.retain(|(inst, e)| {
        let b58 = bs58::encode(inst).into_string();
        let is_hidden_local = prefs.hidden_boards.contains(&b58);
        if !include_hidden && is_hidden_local {
            return false;
        }
        // When the user explicitly clicks `Hidden (N)` to inspect/unhide their locally
        // hidden boards, always surface those hidden boards even if they are NSFW/Spicy
        // or abandoned (without revealing other non-hidden NSFW/Spicy boards).
        if !(include_hidden && is_hidden_local) {
            let rating = live_boards
                .get(inst)
                .map(|lb| lb.config.effective_content_rating())
                .unwrap_or_else(|| e.effective_content_rating());
            if matches!(rating, ContentRatingV2::Nsfw) && !allow_nsfw {
                return false;
            }
            if matches!(rating, ContentRatingV2::Spicy) && !allow_spicy {
                return false;
            }
            if is_entry_abandoned_or_unattended(inst, e)
                && !show_abandoned
                && !prefs.favorites.contains(&b58)
            {
                return false;
            }
        }
        if q.is_empty() {
            return true;
        }
        e.slug.to_ascii_lowercase().contains(&q)
            || e.title.to_ascii_lowercase().contains(&q)
            || e.description.to_ascii_lowercase().contains(&q)
    });
    // Sort: Favorites first, then active presidio (not stepped-down/expired/frozen), then activity.
    entries.sort_by(|(a_inst, a), (b_inst, b)| {
        let a_b58 = bs58::encode(a_inst).into_string();
        let b_b58 = bs58::encode(b_inst).into_string();
        let a_fav = prefs.favorites.contains(&a_b58);
        let b_fav = prefs.favorites.contains(&b_b58);
        let a_hb = live_boards
            .get(a_inst)
            .map(|lb| lb.presidio.last_heartbeat_ms.max(a.last_heartbeat_ms))
            .unwrap_or(a.last_heartbeat_ms);
        let a_win = live_boards
            .get(a_inst)
            .map(|lb| lb.config.canary_window_days)
            .unwrap_or(a.canary_window_days);
        let a_ok = !a.owner_stepped_down
            && !live_boards.get(a_inst).is_some_and(|lb| lb.config.owner_stepped_down)
            && !live_boards.get(a_inst).map(|lb| lb.is_media_frozen()).unwrap_or(a.media_frozen)
            && !is_canary_expired(a_hb, a_win, now);
        let b_hb = live_boards
            .get(b_inst)
            .map(|lb| lb.presidio.last_heartbeat_ms.max(b.last_heartbeat_ms))
            .unwrap_or(b.last_heartbeat_ms);
        let b_win = live_boards
            .get(b_inst)
            .map(|lb| lb.config.canary_window_days)
            .unwrap_or(b.canary_window_days);
        let b_ok = !b.owner_stepped_down
            && !live_boards.get(b_inst).is_some_and(|lb| lb.config.owner_stepped_down)
            && !live_boards.get(b_inst).map(|lb| lb.is_media_frozen()).unwrap_or(b.media_frozen)
            && !is_canary_expired(b_hb, b_win, now);
        b_fav
            .cmp(&a_fav)
            .then_with(|| b_ok.cmp(&a_ok))
            .then_with(|| b.reply_count.cmp(&a.reply_count))
            .then_with(|| b.thread_count.cmp(&a.thread_count))
            .then_with(|| b.updated_at_ms.cmp(&a.updated_at_ms))
    });

    // Detect homonymous slugs so we highlight short ID + age clearly.
    let mut slug_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, e) in &entries {
        *slug_counts.entry(e.slug.clone()).or_default() += 1;
    }

    // Partition entries into visible vs `Deboosted / Contested` using the PoW Signal snapshot above.
    let mut visible_entries: Vec<(
        [u8; 32],
        fora_imageboard_core::IbDirectoryEntryV1,
        PowSignalEvaluation,
    )> = Vec::with_capacity(entries.len());
    let mut deboosted_entries: Vec<(
        [u8; 32],
        fora_imageboard_core::IbDirectoryEntryV1,
        PowSignalEvaluation,
    )> = Vec::new();
    for (live_inst, entry) in entries {
        let pow_tid = ib_pow_signal_target_id(live_inst);
        let median_deboost =
            median_deboost_for_target(&pow_snapshot, &all_dir_targets, pow_tid);
        let eval = evaluate_signal(
            PowSignalScope::ImageboardsDirectory,
            &pow_snapshot,
            pow_tid,
            0,
            median_deboost,
        );
        let b58 = bs58::encode(live_inst).into_string();
        let is_fav = prefs.favorites.contains(&b58);
        if pow_filter_on && eval.status == PowSignalStatus::Deboosted && !is_fav {
            deboosted_entries.push((live_inst, entry, eval));
        } else {
            visible_entries.push((live_inst, entry, eval));
        }
    }

    // Build Popular Threads across public directory boards using the independent
    // 4-option Popular Threads filter (default: WorksafeOnly, zero fetches to NSFW).
    let popular_filter = prefs.popular_threads_filter;
    let popular_threads: Vec<PopularThreadCard> = if q.is_empty() && total_dir_boards > 0 {
        let mut candidates = Vec::new();
        for (live_inst, entry) in &all_public_dir_entries {
            let b58 = bs58::encode(live_inst).into_string();
            if prefs.hidden_boards.contains(&b58) {
                continue;
            }
            let Some(board) = live_boards.get(live_inst) else {
                continue;
            };
            if entry.owner_stepped_down || board.config.owner_stepped_down {
                continue;
            }
            let pow_tid = ib_pow_signal_target_id(*live_inst);
            let median_deboost =
                median_deboost_for_target(&pow_snapshot, &all_dir_targets, pow_tid);
            let pow_eval = evaluate_signal(
                PowSignalScope::ImageboardsDirectory,
                &pow_snapshot,
                pow_tid,
                0,
                median_deboost,
            );
            let is_fav = prefs.favorites.contains(&b58);
            if pow_filter_on && pow_eval.status == PowSignalStatus::Deboosted && !is_fav {
                continue;
            }
            let hide_contested_media = pow_filter_on
                && should_hide_ib_contested_previews(true, dir_synced, is_fav, pow_eval.status);
            let board_rating = board.config.effective_content_rating();
            let canary_expired = is_canary_expired(
                board.presidio.last_heartbeat_ms,
                board.config.canary_window_days,
                now,
            );
            // Exclude unattended (canary-expired) and abandoned boards from Popular Threads.
            if canary_expired || board.config.owner_stepped_down {
                continue;
            }
            let is_quarantined_epoch =
                board.is_media_frozen() || board.is_media_quarantined();
            let cur_epoch = board.presidio.epoch;
            let b_slug = board.config.slug.clone();
            let b_title = if board.config.title.trim().is_empty() {
                format!("/{b_slug}/")
            } else {
                board.config.title.clone()
            };
            let b_color = board_color_hex(live_inst).to_string();

            for thr in board.threads.values() {
                if board.presidio.removed_threads.contains(&thr.thread_id)
                    || board.presidio.removed_posts.contains(&thr.op.post_id)
                {
                    continue;
                }
                let tid_b58 = bs58::encode(thr.thread_id).into_string();
                if prefs.hidden_threads.contains(&tid_b58)
                    || is_post_locally_hidden(&thr.op.post_id)
                {
                    continue;
                }
                if effective_ib_author_delete(Some(board), None, &thr.op.post_id).is_some() {
                    continue;
                }
                let op_edit = effective_ib_post_edit(Some(board), None, &thr.op.post_id);
                let (eff_sub, eff_body) = effective_ib_post_text(&thr.op, op_edit);
                let (body_nsfw, body_spoiler, clean_body) = unwrap_ib_post_body_flags(&eff_body);
                let media_ref = thr.op.media.as_ref().filter(|m| {
                    !board.presidio.blocked_media_hashes.contains(&m.sha256)
                        && !is_media_hash_locally_blocked(&m.sha256)
                });
                let media_nsfw = media_ref.is_some_and(|m| m.nsfw);
                let media_spoiler =
                    media_ref.is_some_and(|m| is_ib_spoiler_filename(&m.filename));
                let op_is_nsfw = body_nsfw || media_nsfw;
                if !popular_thread_matches_filter(popular_filter, board_rating, op_is_nsfw) {
                    continue;
                }
                let is_spoiler = body_spoiler || media_spoiler;
                let is_quarantined = media_ref.is_some()
                    && (hide_contested_media
                        || (is_quarantined_epoch && thr.op.media_epoch == cur_epoch));
                let has_media = media_ref.is_some();
                let is_video = media_ref
                    .is_some_and(|m| is_video_declared(&m.mime, strip_ib_spoiler_filename(&m.filename)));
                let thumb_data_url = if is_spoiler || is_quarantined {
                    None
                } else {
                    media_ref.and_then(|m| {
                        m.thumb_webp.as_ref().and_then(|bytes| {
                            if fora_media_v2_core::is_valid_webp_thumb(bytes) {
                                Some(format!("data:image/webp;base64,{}", BASE64.encode(bytes)))
                            } else {
                                None
                            }
                        })
                    })
                };
                let subject = compact_popular_text(eff_sub.trim(), 90);
                let excerpt = if body_spoiler {
                    String::new()
                } else {
                    compact_popular_text(clean_body.trim(), 120)
                };
                if subject.is_empty() && excerpt.is_empty() && !has_media {
                    continue;
                }
                let score =
                    compute_popular_thread_score(thr.reply_count, thr.last_bump_ms, now, has_media);
                candidates.push(PopularThreadCard {
                    board_inst: *live_inst,
                    board_b58: b58.clone(),
                    board_slug: b_slug.clone(),
                    board_title: b_title.clone(),
                    board_color: b_color.clone(),
                    board_rating,
                    thread_id: thr.thread_id,
                    thread_b58: tid_b58,
                    subject,
                    excerpt,
                    reply_count: thr.reply_count,
                    last_bump_ms: thr.last_bump_ms,
                    thumb_data_url,
                    is_video,
                    is_spoiler,
                    is_quarantined,
                    is_nsfw_post: op_is_nsfw,
                    has_media,
                    score,
                });
            }
        }
        select_popular_threads_with_board_cap(
            candidates,
            MAX_POPULAR_THREADS_SHOWN,
            MAX_POPULAR_THREADS_PER_BOARD,
        )
    } else {
        Vec::new()
    };
    let show_deboosted_open = *show_deboosted.read();

    rsx! {
        div { class: "flex-1 flex flex-col bg-bg overflow-hidden min-h-0",
            div { class: "flex-1 min-h-0 overflow-y-auto flex flex-col",
                div { class: "{width_class} py-4 space-y-4 flex-1",
                    // Compact 2-row mobile toolbar (Row 1: New Imageboard + Search; Row 2: Open by ID + Show Spicy/NSFW + Layout + Hidden)
                    div { class: "flex flex-col sm:flex-row sm:flex-wrap sm:items-center gap-2",
                        div { class: "flex items-center gap-2 flex-1 min-w-0",
                            button {
                                r#type: "button",
                                class: "h-9 inline-flex items-center justify-center gap-1 px-2.5 sm:px-3 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors flex-shrink-0",
                                title: t("New Imageboard"),
                                aria_label: t("New Imageboard"),
                                onclick: move |_| {
                                    if suggested_origin_slug.peek().is_some() {
                                        slug.set(String::new());
                                        title.set(String::new());
                                    }
                                    suggested_origin_slug.set(None);
                                    show_create.set(true);
                                },
                                Ld { icon: LdPlus, size: 14 }
                                Ld { icon: LdImage, size: 14, class: "sm:hidden" }
                                span { class: "hidden sm:inline", {t("New Imageboard")} }
                            }
                            input {
                                r#type: "text",
                                class: "flex-1 min-w-0 h-9 px-3 rounded-lg bg-surface border border-border text-xs sm:text-sm text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                                placeholder: t("Search imageboards by /slug/, title, or description…"),
                                value: "{search_q}",
                                oninput: move |e| search_q.set(e.value()),
                            }
                        }
                        div { class: "flex items-center gap-2 flex-wrap sm:flex-nowrap",
                            {
                                let open_id_empty = open_id_input.read().trim().is_empty();
                                rsx! {
                                    div { class: "relative flex-1 min-w-0 sm:flex-initial sm:w-56",
                                        input {
                                            r#type: "text",
                                            class: if open_id_empty {
                                                "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-xs font-mono text-text placeholder:text-text-muted focus:outline-none focus:border-accent"
                                            } else {
                                                "w-full h-9 pl-2.5 pr-9 rounded-lg bg-surface border border-border text-xs font-mono text-text placeholder:text-text-muted focus:outline-none focus:border-accent"
                                            },
                                            placeholder: t("Open by Board ID…"),
                                            value: "{open_id_input}",
                                            oninput: move |e| open_id_input.set(e.value()),
                                            onkeydown: move |evt: KeyboardEvent| {
                                                if evt.key() == Key::Enter {
                                                    let raw = open_id_input.peek().trim().to_string();
                                                    if raw.is_empty() {
                                                        return;
                                                    }
                                                    evt.prevent_default();
                                                    if parse_32_b58(&raw).is_some() {
                                                        navigate_hash(&format!("/ib/{raw}"));
                                                    } else {
                                                        crate::components::app::toasts::show_error(t("Invalid base58 board ID."));
                                                    }
                                                }
                                            },
                                        }
                                        if !open_id_empty {
                                            button {
                                                r#type: "button",
                                                class: "absolute right-1 top-1/2 -translate-y-1/2 h-7 w-7 inline-flex items-center justify-center rounded-md bg-accent hover:bg-accent-hover text-white transition-colors",
                                                title: t("Open"),
                                                aria_label: t("Open"),
                                                onclick: move |_| {
                                                    let raw = open_id_input.peek().trim().to_string();
                                                    if raw.is_empty() {
                                                        return;
                                                    }
                                                    if parse_32_b58(&raw).is_some() {
                                                        navigate_hash(&format!("/ib/{raw}"));
                                                    } else {
                                                        crate::components::app::toasts::show_error(t("Invalid base58 board ID."));
                                                    }
                                                },
                                                Ld { icon: LdArrowRight, size: 13 }
                                            }
                                        }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: if allow_spicy {
                                    "h-9 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 rounded-lg bg-amber-500/15 border border-amber-500/50 text-xs font-semibold text-amber-500 transition-colors cursor-pointer flex-shrink-0"
                                } else {
                                    "h-9 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors cursor-pointer flex-shrink-0"
                                },
                                title: t("Show Spicy"),
                                aria_label: t("Show Spicy"),
                                aria_pressed: allow_spicy,
                                onclick: move |_| {
                                    set_ib_show_spicy(!allow_spicy);
                                },
                                Ld { icon: LdFlame, size: 14 }
                                span { class: "hidden sm:inline", {t("Show Spicy")} }
                            }
                            button {
                                r#type: "button",
                                class: if allow_nsfw {
                                    "h-9 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 rounded-lg bg-red-500/15 border border-red-500/50 text-xs font-semibold text-red-400 transition-colors cursor-pointer flex-shrink-0"
                                } else {
                                    "h-9 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors cursor-pointer flex-shrink-0"
                                },
                                title: t("Show NSFW"),
                                aria_label: t("Show NSFW"),
                                aria_pressed: allow_nsfw,
                                onclick: move |_| {
                                    set_ib_show_nsfw(!allow_nsfw);
                                },
                                Ld { icon: LdShieldAlert, size: 14 }
                                span { class: "hidden sm:inline", {t("Show NSFW")} }
                            }
                            div {
                                class: "inline-flex items-center h-9 rounded-lg bg-surface border border-border p-0.5 flex-shrink-0",
                                role: "group",
                                aria_label: t("Directory layout"),
                                button {
                                    r#type: "button",
                                    class: if is_compact_dir {
                                        "h-full inline-flex items-center gap-1 px-2.5 rounded-md bg-accent text-white text-xs font-semibold transition-colors"
                                    } else {
                                        "h-full inline-flex items-center gap-1 px-2.5 rounded-md text-text-muted hover:text-text hover:bg-surface-hover text-xs transition-colors"
                                    },
                                    title: t("Compact"),
                                    aria_label: t("Compact"),
                                    aria_pressed: is_compact_dir,
                                    onclick: move |_| set_ib_dir_layout(IbDirLayout::Compact),
                                    Ld { icon: LdLayoutGrid, size: 13 }
                                    span { class: "hidden sm:inline", {t("Compact")} }
                                }
                                button {
                                    r#type: "button",
                                    class: if !is_compact_dir {
                                        "h-full inline-flex items-center gap-1 px-2.5 rounded-md bg-accent text-white text-xs font-semibold transition-colors"
                                    } else {
                                        "h-full inline-flex items-center gap-1 px-2.5 rounded-md text-text-muted hover:text-text hover:bg-surface-hover text-xs transition-colors"
                                    },
                                    title: t("Detailed"),
                                    aria_label: t("Detailed"),
                                    aria_pressed: !is_compact_dir,
                                    onclick: move |_| set_ib_dir_layout(IbDirLayout::Detailed),
                                    Ld { icon: LdList, size: 13 }
                                    span { class: "hidden sm:inline", {t("Detailed")} }
                                }
                            }
                            IbThreadWatcherButton { allow_nsfw, tall: true }
                            IbPrivacyButton { tall: true }
                            if hidden_local_count > 0 {
                                {
                                    let hidden_label = tf("Hidden ({n})", &[("n", &hidden_local_count.to_string())]);
                                    rsx! {
                                        button {
                                            r#type: "button",
                                            class: if include_hidden {
                                                "h-9 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 rounded-lg bg-accent/15 border border-accent text-xs font-medium text-accent flex-shrink-0 transition-colors cursor-pointer"
                                            } else {
                                                "h-9 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text flex-shrink-0 transition-colors cursor-pointer"
                                            },
                                            title: "{hidden_label}",
                                            aria_label: "{hidden_label}",
                                            aria_pressed: include_hidden,
                                            onclick: move |_| {
                                                let cur = *show_hidden.peek();
                                                show_hidden.set(!cur);
                                            },
                                            Ld { icon: LdEyeOff, size: 14, class: "flex-shrink-0" }
                                            span { class: "sm:hidden font-mono text-[11px]", "{hidden_local_count}" }
                                            span { class: "hidden sm:inline", "{hidden_label}" }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Favorites quick bar
                    if !prefs.favorites.is_empty() {
                        div { class: "flex items-center gap-1.5 flex-wrap pb-2 border-b border-border/60 text-xs",
                            span { class: "text-text-muted font-medium", {t("Favorites:")} }
                            for fav_id in prefs.favorites.iter().cloned() {
                                {
                                    let parsed_fav = parse_32_b58(&fav_id);
                                    let label = prefs
                                        .aliases
                                        .get(&fav_id)
                                        .cloned()
                                        .or_else(|| {
                                            parsed_fav
                                                .and_then(|b| dir.entries.get(&b))
                                                .filter(|e| !e.slug.trim().is_empty())
                                                .map(|e| format!("/{}/", e.slug))
                                        })
                                        .or_else(|| {
                                            parsed_fav
                                                .and_then(|b| IB_BOARDS.read().get(&b).map(|st| st.config.slug.clone()))
                                                .filter(|s| !s.trim().is_empty())
                                                .map(|s| format!("/{s}/"))
                                        })
                                        .or_else(|| {
                                            prefs
                                                .known_boards
                                                .get(&fav_id)
                                                .and_then(|r| r.slug.as_deref())
                                                .filter(|s| !s.trim().is_empty())
                                                .map(|s| format!("/{s}/"))
                                        })
                                        .or_else(|| {
                                            prefs
                                                .board_slugs
                                                .get(&fav_id)
                                                .filter(|s| !s.trim().is_empty())
                                                .map(|s| format!("/{s}/"))
                                        })
                                        .unwrap_or_else(|| {
                                            if fav_id.len() > 8 {
                                                format!("#{}…", &fav_id[..6])
                                            } else {
                                                fav_id.clone()
                                            }
                                        });
                                    let is_private_fav = dir_synced
                                        && parsed_fav.is_some_and(|b| {
                                            let cur = resolve_current_board_instance(b);
                                            !dir_insts.contains(&cur) && !dir_insts.contains(&b)
                                        });
                                    let nav_id = fav_id.clone();
                                    let unfav_id = fav_id.clone();
                                    rsx! {
                                        div {
                                            key: "fav-{fav_id}",
                                            class: "inline-flex items-center rounded-full bg-surface border border-accent/40 text-xs font-medium text-text overflow-hidden",
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2.5 py-1 hover:bg-surface-hover",
                                                title: if is_private_fav { t("Private board") } else { label.clone() },
                                                onclick: move |_| {
                                                    navigate_hash(&format!("/ib/{nav_id}"));
                                                },
                                                span { "⭐" }
                                                if is_private_fav {
                                                    Ld { icon: LdLock, size: 10, class: "text-text-muted flex-shrink-0" }
                                                }
                                                span { "{label}" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-1.5 py-1 hover:bg-red-500/20 text-text-muted hover:text-red-400 border-l border-border/50",
                                                title: t("Remove from favorites"),
                                                aria_label: t("Remove from favorites"),
                                                onclick: move |_| toggle_ib_favorite(&unfav_id),
                                                Ld { icon: LdX, size: 11 }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Presidio renewal reminder for Owner / Safety Mod boards (visual only — never auto-renews from #/ib)
                    {
                        let mut presidio_alerts: Vec<(String, String, bool)> = Vec::new();
                        let mut seen_alert: HashSet<[u8; 32]> = HashSet::new();
                        for (&inst, lb) in &live_boards {
                            let cur_inst = resolve_current_board_instance(inst);
                            if !seen_alert.insert(cur_inst)
                                || lb.config.owner_stepped_down
                                || is_ib_board_burned(&prefs, cur_inst)
                            {
                                continue;
                            }
                            if resolve_presidio_role(cur_inst, lb).is_none() {
                                continue;
                            }
                            let overdue = lb.is_media_frozen()
                                || lb.is_media_quarantined()
                                || is_ib_canary_expired(
                                    lb.presidio.last_heartbeat_ms,
                                    lb.config.canary_window_days,
                                    now,
                                );
                            let due_soon = !overdue
                                && is_ib_canary_due_soon(
                                    lb.presidio.last_heartbeat_ms,
                                    lb.config.canary_window_days,
                                    now,
                                );
                            if overdue || due_soon {
                                let b58 = bs58::encode(cur_inst).into_string();
                                presidio_alerts.push((b58, format!("/{}/", lb.config.slug), overdue));
                            }
                        }
                        presidio_alerts.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
                        if presidio_alerts.is_empty() {
                            rsx! {}
                        } else {
                            let any_overdue = presidio_alerts.iter().any(|(_, _, ov)| *ov);
                            rsx! {
                                div {
                                    class: if any_overdue {
                                        "rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs flex flex-wrap items-center justify-between gap-2"
                                    } else {
                                        "rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs flex flex-wrap items-center justify-between gap-2"
                                    },
                                    div { class: "flex items-center gap-2 min-w-0",
                                        Ld {
                                            icon: LdShieldAlert,
                                            size: 15,
                                            class: if any_overdue { "text-red-400 flex-shrink-0" } else { "text-amber-500 flex-shrink-0" },
                                        }
                                        span { class: "font-medium text-text",
                                            {t("Presidio renewal needed on your board(s) — open a board to review and renew:")}
                                        }
                                    }
                                    div { class: "flex items-center gap-1.5 flex-wrap",
                                        for (alert_b58, alert_slug, is_ov) in presidio_alerts {
                                            button {
                                                key: "presidio-alert-{alert_b58}",
                                                r#type: "button",
                                                class: if is_ov {
                                                    "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-300 font-semibold transition-colors"
                                                } else {
                                                    "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-400 font-semibold transition-colors"
                                                },
                                                onclick: move |_| navigate_hash(&format!("/ib/{alert_b58}")),
                                                span { class: "font-mono", "{alert_slug}" }
                                                span { class: "text-[10px] opacity-90",
                                                    {if is_ov { t("Overdue") } else { t("Due soon") }}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Dedicated Private boards box (separate from the public directory in both Compact & Detailed views)
                    if !private_boards.is_empty() {
                        div { class: "rounded-xl border border-accent/25 bg-panel/80 p-3.5 space-y-2.5",
                            div { class: "flex flex-wrap items-center justify-between gap-2",
                                div { class: "flex items-center gap-1.5 min-w-0",
                                    Ld { icon: LdLock, size: 13, class: "text-accent flex-shrink-0" }
                                    span { class: "text-xs font-semibold text-text",
                                        {t("Private boards")}
                                    }
                                    span { class: "px-1.5 py-0.5 rounded-full bg-surface border border-border text-[10px] font-medium text-text-muted",
                                        "{private_boards.len()}"
                                    }
                                }
                                span { class: "text-[11px] text-text-muted",
                                    {t("Unlisted boards you own, saved, or favorited — visible only to you.")}
                                }
                            }
                            if is_compact_dir {
                                div { class: "flex flex-wrap items-center gap-2",
                                    for (item, label, is_hidden) in private_boards.iter().cloned() {
                                        {
                                            let nav_id = item.b58.clone();
                                            let copy_id = item.b58.clone();
                                            let act_id = item.b58.clone();
                                            let dot_color = board_color_hex(&item.inst);
                                            let can_direct_unsave = !item.is_owner && item.is_saved && !item.is_fav && !is_hidden;
                                            let can_direct_unfav = !item.is_owner && !item.is_saved && item.is_fav && !is_hidden;
                                            let action_label = if can_direct_unsave {
                                                t("Remove from saved boards")
                                            } else if can_direct_unfav {
                                                t("Remove from favorites")
                                            } else if is_hidden {
                                                t("Unhide board")
                                            } else {
                                                t("Hide board locally")
                                            };
                                            rsx! {
                                                div {
                                                    key: "private-compact-{item.b58}",
                                                    class: if is_hidden {
                                                        "inline-flex items-center rounded-lg bg-surface/60 border border-border/70 border-dashed text-xs font-medium text-text-muted opacity-75 overflow-hidden max-w-full"
                                                    } else {
                                                        "inline-flex items-center rounded-lg bg-surface border border-border hover:border-accent/60 text-xs font-medium text-text overflow-hidden max-w-full transition-colors"
                                                    },
                                                    button {
                                                        r#type: "button",
                                                        class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 hover:bg-surface-hover cursor-pointer min-w-0 max-w-full",
                                                        title: "{item.b58}",
                                                        onclick: move |_| {
                                                            navigate_hash(&format!("/ib/{nav_id}"));
                                                        },
                                                        span {
                                                            class: "w-2 h-2 rounded-full flex-shrink-0",
                                                            style: "background-color: {dot_color};",
                                                        }
                                                        Ld { icon: LdLock, size: 11, class: "text-text-muted flex-shrink-0" }
                                                        if item.is_fav {
                                                            span { class: "text-[11px] leading-none flex-shrink-0", "⭐" }
                                                        }
                                                        span { class: "font-mono font-bold truncate", "{label}" }
                                                        if item.is_owner {
                                                            span { class: "px-1 py-0.5 rounded bg-amber-500/15 text-amber-500 text-[9px] font-semibold leading-none flex-shrink-0",
                                                                {t("Owner")}
                                                            }
                                                        }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-1.5 py-1.5 hover:bg-surface-hover text-text-muted hover:text-text border-l border-border/50 flex-shrink-0",
                                                        title: t("Copy board ID"),
                                                        aria_label: t("Copy board ID"),
                                                        onclick: move |_| {
                                                            crate::util::copy_to_clipboard(&copy_id);
                                                            crate::components::app::toasts::show(t("Board ID copied."));
                                                        },
                                                        Ld { icon: LdCopy, size: 11 }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: if is_hidden {
                                                            "px-1.5 py-1.5 hover:bg-accent/20 text-text-muted hover:text-accent border-l border-border/50 flex-shrink-0"
                                                        } else {
                                                            "px-1.5 py-1.5 hover:bg-red-500/20 text-text-muted hover:text-red-400 border-l border-border/50 flex-shrink-0"
                                                        },
                                                        title: "{action_label}",
                                                        aria_label: "{action_label}",
                                                        onclick: move |_| {
                                                            if can_direct_unsave {
                                                                toggle_ib_saved_board(&act_id);
                                                            } else if can_direct_unfav {
                                                                toggle_ib_favorite(&act_id);
                                                            } else {
                                                                toggle_ib_hidden(&act_id);
                                                            }
                                                        },
                                                        if is_hidden {
                                                            Ld { icon: LdEye, size: 11 }
                                                        } else if can_direct_unsave || can_direct_unfav {
                                                            Ld { icon: LdX, size: 11 }
                                                        } else {
                                                            Ld { icon: LdEyeOff, size: 11 }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                div { class: "space-y-2.5",
                                    for (item, label, is_hidden_local) in private_boards.iter().cloned() {
                                        {
                                            let b58 = item.b58.clone();
                                            let sid = short_id_b58(&item.inst);
                                            let dot_color = board_color_hex(&item.inst);
                                            let alias = prefs.aliases.get(&b58).cloned();
                                            let live_opt = live_boards.get(&item.inst).cloned();
                                            let heading = match &live_opt {
                                                Some(lb) if !lb.config.title.trim().is_empty() => {
                                                    format!("/{}/ · {}", lb.config.slug, lb.config.title)
                                                }
                                                Some(lb) if !lb.config.slug.trim().is_empty() => {
                                                    format!("/{}/", lb.config.slug)
                                                }
                                                _ => label.clone(),
                                            };
                                            let nav_id = b58.clone();
                                            let copy_bid = b58.clone();
                                            let fav_id = b58.clone();
                                            let save_id = b58.clone();
                                            let hide_id = b58.clone();
                                            let alias_id = b58.clone();
                                            let alias_cur = alias.clone().unwrap_or_default();
                                            let is_editing = editing_alias_for.read().as_deref() == Some(b58.as_str());
                                            rsx! {
                                                div {
                                                    key: "private-detail-{b58}",
                                                    class: if is_hidden_local {
                                                        "rounded-xl border border-dashed border-border bg-surface/60 p-3.5 opacity-75 space-y-2"
                                                    } else {
                                                        "rounded-xl border border-border bg-surface/80 hover:border-accent/60 p-3.5 transition-colors space-y-2"
                                                    },
                                                    div { class: "flex items-start justify-between gap-2 flex-wrap",
                                                        div { class: "min-w-0 flex-1 space-y-1",
                                                            div { class: "flex items-center gap-2 flex-wrap",
                                                                span {
                                                                    class: "w-2.5 h-2.5 rounded-full flex-shrink-0",
                                                                    style: "background-color: {dot_color};",
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "font-bold text-sm text-text hover:text-accent text-left cursor-pointer",
                                                                    onclick: move |_| {
                                                                        navigate_hash(&format!("/ib/{nav_id}"));
                                                                    },
                                                                    "{heading}"
                                                                }
                                                                if let Some(ref al) = alias {
                                                                    span { class: "px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-medium",
                                                                        "{al}"
                                                                    }
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "h-6 inline-flex items-center font-mono text-[11px] px-1.5 rounded bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors cursor-pointer",
                                                                    title: t("Copy board ID"),
                                                                    aria_label: t("Copy board ID"),
                                                                    onclick: move |_| {
                                                                        crate::util::copy_to_clipboard(&copy_bid);
                                                                        crate::components::app::toasts::show(t("Board ID copied."));
                                                                    },
                                                                    "{sid}"
                                                                }
                                                                span {
                                                                    class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-accent/10 border border-accent/30 text-accent text-[10px] font-semibold",
                                                                    title: t("Unlisted (invite-only by ID)"),
                                                                    Ld { icon: LdLock, size: 10 }
                                                                    span { {t("Private")} }
                                                                }
                                                                if item.is_owner {
                                                                    span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-500 text-[10px] font-semibold",
                                                                        {t("Owner")}
                                                                    }
                                                                }
                                                                if let Some(ref lb) = live_opt {
                                                                    match lb.config.effective_content_rating() {
                                                                        ContentRatingV2::Nsfw => rsx! {
                                                                            span { class: "px-1.5 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-400 text-[10px] font-semibold",
                                                                                "NSFW"
                                                                            }
                                                                        },
                                                                        ContentRatingV2::Spicy => rsx! {
                                                                            span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-amber-500 text-[10px] font-semibold",
                                                                                {t("Spicy")}
                                                                            }
                                                                        },
                                                                        ContentRatingV2::General | ContentRatingV2::Unset => rsx! {
                                                                            span { class: "px-1.5 py-0.5 rounded-full bg-panel border border-border text-emerald-500 text-[10px] font-medium",
                                                                                "SFW"
                                                                            }
                                                                        },
                                                                    }
                                                                }
                                                            }
                                                            if let Some(ref lb) = live_opt {
                                                                if !lb.config.description.trim().is_empty() {
                                                                    p { class: "text-xs text-text-muted line-clamp-2 break-words",
                                                                        "{lb.config.description}"
                                                                    }
                                                                }
                                                            } else {
                                                                p { class: "text-[11px] text-text-muted",
                                                                    {t("Open to load latest threads from Freenet.")}
                                                                }
                                                            }
                                                        }
                                                        div { class: "flex items-center gap-1.5 flex-shrink-0",
                                                            if !item.is_owner {
                                                                button {
                                                                    r#type: "button",
                                                                    class: if item.is_saved {
                                                                        "h-6 inline-flex items-center gap-1 px-2 rounded-md bg-accent/15 border border-accent/40 text-[11px] font-medium text-accent cursor-pointer"
                                                                    } else {
                                                                        "h-6 inline-flex items-center gap-1 px-2 rounded-md bg-panel hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text cursor-pointer"
                                                                    },
                                                                    title: if item.is_saved { t("Remove from saved boards") } else { t("Save board") },
                                                                    aria_label: if item.is_saved { t("Remove from saved boards") } else { t("Save board") },
                                                                    onclick: move |_| {
                                                                        toggle_ib_saved_board(&save_id);
                                                                    },
                                                                    Ld { icon: LdBookmark, size: 11 }
                                                                    span { class: "hidden sm:inline", {if item.is_saved { t("Saved") } else { t("Save board") }} }
                                                                }
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: if item.is_fav {
                                                                    "h-6 w-6 inline-flex items-center justify-center rounded-md bg-amber-500/15 border border-amber-500/40 text-amber-400 cursor-pointer"
                                                                } else {
                                                                    "h-6 w-6 inline-flex items-center justify-center rounded-md bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text cursor-pointer"
                                                                },
                                                                title: t("Toggle favorite"),
                                                                aria_label: t("Toggle favorite"),
                                                                onclick: move |_| toggle_ib_favorite(&fav_id),
                                                                Ld { icon: LdStar, size: 12 }
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "h-6 inline-flex items-center justify-center px-2 rounded-md bg-panel hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text cursor-pointer",
                                                                onclick: move |_| {
                                                                    if is_editing {
                                                                        editing_alias_for.set(None);
                                                                    } else {
                                                                        alias_draft.set(alias_cur.clone());
                                                                        editing_alias_for.set(Some(alias_id.clone()));
                                                                    }
                                                                },
                                                                {t("Alias")}
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: if is_hidden_local {
                                                                    "h-6 w-6 inline-flex items-center justify-center rounded-md bg-accent/15 border border-accent/40 text-accent cursor-pointer"
                                                                } else {
                                                                    "h-6 w-6 inline-flex items-center justify-center rounded-md bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text cursor-pointer"
                                                                },
                                                                title: if is_hidden_local { t("Unhide board") } else { t("Hide board locally") },
                                                                aria_label: if is_hidden_local { t("Unhide board") } else { t("Hide board locally") },
                                                                onclick: move |_| toggle_ib_hidden(&hide_id),
                                                                Ld { icon: LdEyeOff, size: 12 }
                                                            }
                                                        }
                                                    }
                                                    if is_editing {
                                                        {
                                                            let save_alias_id = b58.clone();
                                                            rsx! {
                                                                div { class: "flex items-center gap-2 pt-1",
                                                                    input {
                                                                        r#type: "text",
                                                                        class: "flex-1 h-8 px-2.5 rounded-lg bg-panel border border-border text-xs text-text",
                                                                        placeholder: t("Local label (only on this device)…"),
                                                                        value: "{alias_draft}",
                                                                        oninput: move |e| alias_draft.set(e.value()),
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "h-8 px-3 rounded-lg bg-accent text-white text-xs font-medium",
                                                                        onclick: move |_| {
                                                                            set_ib_alias(&save_alias_id, alias_draft.peek().clone());
                                                                            editing_alias_for.set(None);
                                                                        },
                                                                        {t("Save")}
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if let Some(ref lb) = live_opt {
                                                        {
                                                            let shown_threads = lb.threads.len() as u32;
                                                            let shown_replies: u32 = lb.threads.values().map(|t| t.reply_count).sum();
                                                            let expired = is_canary_expired(
                                                                lb.presidio.last_heartbeat_ms,
                                                                lb.config.canary_window_days,
                                                                now,
                                                            );
                                                            rsx! {
                                                                div { class: "flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-text-muted pt-1 border-t border-border/50",
                                                                    span {
                                                                        {tf("{threads} threads · {replies} replies", &[("threads", &shown_threads.to_string()), ("replies", &shown_replies.to_string())])}
                                                                    }
                                                                    span {
                                                                        {tf("Retention: max {n} threads", &[("n", &lb.config.max_threads.to_string())])}
                                                                    }
                                                                    span {
                                                                        {tf("PoW {r}/{t}b", &[("r", &lb.config.pow_bits_reply.to_string()), ("t", &lb.config.pow_bits_thread.to_string())])}
                                                                    }
                                                                    if lb.config.owner_stepped_down {
                                                                        span { class: "text-amber-500 font-medium", {t("Owner stepped down · Fork recommended")} }
                                                                    } else if lb.is_media_frozen() {
                                                                        span { class: "text-red-400 font-medium", {t("Media frozen (presidio needed)")} }
                                                                    } else if expired {
                                                                        span { class: "text-amber-500 font-medium", {t("Canary overdue (unattended)")} }
                                                                    } else {
                                                                        span { class: "text-emerald-500 font-medium",
                                                                            {tf("Presidio active (Epoch #{ep})", &[("ep", &lb.presidio.epoch.to_string())])}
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
                                }
                            }
                        }
                    }

                    // Section heading when both Private boards and Public boards are shown
                    if !private_boards.is_empty() && !visible_entries.is_empty() {
                        div { class: "flex items-center gap-1.5 text-xs font-semibold text-text-muted px-0.5 pt-1",
                            Ld { icon: LdGlobe, size: 13 }
                            span { {t("Public boards")} }
                        }
                    }

                    // Board list
                    {
                        let ib_dir_loading = *IB_DIRECTORY_LOADING.read();
                        let ib_dir_migrating = *IB_DIRECTORY_MIGRATING.read();
                        if visible_entries.is_empty() && deboosted_entries.is_empty() && private_boards.is_empty() {
                            if ib_dir_migrating {
                                rsx! {
                                    div { class: "rounded-xl border border-sky-500/40 bg-sky-500/10 p-8 text-center space-y-2",
                                        div { class: "inline-flex items-center justify-center gap-2 text-sm font-medium text-info-fg",
                                            Ld { icon: LdRefreshCw, size: 15, class: "animate-spin" }
                                            span { {t("Updating imageboards directory…")} }
                                        }
                                        p { class: "text-xs text-text-muted max-w-md mx-auto",
                                            {t("Automatically importing imageboards from the previous contract version. No need to refresh — they will appear automatically.")}
                                        }
                                    }
                                }
                            } else if !dir_synced || ib_dir_loading {
                                rsx! {
                                    div { class: "rounded-xl border border-border bg-panel p-8 text-center space-y-2",
                                        div { class: "inline-flex items-center justify-center gap-2 text-sm text-text-muted",
                                            Ld { icon: LdRefreshCw, size: 14, class: "animate-spin" }
                                            span { {t("Loading imageboards from Freenet…")} }
                                        }
                                    }
                                }
                            } else {
                                rsx! {
                                    div { class: "rounded-xl border border-dashed border-border bg-panel p-8 text-center space-y-3",
                                        p { class: "text-sm font-medium text-text",
                                            {t("No imageboards discovered yet.")}
                                        }
                                        p { class: "text-xs text-text-muted",
                                            {t("Create the first one above or paste a Board ID to open it directly.")}
                                        }
                                        div { class: "pt-1",
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors cursor-pointer",
                                                onclick: move |_| {
                                                    suggested_origin_slug.set(None);
                                                    show_create.set(true);
                                                },
                                                Ld { icon: LdPlus, size: 14 }
                                                span { {t("New Imageboard")} }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            rsx! {}
                        }
                    }
                    if !visible_entries.is_empty() && is_compact_dir {
                        div { class: "rounded-xl border border-border bg-panel/70 p-3 flex flex-wrap items-center gap-2",
                            for (live_inst, entry, pow_eval) in visible_entries {
                                {
                                    let b58 = bs58::encode(live_inst).into_string();
                                    let sid = short_id_b58(&live_inst);
                                    let dot_color = board_color_hex(&live_inst);
                                    let is_fav = prefs.favorites.contains(&b58);
                                    let is_hidden_local = prefs.hidden_boards.contains(&b58);
                                    let alias = prefs.aliases.get(&b58).cloned();
                                    let is_homonym = slug_counts.get(&entry.slug).copied().unwrap_or(0) > 1;
                                    let expired = is_canary_expired(entry.last_heartbeat_ms, entry.canary_window_days, now);
                                    let (shown_threads, shown_replies, stepped_down, rating) = match live_boards.get(&live_inst) {
                                        Some(lb) => (
                                            lb.threads.len() as u32,
                                            lb.threads.values().map(|t| t.reply_count).sum::<u32>(),
                                            entry.owner_stepped_down || lb.config.owner_stepped_down,
                                            lb.config.effective_content_rating(),
                                        ),
                                        None => (
                                            entry.thread_count,
                                            entry.reply_count,
                                            entry.owner_stepped_down,
                                            entry.effective_content_rating(),
                                        ),
                                    };
                                    let nav_id = b58.clone();
                                    let counts_str = tf(
                                        "{threads} threads · {replies} replies",
                                        &[
                                            ("threads", &shown_threads.to_string()),
                                            ("replies", &shown_replies.to_string()),
                                        ],
                                    );
                                    let mut tooltip = if entry.title.trim().is_empty() {
                                        format!("/{}/", entry.slug)
                                    } else {
                                        format!("/{}/ · {}", entry.slug, entry.title.trim())
                                    };
                                    if !entry.description.trim().is_empty() {
                                        tooltip.push_str(" — ");
                                        tooltip.push_str(entry.description.trim());
                                    }
                                    tooltip.push_str(" (");
                                    tooltip.push_str(&counts_str);
                                    tooltip.push(')');
                                    if stepped_down {
                                        tooltip.push_str(" · ");
                                        tooltip.push_str(&t("Owner left"));
                                    }
                                    if pow_eval.status == PowSignalStatus::Contested {
                                        tooltip.push_str(" · ");
                                        tooltip.push_str(&t("Contested"));
                                    } else if pow_eval.status == PowSignalStatus::Deboosted {
                                        tooltip.push_str(" · ");
                                        tooltip.push_str(&t("Deboosted"));
                                    }
                                    let dimmed = stepped_down || entry.media_frozen || expired || is_hidden_local;
                                    let pill_class = match (rating, dimmed) {
                                        (ContentRatingV2::Nsfw, true) => {
                                            "inline-flex items-center rounded-lg border border-dashed border-red-500/40 bg-red-500/5 opacity-70 transition-colors overflow-hidden max-w-full"
                                        }
                                        (ContentRatingV2::Nsfw, false) => {
                                            "inline-flex items-center rounded-lg border border-red-500/35 bg-red-500/5 hover:border-red-500/60 transition-colors overflow-hidden max-w-full"
                                        }
                                        (ContentRatingV2::Spicy, true) => {
                                            "inline-flex items-center rounded-lg border border-dashed border-amber-500/40 bg-amber-500/5 opacity-70 transition-colors overflow-hidden max-w-full"
                                        }
                                        (ContentRatingV2::Spicy, false) => {
                                            "inline-flex items-center rounded-lg border border-amber-500/35 bg-amber-500/5 hover:border-amber-500/60 transition-colors overflow-hidden max-w-full"
                                        }
                                        (_, true) => {
                                            "inline-flex items-center rounded-lg border border-dashed border-border bg-surface/60 opacity-70 transition-colors overflow-hidden max-w-full"
                                        }
                                        (_, false) => {
                                            "inline-flex items-center rounded-lg border border-border bg-surface hover:border-accent/60 transition-colors overflow-hidden max-w-full"
                                        }
                                    };
                                    rsx! {
                                        div {
                                            key: "ib-dir-compact-{b58}",
                                            class: "{pill_class}",
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 hover:bg-surface-hover text-xs sm:text-sm cursor-pointer min-w-0 max-w-full transition-colors",
                                                title: "{tooltip}",
                                                onclick: move |_| {
                                                    navigate_hash(&format!("/ib/{nav_id}"));
                                                },
                                                span {
                                                    class: "w-2 h-2 rounded-full flex-shrink-0",
                                                    style: "background-color: {dot_color};",
                                                }
                                                if is_fav {
                                                    span { class: "text-[11px] leading-none flex-shrink-0", "⭐" }
                                                }
                                                span { class: "font-mono font-bold text-text truncate",
                                                    "/{entry.slug}/"
                                                }
                                                if is_homonym {
                                                    span { class: "font-mono text-[10px] px-1 py-0.5 rounded bg-accent/15 text-accent leading-none flex-shrink-0",
                                                        "{sid}"
                                                    }
                                                }
                                                if let Some(ref al) = alias {
                                                    span { class: "text-[10px] px-1.5 py-0.5 rounded-full bg-accent/15 text-accent font-medium truncate max-w-[110px] leading-none",
                                                        "{al}"
                                                    }
                                                }
                                                if matches!(rating, ContentRatingV2::Nsfw) {
                                                    span { class: "px-1 py-0.5 rounded bg-red-500/15 text-red-400 text-[9px] font-bold leading-none flex-shrink-0",
                                                        "NSFW"
                                                    }
                                                } else if matches!(rating, ContentRatingV2::Spicy) {
                                                    span { class: "px-1 py-0.5 rounded bg-amber-500/15 text-amber-500 text-[9px] font-bold leading-none flex-shrink-0",
                                                        {t("Spicy")}
                                                    }
                                                }
                                                if stepped_down {
                                                    span { class: "px-1 py-0.5 rounded bg-amber-500/15 text-amber-500 text-[9px] font-semibold leading-none flex-shrink-0",
                                                        {t("Owner left")}
                                                    }
                                                }
                                                if pow_eval.status == PowSignalStatus::Contested {
                                                    span {
                                                        class: "px-1 py-0.5 rounded bg-amber-500/15 text-amber-500 text-[9px] font-semibold leading-none flex-shrink-0",
                                                        title: pow_signal_tooltip(&pow_eval),
                                                        {t("Contested")}
                                                    }
                                                } else if pow_eval.status == PowSignalStatus::Deboosted {
                                                    span {
                                                        class: "px-1 py-0.5 rounded bg-red-500/15 text-red-400 text-[9px] font-semibold leading-none flex-shrink-0",
                                                        title: pow_signal_tooltip(&pow_eval),
                                                        {t("Deboosted")}
                                                    }
                                                }
                                            }
                                            if stepped_down {
                                                {
                                                    let forget_b58 = b58.clone();
                                                    let confirming_forget = confirm_forget_for.read().as_deref() == Some(b58.as_str());
                                                    rsx! {
                                                        if confirming_forget {
                                                            div { class: "inline-flex items-center gap-1 px-1.5 py-1 border-l border-border/50 bg-panel/60 flex-shrink-0",
                                                                button {
                                                                    r#type: "button",
                                                                    class: "h-5 px-1.5 rounded bg-surface border border-border text-[10px] text-text",
                                                                    onclick: move |_| confirm_forget_for.set(None),
                                                                    {t("Cancel")}
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "h-5 px-1.5 rounded bg-red-500 hover:bg-red-600 text-white text-[10px] font-semibold",
                                                                    onclick: move |_| {
                                                                        forget_ib_board_permanently(live_inst);
                                                                        confirm_forget_for.set(None);
                                                                        crate::components::app::toasts::show(t("Board permanently removed from your list."));
                                                                    },
                                                                    {t("Confirm")}
                                                                }
                                                            }
                                                        } else {
                                                            button {
                                                                r#type: "button",
                                                                class: "px-2 py-1.5 hover:bg-red-500/20 text-text-muted hover:text-red-400 border-l border-border/50 flex-shrink-0 transition-colors",
                                                                title: t("Remove permanently from your list"),
                                                                aria_label: t("Remove permanently from your list"),
                                                                onclick: move |_| confirm_forget_for.set(Some(forget_b58.clone())),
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
                            if q.is_empty() {
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-dashed border-accent/50 bg-accent/5 hover:bg-accent/15 hover:border-accent text-xs sm:text-sm font-mono font-semibold text-accent transition-colors cursor-pointer",
                                    title: t("Create your own imageboard"),
                                    aria_label: t("Create your own imageboard"),
                                    onclick: move |_| {
                                        suggested_origin_slug.set(None);
                                        show_create.set(true);
                                    },
                                    Ld { icon: LdPlus, size: 13 }
                                    span { {t("/your-slug/")} }
                                }
                            }
                        }
                    } else if !visible_entries.is_empty() {
                        div { class: "space-y-2.5",
                            for (live_inst, entry, pow_eval) in visible_entries {
                                {
                                    let b58 = bs58::encode(live_inst).into_string();
                                    let sid = short_id_b58(&live_inst);
                                    let dot_color = board_color_hex(&live_inst);
                                    let is_fav = prefs.favorites.contains(&b58);
                                    let is_hidden_local = prefs.hidden_boards.contains(&b58);
                                    let alias = prefs.aliases.get(&b58).cloned();
                                    let is_homonym = slug_counts.get(&entry.slug).copied().unwrap_or(0) > 1;
                                    let expired = is_canary_expired(entry.last_heartbeat_ms, entry.canary_window_days, now);
                                    let (shown_threads, shown_replies, stepped_down, rating, has_rules) = match live_boards.get(&live_inst) {
                                        Some(lb) => (
                                            lb.threads.len() as u32,
                                            lb.threads.values().map(|t| t.reply_count).sum::<u32>(),
                                            entry.owner_stepped_down || lb.config.owner_stepped_down,
                                            lb.config.effective_content_rating(),
                                            !lb.config.rules.trim().is_empty(),
                                        ),
                                        None => (
                                            entry.thread_count,
                                            entry.reply_count,
                                            entry.owner_stepped_down,
                                            entry.effective_content_rating(),
                                            entry.has_rules,
                                        ),
                                    };
                                    let nav_id = b58.clone();
                                    let fav_id = b58.clone();
                                    let hide_id = b58.clone();
                                    let alias_id = b58.clone();
                                    let alias_cur = alias.clone().unwrap_or_default();
                                    let age_label = format_age_short(entry.created_at_ms, now);
                                    let is_editing = editing_alias_for.read().as_deref() == Some(b58.as_str());
                                    rsx! {
                                        div {
                                            key: "ib-dir-{b58}",
                                            class: if entry.media_frozen || expired {
                                                "rounded-xl border border-border bg-panel/60 p-3.5 opacity-75 space-y-2"
                                            } else {
                                                "rounded-xl border border-border bg-panel hover:border-accent/60 p-3.5 transition-colors space-y-2"
                                            },
                                            div { class: "flex items-start justify-between gap-2 flex-wrap",
                                                div { class: "min-w-0 flex-1 space-y-1",
                                                    div { class: "flex items-center gap-2 flex-wrap",
                                                        span {
                                                            class: "w-2.5 h-2.5 rounded-full flex-shrink-0",
                                                            style: "background-color: {dot_color};",
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "font-bold text-sm text-text hover:text-accent text-left",
                                                            onclick: move |_| {
                                                                navigate_hash(&format!("/ib/{nav_id}"));
                                                            },
                                                            "/{entry.slug}/ · {entry.title}"
                                                        }
                                                        if let Some(ref al) = alias {
                                                            span { class: "px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-medium",
                                                                "{al}"
                                                            }
                                                        }
                                                        {
                                                            let copy_bid = b58.clone();
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    class: if is_homonym {
                                                                        "h-6 inline-flex items-center font-mono text-[11px] px-1.5 rounded bg-accent/15 hover:bg-accent/25 border border-accent/40 text-accent transition-colors cursor-pointer"
                                                                    } else {
                                                                        "h-6 inline-flex items-center font-mono text-[11px] px-1.5 rounded bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors cursor-pointer"
                                                                    },
                                                                    title: t("Copy board ID"),
                                                                    aria_label: t("Copy board ID"),
                                                                    onclick: move |_| {
                                                                        crate::util::copy_to_clipboard(&copy_bid);
                                                                        crate::components::app::toasts::show(t("Board ID copied."));
                                                                    },
                                                                    "{sid}"
                                                                }
                                                            }
                                                        }
                                                        match rating {
                                                            ContentRatingV2::Nsfw => rsx! {
                                                                span { class: "px-1.5 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-400 text-[10px] font-semibold",
                                                                    "NSFW"
                                                                }
                                                            },
                                                            ContentRatingV2::Spicy => rsx! {
                                                                span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-amber-500 text-[10px] font-semibold",
                                                                    {t("Spicy")}
                                                                }
                                                            },
                                                            ContentRatingV2::General | ContentRatingV2::Unset => rsx! {
                                                                span { class: "px-1.5 py-0.5 rounded-full bg-surface border border-border text-emerald-500 text-[10px] font-medium",
                                                                    "SFW"
                                                                }
                                                            },
                                                        }
                                                        if has_rules {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-surface border border-border text-text-muted text-[10px]",
                                                                {t("Rules")}
                                                            }
                                                        }
                                                        if stepped_down {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-500 text-[10px] font-semibold",
                                                                {t("Owner left")}
                                                            }
                                                        }
                                                        if pow_eval.status == PowSignalStatus::Contested {
                                                            span {
                                                                class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-500 text-[10px] font-semibold",
                                                                title: pow_signal_tooltip(&pow_eval),
                                                                Ld { icon: LdTriangleAlert, size: 10 }
                                                                span { {t("Contested")} }
                                                            }
                                                        } else if pow_eval.status == PowSignalStatus::Deboosted {
                                                            span {
                                                                class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-red-500/15 border border-red-500/35 text-red-400 text-[10px] font-semibold",
                                                                title: pow_signal_tooltip(&pow_eval),
                                                                Ld { icon: LdTriangleAlert, size: 10 }
                                                                span { {t("Deboosted")} }
                                                            }
                                                        }
                                                        if let Some(orig) = entry.fork_of {
                                                            span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface border border-border text-[10px] text-text-muted",
                                                                Ld { icon: LdGitFork, size: 10 }
                                                                {tf("Fork of {id}", &[("id", &short_id_b58(&orig))])}
                                                            }
                                                        }
                                                        span { class: "text-[11px] text-text-muted", "{age_label}" }
                                                    }
                                                    if !entry.description.is_empty() {
                                                        p { class: "text-xs text-text-muted line-clamp-2 break-words", "{entry.description}" }
                                                    }
                                                }
                                                div { class: "flex items-center gap-1.5 flex-shrink-0",
                                                    button {
                                                        r#type: "button",
                                                        class: if is_fav {
                                                            "h-6 w-6 inline-flex items-center justify-center rounded-md bg-amber-500/15 border border-amber-500/40 text-amber-400"
                                                        } else {
                                                            "h-6 w-6 inline-flex items-center justify-center rounded-md bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text"
                                                        },
                                                        title: t("Toggle favorite"),
                                                        aria_label: t("Toggle favorite"),
                                                        onclick: move |_| toggle_ib_favorite(&fav_id),
                                                        Ld { icon: LdStar, size: 12 }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "h-6 inline-flex items-center justify-center px-2 rounded-md bg-surface hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text",
                                                        onclick: move |_| {
                                                            if is_editing {
                                                                editing_alias_for.set(None);
                                                            } else {
                                                                alias_draft.set(alias_cur.clone());
                                                                editing_alias_for.set(Some(alias_id.clone()));
                                                            }
                                                        },
                                                        {t("Alias")}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: if is_hidden_local {
                                                            "h-6 w-6 inline-flex items-center justify-center rounded-md bg-accent/15 border border-accent/40 text-accent"
                                                        } else {
                                                            "h-6 w-6 inline-flex items-center justify-center rounded-md bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text"
                                                        },
                                                        title: if is_hidden_local { t("Unhide board") } else { t("Hide board locally") },
                                                        aria_label: if is_hidden_local { t("Unhide board") } else { t("Hide board locally") },
                                                        onclick: move |_| toggle_ib_hidden(&hide_id),
                                                        Ld { icon: LdEyeOff, size: 12 }
                                                    }
                                                    if stepped_down {
                                                        {
                                                            let forget_b58 = b58.clone();
                                                            let confirming_forget = confirm_forget_for.read().as_deref() == Some(b58.as_str());
                                                            rsx! {
                                                                if confirming_forget {
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "h-6 px-2 rounded-md bg-surface border border-border text-[11px] text-text",
                                                                        onclick: move |_| confirm_forget_for.set(None),
                                                                        {t("Cancel")}
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "h-6 px-2 rounded-md bg-red-500 hover:bg-red-600 text-white text-[11px] font-semibold",
                                                                        onclick: move |_| {
                                                                            forget_ib_board_permanently(live_inst);
                                                                            confirm_forget_for.set(None);
                                                                            crate::components::app::toasts::show(t("Board permanently removed from your list."));
                                                                        },
                                                                        {t("Confirm")}
                                                                    }
                                                                } else {
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "h-6 inline-flex items-center gap-1 px-2 rounded-md bg-red-500/10 hover:bg-red-500/20 border border-red-500/30 text-[11px] text-red-400",
                                                                        title: t("Remove permanently from your list"),
                                                                        aria_label: t("Remove permanently from your list"),
                                                                        onclick: move |_| confirm_forget_for.set(Some(forget_b58.clone())),
                                                                        Ld { icon: LdTrash2, size: 11 }
                                                                        span { class: "hidden sm:inline", {t("Remove permanently")} }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if is_editing {
                                                {
                                                    let save_id = b58.clone();
                                                    rsx! {
                                                        div { class: "flex items-center gap-2 pt-1",
                                                            input {
                                                                r#type: "text",
                                                                class: "flex-1 h-8 px-2.5 rounded-lg bg-surface border border-border text-xs text-text",
                                                                placeholder: t("Local label (only on this device)…"),
                                                                value: "{alias_draft}",
                                                                oninput: move |e| alias_draft.set(e.value()),
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "h-8 px-3 rounded-lg bg-accent text-white text-xs font-medium",
                                                                onclick: move |_| {
                                                                    set_ib_alias(&save_id, alias_draft.peek().clone());
                                                                    editing_alias_for.set(None);
                                                                },
                                                                {t("Save")}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            div { class: "flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-text-muted pt-1 border-t border-border/50",
                                                span {
                                                    {tf("{threads} threads · {replies} replies", &[("threads", &shown_threads.to_string()), ("replies", &shown_replies.to_string())])}
                                                }
                                                span {
                                                    {tf("Retention: max {n} threads", &[("n", &entry.max_threads.to_string())])}
                                                }
                                                span {
                                                    {tf("PoW {r}/{t}b", &[("r", &entry.pow_bits_reply.to_string()), ("t", &entry.pow_bits_thread.to_string())])}
                                                }
                                                if stepped_down {
                                                    span { class: "text-amber-500 font-medium", {t("Owner stepped down · Fork recommended")} }
                                                } else if entry.media_frozen {
                                                    span { class: "text-red-400 font-medium", {t("Media frozen (presidio needed)")} }
                                                } else if expired {
                                                    span { class: "text-amber-500 font-medium", {t("Canary overdue (unattended)")} }
                                                } else {
                                                    span { class: "text-emerald-500 font-medium",
                                                        {tf("Presidio active (Epoch #{ep})", &[("ep", &entry.presidio_epoch.to_string())])}
                                                    }
                                                }
                                                div { class: "ms-auto",
                                                    IbPowSignalActions {
                                                        target_id: live_inst,
                                                        eval: pow_eval,
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Popular Threads box (4chan-style discovery across public boards,
                    // positioned above "Start a missing board:" with independent Worksafe-by-default options).
                    if total_dir_boards > 0 && q.is_empty() {
                        div { class: "rounded-xl border border-border bg-panel/70 p-3.5 space-y-3",
                            div { class: "flex items-center justify-between gap-2",
                                div { class: "flex items-center gap-2 min-w-0",
                                    Ld { icon: LdFlame, size: 15, class: "text-accent flex-shrink-0" }
                                    h2 { class: "text-sm font-semibold text-text truncate",
                                        {t("Popular Threads")}
                                    }
                                    match popular_filter {
                                        IbPopularThreadsFilter::WorksafeOnly => rsx! {},
                                        IbPopularThreadsFilter::WorksafeAndSpicy => rsx! {
                                            span { class: "px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-500/15 text-amber-400 border border-amber-500/30 flex-shrink-0",
                                                {t("Worksafe + Spicy")}
                                            }
                                        },
                                        IbPopularThreadsFilter::NsfwOnly => rsx! {
                                            span { class: "px-1.5 py-0.5 rounded text-[10px] font-medium bg-red-500/15 text-red-400 border border-red-500/30 flex-shrink-0",
                                                {t("NSFW Only")}
                                            }
                                        },
                                        IbPopularThreadsFilter::All => rsx! {
                                            span { class: "px-1.5 py-0.5 rounded text-[10px] font-medium bg-surface text-text-muted border border-border flex-shrink-0",
                                                {t("All Content")}
                                            }
                                        },
                                    }
                                }
                                div { class: "relative flex-shrink-0",
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-text-muted hover:text-text transition-colors cursor-pointer",
                                        aria_expanded: *show_popular_options.read(),
                                        aria_haspopup: "menu",
                                        onclick: move |evt| {
                                            evt.stop_propagation();
                                            let cur = *show_popular_options.peek();
                                            show_popular_options.set(!cur);
                                        },
                                        span { {t("Options")} }
                                        Ld { icon: LdChevronDown, size: 13 }
                                    }
                                    if *show_popular_options.read() {
                                        div {
                                            class: "fixed inset-0 z-40",
                                            onclick: move |evt| {
                                                evt.stop_propagation();
                                                show_popular_options.set(false);
                                            },
                                        }
                                        div {
                                            class: "absolute right-0 mt-1.5 w-56 rounded-xl border border-border bg-panel shadow-xl py-1 z-50",
                                            role: "menu",
                                            for (opt_val, opt_label) in [
                                                (IbPopularThreadsFilter::WorksafeOnly, t("Show Worksafe Content Only")),
                                                (IbPopularThreadsFilter::WorksafeAndSpicy, t("Show Worksafe + Spicy")),
                                                (IbPopularThreadsFilter::NsfwOnly, t("Show NSFW Content Only")),
                                                (IbPopularThreadsFilter::All, t("Show All Content")),
                                            ] {
                                                {
                                                    let selected = popular_filter == opt_val;
                                                    rsx! {
                                                        button {
                                                            key: "{opt_label}",
                                                            r#type: "button",
                                                            role: "menuitemradio",
                                                            aria_checked: selected,
                                                            class: if selected {
                                                                "w-full px-3 py-1.5 text-left text-xs font-medium text-accent bg-accent/10 flex items-center gap-2 cursor-pointer"
                                                            } else {
                                                                "w-full px-3 py-1.5 text-left text-xs text-text hover:bg-surface-hover flex items-center gap-2 cursor-pointer"
                                                            },
                                                            onclick: move |evt| {
                                                                evt.stop_propagation();
                                                                set_ib_popular_threads_filter(opt_val);
                                                                show_popular_options.set(false);
                                                            },
                                                            span { class: "w-3.5 flex items-center justify-center flex-shrink-0",
                                                                if selected {
                                                                    Ld { icon: LdCheck, size: 13, class: "text-accent" }
                                                                }
                                                            }
                                                            span { class: "truncate", "{opt_label}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if popular_threads.is_empty() {
                                p { class: "text-xs text-text-muted text-center py-4",
                                    {t("No popular threads match this filter yet.")}
                                }
                            } else {
                                div { class: "grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2.5",
                                    for card in popular_threads {
                                        {
                                            let nav_route = format!(
                                                "/ib/{}/thread/{}",
                                                card.board_b58, card.thread_b58
                                            );
                                            let full_heading = if !card.subject.is_empty() {
                                                card.subject.clone()
                                            } else {
                                                card.excerpt.clone()
                                            };
                                            let replies_title = tf(
                                                "{n} replies",
                                                &[("n", &card.reply_count.to_string())],
                                            );
                                            let rating_badge = match card.board_rating {
                                                ContentRatingV2::Nsfw => Some(("NSFW", "bg-red-500/15 text-red-400 border-red-500/30")),
                                                ContentRatingV2::Spicy => Some(("Spicy", "bg-amber-500/15 text-amber-400 border-amber-500/30")),
                                                _ if card.is_nsfw_post => Some(("NSFW", "bg-red-500/15 text-red-400 border-red-500/30")),
                                                _ => None,
                                            };
                                            rsx! {
                                                button {
                                                    key: "pop-{card.board_b58}-{card.thread_b58}",
                                                    r#type: "button",
                                                    class: "group flex flex-col rounded-xl border border-border bg-surface/70 hover:border-accent/60 hover:bg-surface transition-colors overflow-hidden text-left cursor-pointer",
                                                    onclick: move |_| navigate_hash(&nav_route),
                                                    div { class: "px-2 py-1.5 flex items-center justify-between gap-1 min-w-0",
                                                        div { class: "flex items-center gap-1.5 min-w-0",
                                                            span {
                                                                class: "w-2 h-2 rounded-full flex-shrink-0",
                                                                style: "background-color: {card.board_color}",
                                                            }
                                                            span {
                                                                class: "text-[11px] font-semibold text-text truncate min-w-0",
                                                                title: "/{card.board_slug}/ · {card.board_title}",
                                                                "/{card.board_slug}/"
                                                            }
                                                        }
                                                        div { class: "flex items-center gap-1 flex-shrink-0",
                                                            if let Some((badge_txt, badge_cls)) = rating_badge {
                                                                span { class: "px-1 py-0.5 rounded text-[9px] font-semibold border leading-none {badge_cls}",
                                                                    "{badge_txt}"
                                                                }
                                                            }
                                                            span {
                                                                class: "inline-flex items-center gap-0.5 text-[10px] text-text-muted tabular-nums",
                                                                title: "{replies_title}",
                                                                Ld { icon: LdMessageSquare, size: 10 }
                                                                span { "{card.reply_count}" }
                                                            }
                                                        }
                                                    }
                                                    if card.has_media {
                                                        div { class: "relative w-full h-24 sm:h-28 bg-black/25 sm:bg-black/15 sm:px-2 sm:py-1.5 overflow-hidden flex items-center justify-center",
                                                            if card.is_quarantined {
                                                                div { class: "flex flex-col items-center justify-center gap-1 px-2 text-center text-amber-400",
                                                                    Ld { icon: LdShieldAlert, size: 16 }
                                                                    span { class: "text-[10px] font-medium", {t("Media quarantined")} }
                                                                }
                                                            } else if card.is_spoiler {
                                                                div { class: "flex flex-col items-center justify-center gap-1 px-2 text-center text-text-muted",
                                                                    Ld { icon: LdEyeOff, size: 16 }
                                                                    span { class: "text-[10px] font-semibold uppercase tracking-wide", {t("Spoiler")} }
                                                                }
                                                            } else if let Some(ref url) = card.thumb_data_url {
                                                                img {
                                                                    src: "{url}",
                                                                    alt: "{full_heading}",
                                                                    loading: "lazy",
                                                                    class: "w-full h-full object-cover sm:w-auto sm:h-auto sm:max-w-[155px] sm:max-h-full sm:object-contain sm:rounded group-hover:scale-[1.02] transition-transform",
                                                                }
                                                                if card.is_video {
                                                                    span { class: "absolute bottom-1 right-1 inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-black/75 text-white text-[9px] font-semibold",
                                                                        Ld { icon: LdFilm, size: 10 }
                                                                        span { "VIDEO" }
                                                                    }
                                                                }
                                                            } else {
                                                                div { class: "flex flex-col items-center justify-center gap-1 text-text-muted/70",
                                                                    if card.is_video {
                                                                        Ld { icon: LdFilm, size: 18 }
                                                                    } else {
                                                                        Ld { icon: LdImage, size: 18 }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    div { class: "p-2 space-y-0.5 min-w-0",
                                                        if !card.subject.is_empty() {
                                                            span {
                                                                class: "block text-xs font-semibold text-text line-clamp-2 break-words leading-snug",
                                                                title: "{card.subject}",
                                                                "{card.subject}"
                                                            }
                                                            if !card.excerpt.is_empty() {
                                                                span {
                                                                    class: "hidden sm:line-clamp-1 text-[11px] text-text-muted break-words leading-snug",
                                                                    title: "{card.excerpt}",
                                                                    "{card.excerpt}"
                                                                }
                                                            }
                                                        } else if !card.excerpt.is_empty() {
                                                            span {
                                                                class: if card.has_media {
                                                                    "block text-[11px] text-text-muted line-clamp-2 break-words leading-snug"
                                                                } else {
                                                                    "block text-[11px] text-text-muted line-clamp-3 break-words leading-snug"
                                                                },
                                                                title: "{card.excerpt}",
                                                                "{card.excerpt}"
                                                            }
                                                        } else if card.is_spoiler {
                                                            span { class: "block text-[11px] italic text-text-muted line-clamp-2",
                                                                {t("Spoiler hidden — open thread to view")}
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
                    }

                    // Suggested missing topic chips (shown while directory has < 10 boards and no active search)
                    if total_dir_boards < 10 && q.is_empty() {
                        {
                            let curated: [(&str, String); 6] = [
                                ("tech", t("Technology & P2P")),
                                ("art", t("Art & Illustration")),
                                ("photo", t("Photography")),
                                ("music", t("Music")),
                                ("games", t("Video Games")),
                                ("news", t("News & World")),
                            ];
                            let missing: Vec<(&str, String)> = curated
                                .into_iter()
                                .filter(|(s, _)| !existing_dir_slugs.contains(*s))
                                .collect();
                            if !missing.is_empty() {
                                rsx! {
                                    div { class: "rounded-xl border border-border/80 bg-panel/50 p-3.5 space-y-2.5",
                                        div { class: "flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5",
                                            span { class: "text-xs font-semibold text-text",
                                                {t("Start a missing board:")}
                                            }
                                            span { class: "text-[11px] text-text-muted",
                                                {t("Click a topic to create it and become its owner.")}
                                            }
                                        }
                                        div { class: "flex flex-wrap items-center gap-2",
                                            for (s, suggested_title) in missing {
                                                {
                                                    let slug_val = s.to_string();
                                                    let title_val = suggested_title.clone();
                                                    rsx! {
                                                        button {
                                                            key: "suggest-ib-{s}",
                                                            r#type: "button",
                                                            class: "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-dashed border-border hover:border-accent bg-surface/70 hover:bg-accent/10 text-xs text-text hover:text-accent transition-colors cursor-pointer",
                                                            title: "{title_val}",
                                                            onclick: move |_| {
                                                                slug.set(slug_val.clone());
                                                                title.set(title_val.clone());
                                                                suggested_origin_slug.set(Some(slug_val.clone()));
                                                                show_create.set(true);
                                                            },
                                                            Ld { icon: LdPlus, size: 12, class: "text-accent flex-shrink-0" }
                                                            span { class: "font-mono font-semibold", "/{s}/" }
                                                            span { class: "text-[11px] text-text-muted hidden sm:inline", "· {suggested_title}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                rsx! {}
                            }
                        }
                    }

                    // Collapsible Deboosted / Contested section (PoW Signal)
                    if !deboosted_entries.is_empty() {
                        div { class: "rounded-xl border border-border bg-panel/60 overflow-hidden",
                            button {
                                r#type: "button",
                                class: "w-full px-3.5 py-2.5 flex items-center justify-between gap-2 hover:bg-surface-hover/60 transition-colors text-left cursor-pointer",
                                aria_expanded: show_deboosted_open,
                                onclick: move |_| {
                                    let cur = *show_deboosted.peek();
                                    show_deboosted.set(!cur);
                                },
                                div { class: "flex items-center gap-2 min-w-0",
                                    Ld { icon: LdTriangleAlert, size: 14, class: "text-amber-500 flex-shrink-0" }
                                    span { class: "text-xs font-semibold text-text truncate",
                                        {tf("Deboosted / Contested ({n})", &[("n", &deboosted_entries.len().to_string())])}
                                    }
                                }
                                if show_deboosted_open {
                                    Ld { icon: LdChevronUp, size: 14, class: "text-text-muted flex-shrink-0" }
                                } else {
                                    Ld { icon: LdChevronDown, size: 14, class: "text-text-muted flex-shrink-0" }
                                }
                            }
                            if show_deboosted_open {
                                div { class: "px-3.5 pb-3 pt-1 border-t border-border/50 space-y-2",
                                    p { class: "text-[11px] text-text-muted",
                                        {t("De-emphasized after a 72-hour contested window via Proof-of-Work signals. Still accessible — open or defend anytime.")}
                                    }
                                    div { class: "space-y-2",
                                        for (live_inst, entry, pow_eval) in deboosted_entries.iter().cloned() {
                                            {
                                                let b58 = bs58::encode(live_inst).into_string();
                                                let sid = short_id_b58(&live_inst);
                                                let dot_color = board_color_hex(&live_inst);
                                                let nav_id = b58.clone();
                                                let (shown_threads, shown_replies) = match live_boards.get(&live_inst) {
                                                    Some(lb) => (
                                                        lb.threads.len() as u32,
                                                        lb.threads.values().map(|t| t.reply_count).sum::<u32>(),
                                                    ),
                                                    None => (entry.thread_count, entry.reply_count),
                                                };
                                                rsx! {
                                                    div {
                                                        key: "ib-deboost-{b58}",
                                                        class: "rounded-lg border border-border/80 bg-surface/70 p-2.5 flex flex-wrap items-center justify-between gap-2",
                                                        div { class: "min-w-0 flex-1 space-y-0.5",
                                                            div { class: "flex items-center gap-1.5 flex-wrap",
                                                                span {
                                                                    class: "w-2 h-2 rounded-full flex-shrink-0",
                                                                    style: "background-color: {dot_color};",
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "font-semibold text-xs text-text hover:text-accent text-left cursor-pointer",
                                                                    onclick: move |_| {
                                                                        navigate_hash(&format!("/ib/{nav_id}"));
                                                                    },
                                                                    "/{entry.slug}/ · {entry.title}"
                                                                }
                                                                span { class: "font-mono text-[10px] px-1 py-0.5 rounded bg-panel border border-border text-text-muted",
                                                                    "{sid}"
                                                                }
                                                                span { class: "text-[10px] text-text-muted",
                                                                    {tf("{threads} threads · {replies} replies", &[("threads", &shown_threads.to_string()), ("replies", &shown_replies.to_string())])}
                                                                }
                                                            }
                                                            if !entry.description.is_empty() {
                                                                p { class: "text-[11px] text-text-muted line-clamp-2 break-words",
                                                                    "{entry.description}"
                                                                }
                                                            }
                                                        }
                                                        IbPowSignalActions {
                                                            target_id: live_inst,
                                                            eval: pow_eval,
                                                            always_show_defend: true,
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

                    {
                        let btc_status = crate::components::app::freenet_bitcoin::btc_beacon_status();
                        let btc_only = *crate::components::app::freenet_bitcoin::POW_SIGNAL_BTC_ONLY.read();
                        let has_btc_blocks = !crate::components::app::freenet_bitcoin::BTC_TIP_STATE
                            .read()
                            .blocks
                            .is_empty();
                        rsx! {
                            div { class: "p-3 rounded-xl border border-border bg-panel/60 text-xs text-text-muted flex flex-wrap items-center justify-between gap-2 min-w-0",
                                div { class: "flex items-center gap-1.5 min-w-0 flex-wrap",
                                    span { class: "min-w-0",
                                        {if pow_filter_on {
                                            t("Community PoW filter is active (moves deboosted boards to Deboosted / Contested).")
                                        } else {
                                            t("Showing raw unfiltered directory (Community PoW filter disabled).")
                                        }}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-6 w-6 inline-flex items-center justify-center rounded-md text-accent hover:bg-surface transition-colors flex-shrink-0 cursor-pointer",
                                        title: t("How the Community PoW filter works"),
                                        aria_label: t("How the Community PoW filter works"),
                                        onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = true,
                                        Ld { icon: LdInfo, size: 14 }
                                    }
                                    if let crate::components::app::freenet_bitcoin::BtcBeaconStatus::Fresh { tip_height, .. } = btc_status {
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-surface hover:bg-surface-hover border border-border text-[10px] font-mono text-text-muted hover:text-text transition-colors flex-shrink-0 cursor-pointer",
                                            title: t("PoW votes are anchored to recent Bitcoin blocks via freenet-bitcoin (click for details)"),
                                            aria_label: t("PoW votes are anchored to recent Bitcoin blocks via freenet-bitcoin (click for details)"),
                                            onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = true,
                                            span { class: "text-amber-500 font-sans font-semibold", "₿" }
                                            span { "#{tip_height}" }
                                        }
                                    }
                                }
                                div { class: "w-full sm:w-auto min-w-0 flex flex-wrap items-center gap-2",
                                    if pow_filter_on && has_btc_blocks {
                                        label {
                                            class: "inline-flex items-center gap-1.5 text-[11px] text-text-muted hover:text-text cursor-pointer select-none",
                                            title: t("Count only PoW votes anchored to verified Bitcoin blocks (session-only; useful against pre-mining attacks)"),
                                            input {
                                                r#type: "checkbox",
                                                class: "w-3.5 h-3.5 rounded border-border accent-accent",
                                                checked: btc_only,
                                                onchange: move |evt| {
                                                    crate::components::app::freenet_bitcoin::set_pow_signal_btc_only(evt.checked());
                                                },
                                            }
                                            span { {t("BTC-anchored only")} }
                                        }
                                    }
                                    label { class: "inline-flex items-center gap-1.5 text-[11px] text-text-muted min-w-0 max-w-full",
                                        span { class: "flex-shrink-0", {t("PoW")} }
                                        select {
                                            aria_label: t("PoW"),
                                            class: "h-7 px-2 rounded-lg bg-surface border border-border text-[11px] text-text focus:outline-none focus:border-accent max-w-full min-w-0",
                                            value: "{pow_engine.as_str()}",
                                            onchange: move |evt| {
                                                set_ib_pow_signal_engine(PowSignalEngine::from_str(&evt.value()));
                                            },
                                            option { value: "blake3", {t("BLAKE3 (Standard)")} }
                                            option { value: "argon2id", {t("Argon2id (16 MiB)")} }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-7 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium transition-colors max-w-full cursor-pointer",
                                        onclick: move |_| set_ib_pow_signal_filter(!pow_filter_on),
                                        {if pow_filter_on { t("Show unfiltered directory") } else { t("Enable PoW filter") }}
                                    }
                                }
                            }
                        }
                    }

                    if hidden_spicy_count > 0 || hidden_nsfw_count > 0 {
                        div { class: "p-3 rounded-xl border border-border bg-panel/60 text-xs text-text-muted space-y-1",
                            if hidden_spicy_count > 0 {
                                p {
                                    {tf("{n} Spicy board(s) hidden by default. Enable 'Show Spicy' above to view them.", &[("n", &hidden_spicy_count.to_string())])}
                                }
                            }
                            if hidden_nsfw_count > 0 {
                                p {
                                    {tf("{n} NSFW board(s) hidden by default. Enable 'Show NSFW' above to view them.", &[("n", &hidden_nsfw_count.to_string())])}
                                }
                            }
                        }
                    }

                    if hidden_abandoned_count > 0 || show_abandoned {
                        div { class: "p-3 rounded-xl border border-border bg-panel/60 text-xs text-text-muted flex flex-wrap items-center justify-between gap-2",
                            span {
                                {if show_abandoned {
                                    t("Showing abandoned and long-unattended boards.")
                                } else {
                                    tf("{n} abandoned or unattended board(s) hidden by default.", &[("n", &hidden_abandoned_count.to_string())])
                                }}
                            }
                            button {
                                r#type: "button",
                                class: "px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-medium transition-colors flex-shrink-0 cursor-pointer",
                                onclick: move |_| set_ib_show_abandoned(!show_abandoned),
                                {if show_abandoned { t("Hide abandoned / unattended") } else { t("Show abandoned / unattended") }}
                            }
                        }
                    }
                }
                AppFooter {}
            }

            // Create Imageboard Modal
            if *show_create.read() {
                div { class: "fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-3 overflow-y-auto",
                    div { class: "w-full max-w-lg rounded-2xl border border-border bg-panel p-5 space-y-4 my-auto shadow-2xl",
                        div { class: "flex items-center justify-between gap-2",
                            h2 { class: "text-base font-bold text-text", {t("Create Imageboard")} }
                            button {
                                r#type: "button",
                                class: "p-1 rounded-lg hover:bg-surface text-text-muted",
                                onclick: move |_| {
                                    suggested_origin_slug.set(None);
                                    show_create.set(false);
                                },
                                Ld { icon: LdX, size: 16 }
                            }
                        }
                        div { class: "rounded-xl border border-accent/35 bg-accent/10 p-3 space-y-1.5 text-xs",
                            if let Some(ref origin_slug) = *suggested_origin_slug.read() {
                                p { class: "font-semibold text-text",
                                    {tf(
                                        "No /{slug}/ board exists yet — you are creating a new one and will become its owner.",
                                        &[("slug", origin_slug)],
                                    )}
                                }
                            }
                            p { class: "font-semibold text-accent",
                                {t("Your role as board owner")}
                            }
                            ul { class: "list-disc pl-4 space-y-1 text-[11px] text-text-muted leading-relaxed",
                                li {
                                    {t("Moderation & rating: remove spam or illegal content, keep the rating accurate (General / Spicy / NSFW), and appoint trusted moderators if needed.")}
                                }
                                li {
                                    {t("Presence & handover: keep the board active with occasional check-ins; you can transfer ownership or step down at any time.")}
                                }
                                li {
                                    {t("Keys on this device: back up your 24-word recovery phrase — nobody can recover or manage your board key for you.")}
                                }
                            }
                        }
                        div { class: "grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs",
                            div { class: "space-y-1",
                                label { class: "font-medium text-text", {t("Slug (e.g. tech, art, random)")} }
                                input {
                                    r#type: "text",
                                    class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text font-mono",
                                    placeholder: "tech",
                                    value: "{slug}",
                                    oninput: move |e| slug.set(e.value().to_ascii_lowercase()),
                                }
                            }
                            div { class: "space-y-1",
                                label { class: "font-medium text-text", {t("Board title")} }
                                input {
                                    r#type: "text",
                                    class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                    placeholder: t("Technology & P2P"),
                                    value: "{title}",
                                    oninput: move |e| title.set(e.value()),
                                }
                            }
                            div { class: "sm:col-span-2 space-y-1",
                                label { class: "font-medium text-text", {t("Description")} }
                                textarea {
                                    rows: 2,
                                    class: "w-full p-2.5 rounded-lg bg-surface border border-border text-text",
                                    value: "{description}",
                                    oninput: move |e| description.set(e.value()),
                                }
                            }
                            div { class: "sm:col-span-2 space-y-1",
                                label { class: "font-medium text-text", {t("Content rating")} }
                                select {
                                    class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                    value: match *content_rating.read() {
                                        ContentRatingV2::Spicy => "spicy",
                                        ContentRatingV2::Nsfw => "nsfw",
                                        _ => "general",
                                    },
                                    onchange: move |e| {
                                        content_rating.set(match e.value().as_str() {
                                            "spicy" => ContentRatingV2::Spicy,
                                            "nsfw" => ContentRatingV2::Nsfw,
                                            _ => ContentRatingV2::General,
                                        });
                                    },
                                    option { value: "general", {t("General (SFW) — listed by default")} }
                                    option { value: "spicy", {t("Spicy / Sensitive — hidden by default in directory")} }
                                    option { value: "nsfw", {t("NSFW (Adult 18+) — hidden by default in directory")} }
                                }
                            }
                            div { class: "sm:col-span-2 space-y-1",
                                label { class: "font-medium text-text", {t("Board rules (optional)")} }
                                textarea {
                                    rows: 2,
                                    class: "w-full p-2.5 rounded-lg bg-surface border border-border text-text",
                                    placeholder: t("Optional posting guidelines for this board…"),
                                    value: "{rules}",
                                    oninput: move |e| rules.set(e.value()),
                                }
                            }
                            details { class: "sm:col-span-2 pt-2 border-t border-border/60",
                                summary { class: "text-xs font-medium text-text-muted hover:text-text cursor-pointer select-none",
                                    {t("Advanced settings (recommended defaults)")}
                                }
                                div { class: "mt-3 grid grid-cols-1 sm:grid-cols-2 gap-3",
                                    div { class: "sm:col-span-2 space-y-2 rounded-lg border border-border/60 bg-surface/50 p-2.5",
                                        label { class: "flex items-start gap-2 cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "accent-accent mt-0.5",
                                                checked: *allow_tripcodes.read(),
                                                onchange: move |e| allow_tripcodes.set(e.checked()),
                                            }
                                            div { class: "space-y-0.5",
                                                div { class: "font-medium text-text", {t("Allow optional tripcodes")} }
                                                div { class: "text-[11px] text-text-muted", {t("Posters can enter a secret phrase to attach a consistent !tripcode badge.")} }
                                            }
                                        }
                                        label { class: "flex items-start gap-2 cursor-pointer select-none",
                                            input {
                                                r#type: "checkbox",
                                                class: "accent-accent mt-0.5",
                                                checked: *per_thread_ids.read(),
                                                onchange: move |e| per_thread_ids.set(e.checked()),
                                            }
                                            div { class: "space-y-0.5",
                                                div { class: "font-medium text-text", {t("Per-thread colored IDs")} }
                                                div { class: "text-[11px] text-text-muted", {t("Shows a random per-thread ID so replies are easy to follow; resets in every new thread.")} }
                                            }
                                        }
                                    }
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("Max threads (auto-rotation)")} }
                                        select {
                                            class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                            value: "{max_threads}",
                                            onchange: move |e| {
                                                if let Ok(v) = e.value().parse::<u16>() {
                                                    max_threads.set(v);
                                                }
                                            },
                                            option { value: "50", "50" }
                                            option { value: "100", "100" }
                                            option { value: "150", "150" }
                                            option { value: "300", "300" }
                                        }
                                    }
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("Auto-quarantine after N media")} }
                                        input {
                                            r#type: "number",
                                            min: "1",
                                            max: "500",
                                            class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                            value: "{quarantine_after}",
                                            oninput: move |e| {
                                                if let Ok(v) = e.value().parse::<u16>() {
                                                    quarantine_after.set(v);
                                                }
                                            },
                                        }
                                    }
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("Hard media freeze after N media")} }
                                        input {
                                            r#type: "number",
                                            min: "1",
                                            max: "500",
                                            class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                            value: "{freeze_after}",
                                            oninput: move |e| {
                                                if let Ok(v) = e.value().parse::<u16>() {
                                                    freeze_after.set(v);
                                                }
                                            },
                                        }
                                    }
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("PoW bits (reply / thread / media)")} }
                                        div { class: "flex items-center gap-1.5",
                                            input {
                                                r#type: "number",
                                                min: "0",
                                                max: "24",
                                                class: "w-full h-9 px-2 rounded-lg bg-surface border border-border text-text",
                                                value: "{pow_reply}",
                                                oninput: move |e| if let Ok(v) = e.value().parse::<u8>() { pow_reply.set(v); },
                                            }
                                            input {
                                                r#type: "number",
                                                min: "0",
                                                max: "24",
                                                class: "w-full h-9 px-2 rounded-lg bg-surface border border-border text-text",
                                                value: "{pow_thread}",
                                                oninput: move |e| if let Ok(v) = e.value().parse::<u8>() { pow_thread.set(v); },
                                            }
                                            input {
                                                r#type: "number",
                                                min: "0",
                                                max: "24",
                                                class: "w-full h-9 px-2 rounded-lg bg-surface border border-border text-text",
                                                value: "{pow_media}",
                                                oninput: move |e| if let Ok(v) = e.value().parse::<u8>() { pow_media.set(v); },
                                            }
                                        }
                                    }
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("Canary window (days) & Safety Mod quorum")} }
                                        div { class: "flex items-center gap-1.5",
                                            input {
                                                r#type: "number",
                                                min: "1",
                                                max: "365",
                                                class: "w-full h-9 px-2 rounded-lg bg-surface border border-border text-text",
                                                value: "{canary_days}",
                                                oninput: move |e| if let Ok(v) = e.value().parse::<u16>() { canary_days.set(v); },
                                            }
                                            select {
                                                class: "w-full h-9 px-2 rounded-lg bg-surface border border-border text-text",
                                                value: "{mod_quorum}",
                                                onchange: move |e| if let Ok(v) = e.value().parse::<u8>() { mod_quorum.set(v); },
                                                option { value: "1", "1-of-N" }
                                                option { value: "2", "2-of-N" }
                                            }
                                        }
                                    }
                                    label { class: "sm:col-span-2 inline-flex items-center gap-2 cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "accent-accent",
                                            checked: *require_media.read(),
                                            onchange: move |e| require_media.set(e.checked()),
                                        }
                                        span { {t("Require an image or video to open a new thread")} }
                                    }
                                    label { class: "sm:col-span-2 inline-flex items-center gap-2 cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "accent-accent",
                                            checked: *publish_to_dir.read(),
                                            onchange: move |e| publish_to_dir.set(e.checked()),
                                        }
                                        span { {t("List publicly in the Imageboards directory")} }
                                    }
                                }
                            }
                        }
                        div { class: "flex items-center justify-end gap-2 pt-2 border-t border-border",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text",
                                onclick: move |_| {
                                    if suggested_origin_slug.peek().is_some() {
                                        slug.set(String::new());
                                        title.set(String::new());
                                    }
                                    suggested_origin_slug.set(None);
                                    show_create.set(false);
                                },
                                {t("Cancel")}
                            }
                            button {
                                r#type: "button",
                                disabled: *creating.read(),
                                class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold disabled:opacity-50",
                                onclick: move |_| {
                                    let rating = *content_rating.peek();
                                    let allow_tc = *allow_tripcodes.peek();
                                    let show_ids = *per_thread_ids.peek();
                                    let legacy_anon = if show_ids {
                                        AnonymityMode::PerThreadId
                                    } else if allow_tc {
                                        AnonymityMode::OptionalTripcode
                                    } else {
                                        AnonymityMode::PureAnonymous
                                    };
                                    let cfg = BoardConfigV1 {
                                        slug: slug.peek().trim().to_ascii_lowercase(),
                                        title: title.peek().trim().to_string(),
                                        description: description.peek().trim().to_string(),
                                        nsfw: matches!(rating, ContentRatingV2::Nsfw),
                                        max_threads: *max_threads.peek(),
                                        bump_limit: *bump_limit.peek(),
                                        require_media_for_thread: *require_media.peek(),
                                        anonymity_mode: legacy_anon,
                                        pow_bits_reply: *pow_reply.peek(),
                                        pow_bits_thread: *pow_thread.peek(),
                                        pow_bits_media: *pow_media.peek(),
                                        quarantine_after_media: (*quarantine_after.peek()).min(*freeze_after.peek()),
                                        freeze_after_media: (*freeze_after.peek()).max(1),
                                        canary_window_days: *canary_days.peek(),
                                        safety_mod_quorum: *mod_quorum.peek(),
                                        safety_mods: Vec::new(),
                                        owner_stepped_down: false,
                                        fork_origin_scope: None,
                                        rules: rules.peek().trim().to_string(),
                                        content_rating: rating,
                                        allow_tripcodes: Some(allow_tc),
                                        per_thread_ids: Some(show_ids),
                                        pinned_threads: Vec::new(),
                                        pow_epoch: 0,
                                        pow_epoch_nonce: None,
                                        grandfathered_post_prefixes: BTreeSet::new(),
                                    };
                                    let list_public = *publish_to_dir.peek();
                                    creating.set(true);
                                    spawn(async move {
                                        match create_imageboard(cfg, None, BTreeMap::new(), list_public).await {
                                            Ok(new_id) => {
                                                suggested_origin_slug.set(None);
                                                show_create.set(false);
                                                crate::components::app::toasts::show(t("Imageboard created."));
                                                navigate_hash(&format!("/ib/{new_id}"));
                                            }
                                            Err(err) => crate::components::app::toasts::show_error(err),
                                        }
                                        creating.set(false);
                                    });
                                },
                                {if *creating.read() { t("Creating…") } else { t("Create Imageboard") }}
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Target post staged for confirmation inside [`IbReportConfirmModal`].
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingIbReport {
    board_inst: [u8; 32],
    thread_id: [u8; 32],
    post_id: [u8; 32],
    media_sha256: Option<[u8; 32]>,
    preview: String,
}

fn short_report_preview(subject: &str, body: &str) -> String {
    let s = subject.trim();
    let b = body.trim();
    let raw = if !s.is_empty() && !b.is_empty() {
        format!("{s} — {b}")
    } else if !s.is_empty() {
        s.to_string()
    } else {
        b.to_string()
    };
    raw.chars().take(160).collect()
}

/// 2-tap confirmation modal for anonymous imageboard reports (prevents accidental
/// taps on mobile touchscreens and lets the reporter add an optional short reason).
#[component]
fn IbReportConfirmModal(
    mut pending: Signal<Option<PendingIbReport>>,
    #[props(default = false)] has_rules: bool,
    #[props(default)] on_open_rules: Option<EventHandler<()>>,
) -> Element {
    let mut reason = use_signal(String::new);
    let mut submitting = use_signal(|| false);

    let Some(target) = pending.read().clone() else {
        return rsx! {};
    };

    let mut close = move || {
        if !*submitting.peek() {
            reason.set(String::new());
            pending.set(None);
        }
    };

    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[1px] p-4",
            role: "dialog",
            aria_modal: "true",
            aria_label: t("Report post"),
            tabindex: "-1",
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    if !*submitting.peek() {
                        reason.set(String::new());
                        pending.set(None);
                    }
                }
            },
            onclick: move |_| close(),
            div {
                class: "w-full max-w-md rounded-2xl border border-border bg-panel p-4 sm:p-5 space-y-3 shadow-2xl text-xs",
                onclick: move |evt| evt.stop_propagation(),
                div { class: "flex items-center justify-between gap-2",
                    div { class: "flex items-center gap-2 font-semibold text-sm text-text",
                        Ld { icon: LdFlag, size: 15, class: "text-red-400 flex-shrink-0" }
                        span { {t("Report post")} }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface",
                        aria_label: t("Close"),
                        onclick: move |_| {
                            if !*submitting.peek() {
                                reason.set(String::new());
                                pending.set(None);
                            }
                        },
                        Ld { icon: LdX, size: 16 }
                    }
                }
                p { class: "text-text-muted leading-relaxed",
                    {t("Blocks any attached media on your device and sends an anonymous report to this board's owner and safety mods.")}
                }
                if has_rules {
                    if let Some(open_rules) = on_open_rules {
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1.5 text-[11px] font-medium text-accent hover:underline",
                            onclick: move |_| {
                                open_rules.call(());
                            },
                            Ld { icon: LdBookOpen, size: 12 }
                            span { {t("View board rules")} }
                        }
                    }
                }
                if !target.preview.is_empty() {
                    div { class: "rounded-lg border border-border bg-surface/60 px-2.5 py-2 text-text-muted line-clamp-2 break-words",
                        "{target.preview}"
                    }
                }
                input {
                    r#type: "text",
                    class: "w-full h-9 px-3 rounded-lg bg-surface border border-border text-text placeholder:text-text-muted",
                    placeholder: t("Optional reason (e.g. illegal content, spam)…"),
                    value: "{reason}",
                    oninput: move |e| reason.set(e.value()),
                }
                div { class: "flex items-center justify-end gap-2 pt-1",
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text",
                        disabled: *submitting.read(),
                        onclick: move |_| {
                            reason.set(String::new());
                            pending.set(None);
                        },
                        {t("Cancel")}
                    }
                    button {
                        r#type: "button",
                        class: "px-3.5 py-1.5 rounded-lg bg-red-600/90 hover:bg-red-600 text-white font-semibold disabled:opacity-50",
                        disabled: *submitting.read(),
                        onclick: move |_| {
                            let note = reason.peek().trim().to_string();
                            let final_reason = if note.is_empty() {
                                "Illegal or abusive content".to_string()
                            } else {
                                note
                            };
                            let t_rep = target.clone();
                            submitting.set(true);
                            spawn(async move {
                                match submit_ib_report(
                                    t_rep.board_inst,
                                    t_rep.thread_id,
                                    t_rep.post_id,
                                    t_rep.media_sha256,
                                    final_reason,
                                )
                                .await
                                {
                                    Ok(()) => {
                                        crate::components::app::toasts::show(t(
                                            "Reported & hidden locally.",
                                        ));
                                        reason.set(String::new());
                                        pending.set(None);
                                    }
                                    Err(e) => crate::components::app::toasts::show_error(e),
                                }
                                submitting.set(false);
                            });
                        },
                        {if *submitting.read() { t("Reporting…") } else { t("Report") }}
                    }
                }
            }
        }
    }
}

/// Compact replacement bar shown for a post hidden by the user's own report,
/// offering both anonymous on-chain report cancellation (commit-reveal) and local unhide.
#[component]
fn IbHiddenByReportBar(
    board_inst: [u8; 32],
    post_id: [u8; 32],
    media_sha256: Option<[u8; 32]>,
    #[props(default)] prefix: Option<String>,
    #[props(default = false)] compact: bool,
    #[props(default = false)] stacked: bool,
    #[props(default = false)] indented: bool,
) -> Element {
    let mut canceling = use_signal(|| false);
    let can_cancel = has_cancelable_report_for_post(&post_id);

    let wrapper_class = if stacked {
        "rounded-xl border border-border/60 bg-panel/50 p-3 flex flex-col justify-between gap-2 text-[11px] text-text-muted"
    } else if compact {
        "rounded-lg border border-border/50 bg-surface/40 px-2.5 py-1.5 flex items-center justify-between gap-2 flex-wrap text-[11px] text-text-muted"
    } else if indented {
        "ml-2 sm:ml-5 rounded-xl border border-border/60 bg-panel/50 px-3 py-2 flex items-center justify-between gap-2 flex-wrap text-xs text-text-muted"
    } else {
        "rounded-xl border border-border/60 bg-panel/50 px-3 py-2 flex items-center justify-between gap-2 flex-wrap text-xs text-text-muted"
    };

    rsx! {
        div {
            class: "{wrapper_class} cursor-default",
            onclick: move |evt| evt.stop_propagation(),
            span {
                if let Some(ref pfx) = prefix {
                    "{pfx} · "
                }
                {t("Hidden by your report")}
            }
            div { class: "flex items-center gap-1.5 flex-wrap flex-shrink-0",
                if can_cancel {
                    button {
                        r#type: "button",
                        disabled: *canceling.read(),
                        class: "px-2 py-0.5 sm:py-1 rounded bg-surface hover:bg-surface-hover border border-amber-500/40 text-amber-500 text-[11px] font-medium disabled:opacity-50",
                        title: t("Retract this anonymous report on-chain and unhide"),
                        onclick: move |_| {
                            canceling.set(true);
                            spawn(async move {
                                match cancel_ib_report(board_inst, post_id, media_sha256).await {
                                    Ok(n) if n > 0 => crate::components::app::toasts::show(t("Report canceled on-chain.")),
                                    Ok(_) => crate::components::app::toasts::show(t("Unhidden locally.")),
                                    Err(e) => crate::components::app::toasts::show_error(e),
                                }
                                canceling.set(false);
                            });
                        },
                        {if *canceling.read() { t("Canceling…") } else { t("Cancel report") }}
                    }
                }
                button {
                    r#type: "button",
                    disabled: *canceling.read(),
                    class: "px-2 py-0.5 sm:py-1 rounded bg-surface hover:bg-surface-hover border border-border text-text text-[11px] disabled:opacity-50",
                    onclick: move |_| {
                        unhide_reported_post_locally(&post_id, media_sha256.as_ref());
                    },
                    {t("Unhide")}
                }
            }
        }
    }
}

/// Optional Board Rules modal (only accessible when the board has non-empty rules).
#[component]
fn IbRulesModal(
    mut open: Signal<bool>,
    slug: String,
    title: String,
    rules: String,
) -> Element {
    if !*open.read() {
        return rsx! {};
    }
    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center bg-black/65 backdrop-blur-[1px] p-4",
            role: "dialog",
            aria_modal: "true",
            aria_label: t("Board rules"),
            tabindex: "-1",
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    open.set(false);
                }
            },
            onclick: move |_| open.set(false),
            div {
                class: "w-full max-w-lg max-h-[82vh] flex flex-col rounded-2xl border border-border bg-panel p-4 sm:p-5 space-y-3 shadow-2xl text-xs",
                onclick: move |evt| evt.stop_propagation(),
                div { class: "flex items-center justify-between gap-2 pb-2 border-b border-border/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdBookOpen, size: 16, class: "text-accent flex-shrink-0" }
                        h2 { class: "text-sm sm:text-base font-bold text-text truncate",
                            {tf("Rules · /{slug}/", &[("slug", &slug)])}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface flex-shrink-0",
                        aria_label: t("Close"),
                        onclick: move |_| open.set(false),
                        Ld { icon: LdX, size: 16 }
                    }
                }
                if !title.is_empty() {
                    p { class: "text-[11px] text-text-muted truncate", "{title}" }
                }
                div { class: "flex-1 overflow-y-auto rounded-xl border border-border/60 bg-surface/50 p-3.5 text-xs sm:text-sm text-text leading-relaxed whitespace-pre-wrap break-words",
                    "{rules}"
                }
                div { class: "flex justify-end pt-1",
                    button {
                        r#type: "button",
                        class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold",
                        onclick: move |_| open.set(false),
                        {t("Close")}
                    }
                }
            }
        }
    }
}

/// Owner-only Imageboard Settings modal (v2): edit metadata, rules, content rating,
/// anonymity options, dynamic PoW / Raid Mode, and capacity / safety caps.
#[component]
fn IbBoardSettingsModal(
    mut open: Signal<bool>,
    board_inst: [u8; 32],
    board: IbBoardStateV1,
) -> Element {
    let mut title = use_signal(|| board.config.title.clone());
    let mut description = use_signal(|| board.config.description.clone());
    let mut rules = use_signal(|| board.config.rules.clone());
    let mut rating = use_signal(|| match board.config.effective_content_rating() {
        ContentRatingV2::Spicy => "spicy".to_string(),
        ContentRatingV2::Nsfw => "nsfw".to_string(),
        _ => "general".to_string(),
    });
    let mut allow_tripcodes = use_signal(|| board.config.effective_allow_tripcodes());
    let mut per_thread_ids = use_signal(|| board.config.effective_per_thread_ids());
    let mut pow_reply = use_signal(|| board.config.pow_bits_reply.to_string());
    let mut pow_thread = use_signal(|| board.config.pow_bits_thread.to_string());
    let mut pow_media = use_signal(|| board.config.pow_bits_media.to_string());
    let mut max_threads = use_signal(|| board.config.max_threads.to_string());
    let mut bump_limit = use_signal(|| board.config.bump_limit.to_string());
    let mut require_media = use_signal(|| board.config.require_media_for_thread);
    let mut quarantine_media = use_signal(|| board.config.quarantine_after_media.to_string());
    let mut freeze_media = use_signal(|| board.config.freeze_after_media.to_string());
    let mut canary_days = use_signal(|| board.config.canary_window_days.to_string());
    let mut saving = use_signal(|| false);
    let mut initialized_for_open = use_signal(|| false);

    // Refresh draft fields whenever the modal transitions from closed -> open
    let is_open = *open.read();
    if is_open && !*initialized_for_open.peek() {
        initialized_for_open.set(true);
        title.set(board.config.title.clone());
        description.set(board.config.description.clone());
        rules.set(board.config.rules.clone());
        rating.set(match board.config.effective_content_rating() {
            ContentRatingV2::Spicy => "spicy".to_string(),
            ContentRatingV2::Nsfw => "nsfw".to_string(),
            _ => "general".to_string(),
        });
        allow_tripcodes.set(board.config.effective_allow_tripcodes());
        per_thread_ids.set(board.config.effective_per_thread_ids());
        pow_reply.set(board.config.pow_bits_reply.to_string());
        pow_thread.set(board.config.pow_bits_thread.to_string());
        pow_media.set(board.config.pow_bits_media.to_string());
        max_threads.set(board.config.max_threads.to_string());
        bump_limit.set(board.config.bump_limit.to_string());
        require_media.set(board.config.require_media_for_thread);
        quarantine_media.set(board.config.quarantine_after_media.to_string());
        freeze_media.set(board.config.freeze_after_media.to_string());
        canary_days.set(board.config.canary_window_days.to_string());
    } else if !is_open && *initialized_for_open.peek() {
        initialized_for_open.set(false);
    }

    if !is_open {
        return rsx! {};
    }

    let min_threads = (board.threads.len() as u16).max(10);
    let min_freeze = board.media_count_in_current_epoch().max(1);
    let raid_active = board.config.pow_epoch > 0;
    let base_cfg = board.config.clone();

    rsx! {
        div {
            class: "fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-3 overflow-y-auto",
            role: "dialog",
            aria_modal: "true",
            aria_label: t("Board Settings"),
            tabindex: "-1",
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape && !*saving.peek() {
                    evt.prevent_default();
                    open.set(false);
                }
            },
            onclick: move |_| {
                if !*saving.peek() {
                    open.set(false);
                }
            },
            div {
                class: "w-full max-w-xl rounded-2xl border border-border bg-panel p-5 space-y-4 my-auto shadow-2xl text-xs max-h-[90vh] overflow-y-auto",
                onclick: move |evt| evt.stop_propagation(),
                div { class: "flex items-center justify-between gap-2 pb-2 border-b border-border/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdSlidersHorizontal, size: 16, class: "text-accent flex-shrink-0" }
                        h2 { class: "text-base font-bold text-text truncate",
                            {tf("Board Settings · /{slug}/", &[("slug", &board.config.slug)])}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg hover:bg-surface text-text-muted",
                        aria_label: t("Close"),
                        onclick: move |_| {
                            if !*saving.peek() {
                                open.set(false);
                            }
                        },
                        Ld { icon: LdX, size: 16 }
                    }
                }

                // Metadata & Rules
                div { class: "space-y-2.5",
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2.5",
                        div { class: "space-y-1",
                            label { class: "font-medium text-text", {t("Board title")} }
                            input {
                                r#type: "text",
                                class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                value: "{title}",
                                oninput: move |e| title.set(e.value()),
                            }
                        }
                        div { class: "space-y-1",
                            label { class: "font-medium text-text", {t("Content rating")} }
                            select {
                                class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                value: "{rating}",
                                onchange: move |e| rating.set(e.value()),
                                option { value: "general", {t("General (shown by default)")} }
                                option { value: "spicy", {t("Spicy (hidden by default)")} }
                                option { value: "nsfw", {t("NSFW (hidden by default)")} }
                            }
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "font-medium text-text", {t("Description")} }
                        textarea {
                            rows: 2,
                            class: "w-full p-2.5 rounded-lg bg-surface border border-border text-text",
                            value: "{description}",
                            oninput: move |e| description.set(e.value()),
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "font-medium text-text", {t("Board rules (optional)")} }
                        textarea {
                            rows: 4,
                            class: "w-full p-2.5 rounded-lg bg-surface border border-border text-text",
                            placeholder: t("Optional rules shown to visitors via the Rules button. Leave blank to hide."),
                            value: "{rules}",
                            oninput: move |e| rules.set(e.value()),
                        }
                    }
                }

                // Anonymity toggles (2 clear independent options)
                div { class: "rounded-xl border border-border/70 bg-surface/50 p-3 space-y-2",
                    p { class: "font-semibold text-text", {t("Posting & Anonymity")} }
                    label { class: "flex items-start gap-2 cursor-pointer select-none",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent mt-0.5",
                            checked: *allow_tripcodes.read(),
                            onchange: move |e| allow_tripcodes.set(e.checked()),
                        }
                        span { class: "space-y-0.5",
                            span { class: "block font-medium text-text", {t("Allow optional tripcodes")} }
                            span { class: "block text-[11px] text-text-muted", {t("Posters may enter a secret passphrase to show a verifiable pseudonymous tag.")} }
                        }
                    }
                    label { class: "flex items-start gap-2 cursor-pointer select-none",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent mt-0.5",
                            checked: *per_thread_ids.read(),
                            onchange: move |e| per_thread_ids.set(e.checked()),
                        }
                        span { class: "space-y-0.5",
                            span { class: "block font-medium text-text", {t("Per-thread colored IDs")} }
                            span { class: "block text-[11px] text-text-muted", {t("Shows a short random ID per thread so readers can follow one author inside a thread, without linking across threads.")} }
                        }
                    }
                    label { class: "flex items-center gap-2 cursor-pointer select-none pt-1",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *require_media.read(),
                            onchange: move |e| require_media.set(e.checked()),
                        }
                        span { class: "text-text", {t("Require an image or video to open a new thread")} }
                    }
                }

                // Dynamic PoW & Raid Mode
                div { class: "rounded-xl border border-border/70 bg-surface/50 p-3 space-y-2.5",
                    div { class: "flex flex-wrap items-center justify-between gap-2",
                        div { class: "flex items-center gap-2",
                            p { class: "font-semibold text-text", {t("Anti-spam PoW & Raid Mode")} }
                            if raid_active {
                                span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-500 text-[10px] font-semibold",
                                    {t("Raid Mode")}
                                }
                            }
                        }
                        div { class: "flex items-center gap-1 flex-wrap",
                            button {
                                r#type: "button",
                                class: "px-2 py-0.5 rounded bg-panel hover:bg-surface-hover border border-border text-[11px] text-text",
                                onclick: move |_| {
                                    pow_reply.set("18".to_string());
                                    pow_thread.set("20".to_string());
                                    pow_media.set("20".to_string());
                                },
                                {t("Normal (18/20/20)")}
                            }
                            button {
                                r#type: "button",
                                class: "px-2 py-0.5 rounded bg-panel hover:bg-surface-hover border border-amber-500/35 text-[11px] text-amber-500",
                                onclick: move |_| {
                                    pow_reply.set("20".to_string());
                                    pow_thread.set("22".to_string());
                                    pow_media.set("22".to_string());
                                },
                                {t("Elevated (+2b)")}
                            }
                            button {
                                r#type: "button",
                                class: "px-2 py-0.5 rounded bg-panel hover:bg-surface-hover border border-red-500/35 text-[11px] text-red-400",
                                onclick: move |_| {
                                    pow_reply.set("22".to_string());
                                    pow_thread.set("24".to_string());
                                    pow_media.set("24".to_string());
                                },
                                {t("Raid (+4b)")}
                            }
                        }
                    }
                    p { class: "text-[11px] text-text-muted leading-relaxed",
                        {t("Raise PoW temporarily to slow down spam or raids, then lower it back anytime. Existing posts stay untouched.")}
                    }
                    div { class: "grid grid-cols-3 gap-2",
                        div { class: "space-y-1",
                            label { class: "text-[11px] text-text-muted", {t("Reply PoW (12–28)")} }
                            input {
                                r#type: "number",
                                min: "12",
                                max: "28",
                                class: "w-full h-8 px-2 rounded-lg bg-panel border border-border text-text font-mono",
                                value: "{pow_reply}",
                                oninput: move |e| pow_reply.set(e.value()),
                            }
                        }
                        div { class: "space-y-1",
                            label { class: "text-[11px] text-text-muted", {t("Thread PoW (12–28)")} }
                            input {
                                r#type: "number",
                                min: "12",
                                max: "28",
                                class: "w-full h-8 px-2 rounded-lg bg-panel border border-border text-text font-mono",
                                value: "{pow_thread}",
                                oninput: move |e| pow_thread.set(e.value()),
                            }
                        }
                        div { class: "space-y-1",
                            label { class: "text-[11px] text-text-muted", {t("Media PoW (12–28)")} }
                            input {
                                r#type: "number",
                                min: "12",
                                max: "28",
                                class: "w-full h-8 px-2 rounded-lg bg-panel border border-border text-text font-mono",
                                value: "{pow_media}",
                                oninput: move |e| pow_media.set(e.value()),
                            }
                        }
                    }
                }

                // Capacity & Safety Presidio caps
                div { class: "grid grid-cols-2 sm:grid-cols-3 gap-2.5",
                    div { class: "space-y-1",
                        label { class: "text-[11px] text-text-muted",
                            {tf("Max threads (min {n})", &[("n", &min_threads.to_string())])}
                        }
                        input {
                            r#type: "number",
                            min: "{min_threads}",
                            max: "150",
                            class: "w-full h-8 px-2 rounded-lg bg-surface border border-border text-text font-mono",
                            value: "{max_threads}",
                            oninput: move |e| max_threads.set(e.value()),
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "text-[11px] text-text-muted", {t("Bump limit (10–2000)")} }
                        input {
                            r#type: "number",
                            min: "10",
                            max: "2000",
                            class: "w-full h-8 px-2 rounded-lg bg-surface border border-border text-text font-mono",
                            value: "{bump_limit}",
                            oninput: move |e| bump_limit.set(e.value()),
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "text-[11px] text-text-muted", {t("Canary window (days)")} }
                        input {
                            r#type: "number",
                            min: "1",
                            max: "60",
                            class: "w-full h-8 px-2 rounded-lg bg-surface border border-border text-text font-mono",
                            value: "{canary_days}",
                            oninput: move |e| canary_days.set(e.value()),
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "text-[11px] text-text-muted", {t("Quarantine after media")} }
                        input {
                            r#type: "number",
                            min: "1",
                            max: "1000",
                            class: "w-full h-8 px-2 rounded-lg bg-surface border border-border text-text font-mono",
                            value: "{quarantine_media}",
                            oninput: move |e| quarantine_media.set(e.value()),
                        }
                    }
                    div { class: "space-y-1",
                        label { class: "text-[11px] text-text-muted",
                            {tf("Freeze after media (min {n})", &[("n", &min_freeze.to_string())])}
                        }
                        input {
                            r#type: "number",
                            min: "{min_freeze}",
                            max: "2000",
                            class: "w-full h-8 px-2 rounded-lg bg-surface border border-border text-text font-mono",
                            value: "{freeze_media}",
                            oninput: move |e| freeze_media.set(e.value()),
                        }
                    }
                }

                div { class: "flex items-center justify-end gap-2 pt-2 border-t border-border",
                    button {
                        r#type: "button",
                        disabled: *saving.read(),
                        class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text",
                        onclick: move |_| open.set(false),
                        {t("Cancel")}
                    }
                    button {
                        r#type: "button",
                        disabled: *saving.read(),
                        class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold disabled:opacity-50",
                        onclick: move |_| {
                            let mut cfg = base_cfg.clone();
                            cfg.title = title.peek().trim().to_string();
                            cfg.description = description.peek().trim().to_string();
                            cfg.rules = rules.peek().trim().to_string();
                            let cr = match rating.peek().as_str() {
                                "spicy" => ContentRatingV2::Spicy,
                                "nsfw" => ContentRatingV2::Nsfw,
                                _ => ContentRatingV2::General,
                            };
                            cfg.content_rating = cr;
                            cfg.nsfw = matches!(cr, ContentRatingV2::Nsfw);
                            let trips = *allow_tripcodes.peek();
                            let tids = *per_thread_ids.peek();
                            cfg.allow_tripcodes = Some(trips);
                            cfg.per_thread_ids = Some(tids);
                            cfg.anonymity_mode = if tids {
                                AnonymityMode::PerThreadId
                            } else if trips {
                                AnonymityMode::OptionalTripcode
                            } else {
                                AnonymityMode::PureAnonymous
                            };
                            cfg.require_media_for_thread = *require_media.peek();
                            cfg.pow_bits_reply = pow_reply.peek().trim().parse::<u8>().unwrap_or(cfg.pow_bits_reply).clamp(12, 28);
                            cfg.pow_bits_thread = pow_thread.peek().trim().parse::<u8>().unwrap_or(cfg.pow_bits_thread).clamp(12, 28);
                            cfg.pow_bits_media = pow_media.peek().trim().parse::<u8>().unwrap_or(cfg.pow_bits_media).clamp(12, 28);
                            cfg.max_threads = max_threads.peek().trim().parse::<u16>().unwrap_or(cfg.max_threads).clamp(min_threads, 150);
                            cfg.bump_limit = bump_limit.peek().trim().parse::<u16>().unwrap_or(cfg.bump_limit).clamp(10, 2000);
                            cfg.canary_window_days = canary_days.peek().trim().parse::<u16>().unwrap_or(cfg.canary_window_days).clamp(1, 60);
                            let qm = quarantine_media.peek().trim().parse::<u16>().unwrap_or(cfg.quarantine_after_media).clamp(1, 1000);
                            let fm = freeze_media.peek().trim().parse::<u16>().unwrap_or(cfg.freeze_after_media).clamp(min_freeze.max(qm), 2000);
                            cfg.quarantine_after_media = qm;
                            cfg.freeze_after_media = fm;
                            saving.set(true);
                            spawn(async move {
                                match update_ib_board_settings(board_inst, cfg).await {
                                    Ok(()) => {
                                        crate::components::app::toasts::show(t("Board settings saved."));
                                        open.set(false);
                                    }
                                    Err(e) => crate::components::app::toasts::show_error(e),
                                }
                                saving.set(false);
                            });
                        },
                        {if *saving.read() { t("Saving…") } else { t("Save changes") }}
                    }
                }
            }
        }
    }
}

/// Isolated New Thread composer so typing never re-renders `ImageboardBoardView`.
#[component]
fn IbNewThreadComposer(
    board_inst: [u8; 32],
    board_id_nav: String,
    board_slug: String,
    board_is_nsfw: bool,
    has_rules: bool,
    allow_tripcodes: bool,
    is_frozen: bool,
    canary_expired: bool,
    pow_bits_no_media: u8,
    pow_bits_with_media: u8,
    mut show_new_thread: Signal<bool>,
    mut show_rules: Signal<bool>,
    mut media_nsfw: Signal<bool>,
    mut pending_media: Signal<Option<PreparedIbMedia>>,
) -> Element {
    let mut subject = use_signal(String::new);
    let mut body = use_signal(String::new);
    let trip_secret = use_signal(String::new);
    let trip_nick = use_signal(String::new);
    let mut media_spoiler = use_signal(|| false);
    let mut posting = use_signal(|| false);
    let upload_status = MEDIA_V2_UPLOAD_STATUS.read().clone();
    let pow_bits = if pending_media.read().is_some() {
        pow_bits_with_media
    } else {
        pow_bits_no_media
    };

    rsx! {
        div {
            id: "ib-new-thread-composer",
            class: "rounded-xl border border-accent/40 bg-panel p-4 space-y-3 text-xs",
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                span { class: "font-bold text-sm text-text", {t("Start Anonymous Thread")} }
                div { class: "flex items-center gap-2.5",
                    if has_rules {
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline",
                            onclick: move |_| show_rules.set(true),
                            Ld { icon: LdBookOpen, size: 11 }
                            span { {t("Board rules")} }
                        }
                    }
                    span { class: "text-text-muted",
                        {tf("PoW: {bits} bits", &[("bits", &pow_bits.to_string())])}
                    }
                }
            }
            input {
                r#type: "text",
                class: "w-full h-9 px-3 rounded-lg bg-surface border border-border text-text",
                placeholder: t("Subject (optional)"),
                value: "{subject}",
                oninput: move |e| subject.set(e.value()),
            }
            textarea {
                rows: 4,
                class: "w-full p-3 rounded-lg bg-surface border border-border text-text",
                placeholder: t("Write anonymously… use > for greentext"),
                value: "{body}",
                oninput: move |e| body.set(e.value()),
            }
            if allow_tripcodes {
                IbTripcodeInput {
                    secret: trip_secret,
                    nick: trip_nick,
                }
            }
            div { class: "flex flex-wrap items-center justify-between gap-2",
                div { class: "flex items-center gap-2 flex-wrap",
                    label { class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border cursor-pointer",
                        Ld { icon: LdImage, size: 13, class: "text-accent" }
                        span {
                            {match pending_media.read().as_ref() {
                                Some(m) => m.filename.clone(),
                                None => t("Attach Image / WebM / MP4"),
                            }}
                        }
                        input {
                            r#type: "file",
                            class: "hidden",
                            disabled: is_frozen || canary_expired,
                            accept: "image/png,image/jpeg,image/webp,image/gif,image/avif,video/webm,video/mp4,video/ogg,video/quicktime,.webm,.mp4,.m4v,.ogv,.mov",
                            onchange: move |evt| {
                                let Some(file) = evt.files().into_iter().next() else { return; };
                                let is_nsfw = *media_nsfw.peek();
                                let target_owner = ib_owner_founding_for_board(board_inst);
                                spawn(async move {
                                    match prepare_media_v2_upload(file, is_nsfw, target_owner).await {
                                        Ok(prep) => pending_media.set(Some(prep)),
                                        Err(err) => crate::components::app::toasts::show_error(err),
                                    }
                                });
                            },
                        }
                    }
                    label { class: "inline-flex items-center gap-1.5 cursor-pointer select-none text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *media_nsfw.read(),
                            onchange: move |e| media_nsfw.set(e.checked()),
                        }
                        span { "NSFW" }
                    }
                    label { class: "inline-flex items-center gap-1.5 cursor-pointer select-none text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *media_spoiler.read(),
                            onchange: move |e| media_spoiler.set(e.checked()),
                        }
                        span { {t("Spoiler")} }
                    }
                }
                button {
                    r#type: "button",
                    disabled: *posting.read(),
                    class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold disabled:opacity-50",
                    onclick: move |_| {
                        let sub = subject.peek().trim().to_string();
                        let txt = body.peek().clone();
                        let watch_title = if !sub.is_empty() {
                            sub.clone()
                        } else {
                            txt.lines().next().unwrap_or("").trim().to_string()
                        };
                        let tc = build_tripcode_field(
                            &trip_secret.peek(),
                            &trip_nick.peek(),
                        );
                        let is_nsfw = *media_nsfw.peek();
                        let is_spoiler = *media_spoiler.peek();
                        let txt_to_post = wrap_ib_post_body_flags(&txt, is_nsfw, is_spoiler);
                        let med = pending_media
                            .peek()
                            .clone()
                            .map(|m| m.into_upload_input(is_nsfw, is_spoiler));
                        let b_id_nav = board_id_nav.clone();
                        let slug_watch = board_slug.clone();
                        posting.set(true);
                        spawn(async move {
                            match publish_ib_thread(board_inst, sub, txt_to_post, tc, med).await {
                                Ok(tid_b58) => {
                                    if let Some(tid_bytes) = parse_32_b58(&tid_b58) {
                                        auto_watch_ib_thread_if_enabled(
                                            board_inst,
                                            tid_bytes,
                                            &slug_watch,
                                            &watch_title,
                                            0,
                                            board_is_nsfw || is_nsfw,
                                        );
                                    }
                                    subject.set(String::new());
                                    body.set(String::new());
                                    pending_media.set(None);
                                    media_nsfw.set(false);
                                    media_spoiler.set(false);
                                    show_new_thread.set(false);
                                    crate::components::app::toasts::show(t("Thread published."));
                                    navigate_hash(&format!("/ib/{b_id_nav}/thread/{tid_b58}"));
                                }
                                Err(e) => crate::components::app::toasts::show_error(e),
                            }
                            posting.set(false);
                        });
                    },
                    {if *posting.read() {
                        upload_status.clone().unwrap_or_else(|| t("Mining PoW & Posting…"))
                    } else {
                        t("Post as Anonymous")
                    }}
                }
            }
            p { class: "text-[11px] text-text-muted",
                {t("You can edit your post for 5 minutes if no one replies after it.")}
                " · "
                {t("Tip: drag & drop a file or press Ctrl+V to paste a screenshot.")}
            }
            IbStagedMediaPreview {
                media: pending_media,
                nsfw: *media_nsfw.read(),
                spoiler: *media_spoiler.read(),
            }
        }
    }
}

/// Isolated Inline Quick Reply composer for Board views (Feed & Classic) so typing
/// never re-renders the board thread list.
#[component]
fn IbInlineReplyComposer(
    board_inst: [u8; 32],
    tid: [u8; 32],
    board_slug: String,
    thread_title: String,
    reply_count: u32,
    board_is_nsfw: bool,
    show_header: bool,
    has_rules: bool,
    allow_tripcodes: bool,
    is_frozen: bool,
    canary_expired: bool,
    pow_bits_no_media: u8,
    pow_bits_with_media: u8,
    mut inline_reply_thread: Signal<Option<[u8; 32]>>,
    mut inline_reply_nsfw: Signal<bool>,
    mut inline_reply_media: Signal<Option<PreparedIbMedia>>,
    mut show_rules: Signal<bool>,
) -> Element {
    let mut body = use_signal(String::new);
    let trip_secret = use_signal(String::new);
    let trip_nick = use_signal(String::new);
    let mut sage = use_signal(|| false);
    let mut spoiler = use_signal(|| false);
    let mut posting = use_signal(|| false);
    let upload_status = MEDIA_V2_UPLOAD_STATUS.read().clone();
    let pow_bits = if inline_reply_media.read().is_some() {
        pow_bits_with_media
    } else {
        pow_bits_no_media
    };

    rsx! {
        div {
            class: "rounded-lg border border-accent/40 bg-surface/60 p-2.5 space-y-2 text-xs cursor-default",
            onclick: move |evt| evt.stop_propagation(),
            if show_header {
                div { class: "flex items-center justify-between gap-2 flex-wrap text-[11px] text-text-muted",
                    span { class: "font-semibold text-text", {t("Quick Anonymous Reply")} }
                    div { class: "flex items-center gap-2",
                        if has_rules {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1 font-medium text-accent hover:underline",
                                onclick: move |_| show_rules.set(true),
                                Ld { icon: LdBookOpen, size: 11 }
                                span { {t("Board rules")} }
                            }
                        }
                        span {
                            {tf("PoW: {bits} bits", &[("bits", &pow_bits.to_string())])}
                        }
                    }
                }
            }
            textarea {
                rows: 3,
                class: "w-full p-2 rounded-lg bg-panel border border-border text-text",
                placeholder: t("Write a quick anonymous reply…"),
                value: "{body}",
                oninput: move |e| body.set(e.value()),
            }
            if allow_tripcodes {
                IbTripcodeInput {
                    secret: trip_secret,
                    nick: trip_nick,
                    panel_bg: true,
                }
            }
            div { class: "flex flex-wrap items-center justify-between gap-2",
                div { class: "flex items-center gap-2 flex-wrap",
                    label { class: "inline-flex items-center gap-1 px-2 py-1 rounded bg-panel hover:bg-surface-hover border border-border cursor-pointer text-[11px]",
                        Ld { icon: LdImage, size: 12, class: "text-accent" }
                        span {
                            {match inline_reply_media.read().as_ref() {
                                Some(m) => m.filename.clone(),
                                None => t("Attach media"),
                            }}
                        }
                        input {
                            r#type: "file",
                            class: "hidden",
                            disabled: is_frozen || canary_expired,
                            accept: "image/png,image/jpeg,image/webp,image/gif,image/avif,video/webm,video/mp4,video/ogg,video/quicktime,.webm,.mp4,.m4v,.ogv,.mov",
                            onchange: move |evt| {
                                let Some(file) = evt.files().into_iter().next() else { return; };
                                let is_nsfw = *inline_reply_nsfw.peek();
                                let target_owner = ib_owner_founding_for_board(board_inst);
                                spawn(async move {
                                    match prepare_media_v2_upload(file, is_nsfw, target_owner).await {
                                        Ok(prep) => inline_reply_media.set(Some(prep)),
                                        Err(err) => crate::components::app::toasts::show_error(err),
                                    }
                                });
                            },
                        }
                    }
                    label { class: "inline-flex items-center gap-1 cursor-pointer select-none text-[11px] text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *sage.read(),
                            onchange: move |e| sage.set(e.checked()),
                        }
                        span { "sage" }
                    }
                    label { class: "inline-flex items-center gap-1 cursor-pointer select-none text-[11px] text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *inline_reply_nsfw.read(),
                            onchange: move |e| inline_reply_nsfw.set(e.checked()),
                        }
                        span { "NSFW" }
                    }
                    label { class: "inline-flex items-center gap-1 cursor-pointer select-none text-[11px] text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *spoiler.read(),
                            onchange: move |e| spoiler.set(e.checked()),
                        }
                        span { {t("Spoiler")} }
                    }
                }
                div { class: "flex items-center gap-1.5",
                    button {
                        r#type: "button",
                        class: "px-2.5 py-1 rounded bg-panel border border-border text-text-muted text-[11px]",
                        onclick: move |_| inline_reply_thread.set(None),
                        {t("Cancel")}
                    }
                    button {
                        r#type: "button",
                        disabled: *posting.read(),
                        class: "px-3 py-1 rounded bg-accent hover:bg-accent-hover text-white font-semibold text-[11px] disabled:opacity-50",
                        onclick: move |_| {
                            let txt = body.peek().clone();
                            let is_sage = *sage.peek();
                            let tc = build_tripcode_field(
                                &trip_secret.peek(),
                                &trip_nick.peek(),
                            );
                            let is_nsfw = *inline_reply_nsfw.peek();
                            let is_spoiler = *spoiler.peek();
                            let txt_to_post = wrap_ib_post_body_flags(&txt, is_nsfw, is_spoiler);
                            let med = inline_reply_media
                                .peek()
                                .clone()
                                .map(|m| m.into_upload_input(is_nsfw, is_spoiler));
                            let slug_watch = board_slug.clone();
                            let title_watch = thread_title.clone();
                            posting.set(true);
                            spawn(async move {
                                match publish_ib_reply(board_inst, tid, txt_to_post, tc, is_sage, med).await {
                                    Ok(()) => {
                                        auto_watch_ib_thread_if_enabled(
                                            board_inst,
                                            tid,
                                            &slug_watch,
                                            &title_watch,
                                            reply_count.saturating_add(1),
                                            board_is_nsfw || is_nsfw,
                                        );
                                        body.set(String::new());
                                        inline_reply_media.set(None);
                                        inline_reply_nsfw.set(false);
                                        spoiler.set(false);
                                        inline_reply_thread.set(None);
                                        crate::components::app::toasts::show(t("Reply published."));
                                    }
                                    Err(e) => crate::components::app::toasts::show_error(e),
                                }
                                posting.set(false);
                            });
                        },
                        {if *posting.read() {
                            upload_status.clone().unwrap_or_else(|| t("Posting…"))
                        } else {
                            t("Post reply")
                        }}
                    }
                }
            }
            p { class: "text-[11px] text-text-muted",
                {t("You can edit your post for 5 minutes if no one replies after it.")}
                " · "
                {t("Tip: drag & drop a file or press Ctrl+V to paste a screenshot.")}
            }
            IbStagedMediaPreview {
                media: inline_reply_media,
                nsfw: *inline_reply_nsfw.read(),
                spoiler: *spoiler.read(),
            }
        }
    }
}

/// Isolated Thread Reply composer so typing inside a long thread NEVER re-renders
/// the parent `ImageboardThreadView` post list.
#[component]
fn IbThreadReplyComposer(
    board_inst: [u8; 32],
    tid: [u8; 32],
    board_slug: String,
    thread_title: String,
    reply_count: u32,
    board_is_nsfw: bool,
    has_rules: bool,
    allow_tripcodes: bool,
    is_frozen: bool,
    canary_expired: bool,
    pow_bits_no_media: u8,
    pow_bits_with_media: u8,
    mut reply_body: Signal<String>,
    mut media_nsfw: Signal<bool>,
    mut pending_media: Signal<Option<PreparedIbMedia>>,
    mut show_rules: Signal<bool>,
) -> Element {
    let trip_secret = use_signal(String::new);
    let trip_nick = use_signal(String::new);
    let mut sage = use_signal(|| false);
    let mut media_spoiler = use_signal(|| false);
    let mut posting = use_signal(|| false);
    let upload_status = MEDIA_V2_UPLOAD_STATUS.read().clone();
    let pow_bits = if pending_media.read().is_some() {
        pow_bits_with_media
    } else {
        pow_bits_no_media
    };

    rsx! {
        div {
            id: "ib-thread-reply-box",
            class: "rounded-xl border border-border bg-panel p-4 space-y-2.5 text-xs",
            div { class: "flex flex-wrap items-center justify-between gap-2",
                span { class: "font-semibold text-text", {t("Anonymous Quick Reply")} }
                div { class: "flex items-center gap-3 flex-wrap",
                    label { class: "inline-flex items-center gap-1.5 cursor-pointer select-none text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *sage.read(),
                            onchange: move |e| sage.set(e.checked()),
                        }
                        span { "sage (no bump)" }
                    }
                    label { class: "inline-flex items-center gap-1.5 cursor-pointer select-none text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *media_nsfw.read(),
                            onchange: move |e| media_nsfw.set(e.checked()),
                        }
                        span { "NSFW" }
                    }
                    label { class: "inline-flex items-center gap-1.5 cursor-pointer select-none text-text-muted",
                        input {
                            r#type: "checkbox",
                            class: "accent-accent",
                            checked: *media_spoiler.read(),
                            onchange: move |e| media_spoiler.set(e.checked()),
                        }
                        span { {t("Spoiler")} }
                    }
                    if has_rules {
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline",
                            onclick: move |_| show_rules.set(true),
                            Ld { icon: LdBookOpen, size: 11 }
                            span { {t("Board rules")} }
                        }
                    }
                    span { class: "text-text-muted",
                        {tf("PoW: {bits} bits", &[("bits", &pow_bits.to_string())])}
                    }
                }
            }
            textarea {
                rows: 3,
                class: "w-full p-2.5 rounded-lg bg-surface border border-border text-text",
                placeholder: t("Reply anonymously… click #N to insert >>N, or start a line with > for greentext"),
                value: "{reply_body}",
                oninput: move |e| reply_body.set(e.value()),
            }
            if allow_tripcodes {
                IbTripcodeInput {
                    secret: trip_secret,
                    nick: trip_nick,
                }
            }
            div { class: "flex flex-wrap items-center justify-between gap-2",
                label { class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border cursor-pointer",
                    Ld { icon: LdImage, size: 13, class: "text-accent" }
                    span {
                        {match pending_media.read().as_ref() {
                            Some(m) => m.filename.clone(),
                            None => t("Attach Image / WebM / MP4"),
                        }}
                    }
                    input {
                        r#type: "file",
                        class: "hidden",
                        disabled: is_frozen || canary_expired,
                        accept: "image/png,image/jpeg,image/webp,image/gif,image/avif,video/webm,video/mp4,video/ogg,video/quicktime,.webm,.mp4,.m4v,.ogv,.mov",
                        onchange: move |evt| {
                            let Some(file) = evt.files().into_iter().next() else { return; };
                            let is_nsfw = *media_nsfw.peek();
                            let target_owner = ib_owner_founding_for_board(board_inst);
                            spawn(async move {
                                match prepare_media_v2_upload(file, is_nsfw, target_owner).await {
                                    Ok(prep) => pending_media.set(Some(prep)),
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            });
                        },
                    }
                }
                button {
                    r#type: "button",
                    disabled: *posting.read(),
                    class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold disabled:opacity-50",
                    onclick: move |_| {
                        let txt = reply_body.peek().clone();
                        let is_sage = *sage.peek();
                        let tc = build_tripcode_field(
                            &trip_secret.peek(),
                            &trip_nick.peek(),
                        );
                        let is_nsfw = *media_nsfw.peek();
                        let is_spoiler = *media_spoiler.peek();
                        let txt_to_post = wrap_ib_post_body_flags(&txt, is_nsfw, is_spoiler);
                        let med = pending_media
                            .peek()
                            .clone()
                            .map(|m| m.into_upload_input(is_nsfw, is_spoiler));
                        let slug_watch = board_slug.clone();
                        let title_watch = thread_title.clone();
                        posting.set(true);
                        spawn(async move {
                            match publish_ib_reply(board_inst, tid, txt_to_post, tc, is_sage, med).await {
                                Ok(()) => {
                                    auto_watch_ib_thread_if_enabled(
                                        board_inst,
                                        tid,
                                        &slug_watch,
                                        &title_watch,
                                        reply_count.saturating_add(1),
                                        board_is_nsfw || is_nsfw,
                                    );
                                    reply_body.set(String::new());
                                    pending_media.set(None);
                                    media_nsfw.set(false);
                                    media_spoiler.set(false);
                                    crate::components::app::toasts::show(t("Reply published."));
                                }
                                Err(e) => crate::components::app::toasts::show_error(e),
                            }
                            posting.set(false);
                        });
                    },
                    {if *posting.read() {
                        upload_status.clone().unwrap_or_else(|| t("Mining PoW & Posting…"))
                    } else {
                        t("Post as Anonymous")
                    }}
                }
            }
            p { class: "text-[11px] text-text-muted",
                {t("You can edit your post for 5 minutes if no one replies after it.")}
                " · "
                {t("Tip: drag & drop a file or press Ctrl+V to paste a screenshot.")}
            }
            IbStagedMediaPreview {
                media: pending_media,
                nsfw: *media_nsfw.read(),
                spoiler: *media_spoiler.read(),
            }
        }
    }
}

/// Isolated inline post editor so typing edits never re-renders the entire thread.
#[component]
fn IbPostEditComposer(
    board_inst: [u8; 32],
    tid: [u8; 32],
    pid: [u8; 32],
    is_op_post: bool,
    owner_mode: bool,
    initial_subject: String,
    initial_body: String,
    mut editing_post: Signal<Option<([u8; 32], bool)>>,
) -> Element {
    let mut edit_subject = use_signal(move || initial_subject);
    let mut edit_body = use_signal(move || initial_body);
    let mut saving_edit = use_signal(|| false);

    rsx! {
        div { class: "space-y-2 text-xs",
            if is_op_post {
                input {
                    r#type: "text",
                    class: "w-full p-2 rounded-lg bg-surface border border-border text-text",
                    placeholder: t("Subject (optional)"),
                    value: "{edit_subject}",
                    oninput: move |e| edit_subject.set(e.value()),
                }
            }
            textarea {
                rows: 4,
                class: "w-full p-2 rounded-lg bg-surface border border-border text-text",
                value: "{edit_body}",
                oninput: move |e| edit_body.set(e.value()),
            }
            div { class: "flex flex-wrap items-center justify-between gap-2",
                p { class: "text-[11px] text-text-muted",
                    {if owner_mode {
                        t("Updates the pinned OP while keeping all replies underneath.")
                    } else {
                        t("Quick edit is allowed for 5 minutes while no one has replied after this post.")
                    }}
                }
                div { class: "flex items-center gap-1.5",
                    button {
                        r#type: "button",
                        disabled: *saving_edit.read(),
                        class: "px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted",
                        onclick: move |_| editing_post.set(None),
                        {t("Cancel")}
                    }
                    button {
                        r#type: "button",
                        disabled: *saving_edit.read(),
                        class: "px-3 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold disabled:opacity-50",
                        onclick: move |_| {
                            let new_sub = if is_op_post {
                                Some(edit_subject.peek().trim().to_string())
                            } else {
                                None
                            };
                            let new_body = edit_body.peek().clone();
                            saving_edit.set(true);
                            spawn(async move {
                                let res = if owner_mode {
                                    edit_ib_pinned_op_as_owner(board_inst, tid, new_sub, new_body).await
                                } else {
                                    edit_ib_post_as_author(board_inst, tid, pid, new_sub, new_body).await
                                };
                                match res {
                                    Ok(()) => {
                                        editing_post.set(None);
                                        crate::components::app::toasts::show(t("Post updated."));
                                    }
                                    Err(e) => crate::components::app::toasts::show_error(e),
                                }
                                saving_edit.set(false);
                            });
                        },
                        {if *saving_edit.read() { t("Saving…") } else { t("Save changes") }}
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct IbCurrentThreadWatchTarget {
    board_inst: [u8; 32],
    tid: [u8; 32],
    tid_b58: String,
    slug: String,
    title: String,
    reply_count: u32,
    is_nsfw: bool,
}

/// Compact 4chan X-style Thread Watcher popover button.
/// Strictly read-only against already-loaded `IB_BOARDS` / `IB_THREADS` — never
/// issues background network fetches toward NSFW or unlisted boards.
/// When `current_thread` is provided (inside `ImageboardThreadView`), also includes a
/// 1-click "Watch this thread / Watching" control at the top of the popover so only a
/// single Bell button is needed in the thread header.
#[component]
fn IbThreadWatcherButton(
    allow_nsfw: bool,
    #[props(default = false)] tall: bool,
    #[props(default)] current_thread: Option<IbCurrentThreadWatchTarget>,
) -> Element {
    let mut open = use_signal(|| false);
    let is_watching_current = current_thread.as_ref().is_some_and(|cur| {
        IB_PREFS.read().watched_threads.contains_key(&cur.tid_b58)
    });

    let (rows, total_unread, any_quotes_you, dead_tids, auto_watch) = {
        let prefs = IB_PREFS.read();
        let boards = IB_BOARDS.read();
        let threads_cache = IB_THREADS.read();
        let dir = IB_DIRECTORY.read();
        let auto_w = prefs.auto_watch_on_post;
        let mut items: Vec<(String, WatchedIbThread, u32, bool, bool)> = Vec::new();
        let mut unread_sum: u32 = 0;
        let mut any_you = false;
        let mut dead = Vec::new();

        for (tid_b58, w) in prefs.watched_threads.iter() {
            let b_inst = parse_32_b58(&w.board_id).map(resolve_current_board_instance);
            let board_is_nsfw = w.is_nsfw
                || b_inst
                    .and_then(|bi| boards.get(&bi))
                    .is_some_and(|b| b.config.effective_content_rating() != ContentRatingV2::General)
                || b_inst
                    .and_then(|bi| dir.entries.get(&bi))
                    .is_some_and(|e| e.effective_content_rating() != ContentRatingV2::General);
            if board_is_nsfw && !allow_nsfw {
                continue;
            }
            let tid_bytes = parse_32_b58(tid_b58);
            let mut unread = 0u32;
            let mut is_pruned = false;
            let mut quotes_you = false;

            if let (Some(bi), Some(tb)) = (b_inst, tid_bytes) {
                if let Some(b_state) = boards.get(&bi) {
                    if b_state.presidio.removed_threads.contains(&tb) {
                        is_pruned = true;
                    } else if let Some(summary) = b_state.threads.get(&tb) {
                        let ts_opt = threads_cache.values().find(|ts| {
                            ts.op.as_ref().is_some_and(|op| op.thread_id == tb)
                                || ts.replies.values().next().is_some_and(|r| r.thread_id == tb)
                        });
                        let live_replies = ts_opt
                            .map(|ts| ts.replies.len() as u32)
                            .unwrap_or(0)
                            .max(summary.reply_count);
                        unread = live_replies.saturating_sub(w.last_seen_replies);
                        if unread > 0 {
                            let mut my_nos = BTreeSet::new();
                            if is_local_author_of_ib_post(&tb, &summary.op) {
                                my_nos.insert(stable_post_no(&summary.op.post_id));
                            }
                            if let Some(ts) = ts_opt {
                                let mut sorted_replies: Vec<&IbPostV1> =
                                    ts.replies.values().collect();
                                sorted_replies.sort_by_key(|r| (r.created_at_ms, r.post_id));
                                for r in &sorted_replies {
                                    if is_local_author_of_ib_post(&tb, r) {
                                        my_nos.insert(stable_post_no(&r.post_id));
                                    }
                                }
                                if !my_nos.is_empty() {
                                    let skip_n = w.last_seen_replies as usize;
                                    for r in sorted_replies.into_iter().skip(skip_n) {
                                        if !is_local_author_of_ib_post(&tb, r)
                                            && extract_quote_numbers(&r.body)
                                                .iter()
                                                .any(|q| my_nos.contains(q))
                                        {
                                            quotes_you = true;
                                            break;
                                        }
                                    }
                                }
                            } else {
                                for r in &summary.last_replies {
                                    if is_local_author_of_ib_post(&tb, r) {
                                        my_nos.insert(stable_post_no(&r.post_id));
                                    }
                                }
                                if !my_nos.is_empty() {
                                    for r in &summary.last_replies {
                                        if !is_local_author_of_ib_post(&tb, r)
                                            && extract_quote_numbers(&r.body)
                                                .iter()
                                                .any(|q| my_nos.contains(q))
                                        {
                                            quotes_you = true;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        is_pruned = true;
                    }
                }
            }
            if is_pruned {
                dead.push(tid_b58.clone());
            }
            unread_sum = unread_sum.saturating_add(unread);
            if quotes_you {
                any_you = true;
            }
            items.push((tid_b58.clone(), w.clone(), unread, is_pruned, quotes_you));
        }
        items.sort_by(|a, b| {
            b.4.cmp(&a.4)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.3.cmp(&b.3))
                .then_with(|| b.1.watched_at_ms.cmp(&a.1.watched_at_ms))
        });
        (items, unread_sum, any_you, dead, auto_w)
    };

    let count = rows.len();
    let is_open = *open.read();
    let h_cls = if tall { "h-9" } else { "h-7 sm:h-8" };

    rsx! {
        div { class: "relative inline-flex flex-shrink-0",
            button {
                r#type: "button",
                class: if any_quotes_you {
                    format!("{h_cls} inline-flex items-center gap-1.5 px-2 sm:px-2.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/45 text-amber-400 text-xs font-semibold transition-colors cursor-pointer")
                } else if total_unread > 0 || is_watching_current {
                    format!("{h_cls} inline-flex items-center gap-1.5 px-2 sm:px-2.5 rounded-lg bg-accent/15 hover:bg-accent/20 border border-accent/40 text-accent text-xs font-semibold transition-colors cursor-pointer")
                } else {
                    format!("{h_cls} inline-flex items-center gap-1.5 px-2 sm:px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium transition-colors cursor-pointer")
                },
                title: t("Watched threads"),
                aria_label: t("Watched threads"),
                aria_expanded: if is_open { "true" } else { "false" },
                onclick: move |evt| {
                    evt.stop_propagation();
                    let next = !*open.peek();
                    open.set(next);
                },
                Ld { icon: LdBell, size: 13, class: "flex-shrink-0" }
                span { class: "hidden sm:inline",
                    {if is_watching_current { t("Watching") } else { t("Watched") }}
                }
                if count > 0 {
                    span { class: "text-[10px] font-mono opacity-85", "{count}" }
                }
                if total_unread > 0 {
                    span { class: "px-1.5 py-0.5 rounded-full bg-accent text-white text-[10px] leading-none font-bold",
                        "+{total_unread}"
                    }
                }
                if any_quotes_you {
                    span { class: "text-[10px] font-bold text-amber-400", {format!("({})", t("You"))} }
                }
            }
            if is_open {
                div {
                    class: "fixed inset-0 z-40 bg-black/25 sm:bg-transparent",
                    onclick: move |_| open.set(false),
                }
                div {
                    class: "fixed inset-x-3 top-24 mx-auto max-w-sm sm:mx-0 sm:inset-x-auto sm:absolute sm:right-0 sm:top-full sm:mt-1.5 z-50 sm:w-80 rounded-xl border border-border bg-panel shadow-2xl overflow-hidden text-xs",
                    onclick: move |evt| evt.stop_propagation(),
                    div { class: "px-3 py-2 border-b border-border bg-surface/50 flex items-center justify-between gap-2",
                        span { class: "font-semibold text-text",
                            {tf("Watched threads ({n})", &[("n", &count.to_string())])}
                        }
                        if !dead_tids.is_empty() {
                            {
                                let dead_clone = dead_tids.clone();
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: "text-[11px] text-accent hover:underline",
                                        onclick: move |_| prune_ib_watched_threads(&dead_clone),
                                        {t("Prune dead")}
                                    }
                                }
                            }
                        }
                    }
                    if let Some(cur_t) = current_thread.clone() {
                        div { class: "px-3 py-2 border-b border-border bg-accent/[0.06] flex items-center justify-between gap-2",
                            span { class: "text-[11px] font-medium text-text",
                                {if is_watching_current {
                                    t("Watching this thread")
                                } else {
                                    t("This thread is not watched")
                                }}
                            }
                            button {
                                r#type: "button",
                                class: if is_watching_current {
                                    "px-2 py-1 rounded-md bg-surface hover:bg-surface-hover border border-border text-[11px] font-medium text-text-muted hover:text-text flex-shrink-0 cursor-pointer"
                                } else {
                                    "px-2 py-1 rounded-md bg-accent hover:bg-accent-hover text-white text-[11px] font-semibold flex-shrink-0 cursor-pointer"
                                },
                                onclick: move |_| {
                                    let now_w = toggle_ib_watch_thread(
                                        cur_t.board_inst,
                                        cur_t.tid,
                                        &cur_t.slug,
                                        &cur_t.title,
                                        cur_t.reply_count,
                                        cur_t.is_nsfw,
                                    );
                                    crate::components::app::toasts::show(if now_w {
                                        t("Thread added to watcher.")
                                    } else {
                                        t("Thread removed from watcher.")
                                    });
                                },
                                {if is_watching_current { t("Unwatch") } else { t("Watch this thread") }}
                            }
                        }
                    }
                    if rows.is_empty() {
                        div { class: "px-3 py-4 text-center text-text-muted",
                            {t("No watched threads yet. Click Watch on any thread to track new replies.")}
                        }
                    } else {
                        div { class: "max-h-72 overflow-y-auto divide-y divide-border/60",
                            for (tid_b58, w, unread, is_pruned, quotes_you) in rows {
                                {
                                    let nav_route = format!("/ib/{}/thread/{tid_b58}", w.board_id);
                                    let tid_rm = tid_b58.clone();
                                    let display_title = if w.title.trim().is_empty() {
                                        tid_b58.chars().take(10).collect::<String>()
                                    } else {
                                        w.title.clone()
                                    };
                                    rsx! {
                                        div {
                                            key: "wt-{tid_b58}",
                                            class: "px-3 py-2 flex items-center justify-between gap-2 hover:bg-surface/70 transition-colors",
                                            button {
                                                r#type: "button",
                                                class: "flex-1 min-w-0 text-left space-y-0.5",
                                                onclick: move |_| {
                                                    open.set(false);
                                                    navigate_hash(&nav_route);
                                                },
                                                div { class: "flex items-center gap-1.5 min-w-0",
                                                    span { class: "font-mono text-[10px] text-accent flex-shrink-0", "/{w.slug}/" }
                                                    span { class: "text-text font-medium truncate min-w-0", title: "{display_title}", "{display_title}" }
                                                }
                                                div { class: "flex items-center gap-1.5 text-[10px]",
                                                    if is_pruned {
                                                        span { class: "text-amber-400 font-medium", {t("Pruned / Archived")} }
                                                    } else if unread > 0 {
                                                        span { class: "text-accent font-semibold",
                                                            {tf("+{n} new", &[("n", &unread.to_string())])}
                                                        }
                                                    } else {
                                                        span { class: "text-text-muted", {t("Up to date")} }
                                                    }
                                                    if quotes_you {
                                                        span { class: "px-1 py-0.2 rounded bg-amber-500/20 text-amber-400 font-semibold",
                                                            {t("Quotes you")}
                                                        }
                                                    }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "p-1 rounded text-text-muted hover:text-red-400 hover:bg-surface flex-shrink-0",
                                                title: t("Unwatch thread"),
                                                aria_label: t("Unwatch thread"),
                                                onclick: move |_| unwatch_ib_thread(&tid_rm),
                                                Ld { icon: LdX, size: 12 }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "px-3 py-2 border-t border-border bg-surface/35",
                        label { class: "inline-flex items-center gap-2 cursor-pointer select-none text-[11px] text-text-muted",
                            input {
                                r#type: "checkbox",
                                class: "accent-accent",
                                checked: auto_watch,
                                onchange: move |e| set_ib_auto_watch(e.checked()),
                            }
                            span { {t("Auto-watch threads when I post or reply")} }
                        }
                    }
                }
            }
        }
    }
}

/// Compact Imageboard anonymous posting privacy popover (`#/ib` & Board toolbar).
/// Lets users switch between Persistent, Session-only (RAM), and Burner-per-post
/// anonymous keys, or immediately wipe/rotate the local author salt & thread history.
#[component]
fn IbPrivacyButton(#[props(default = false)] tall: bool) -> Element {
    let mut open = use_signal(|| false);
    let mut clear_history = use_signal(|| false);

    let mode = IB_PREFS.read().author_identity_mode;
    let has_salt = has_active_ib_author_salt();
    let is_open = *open.read();
    let is_ephemeral_mode = mode != IbAuthorIdentityMode::Persistent;
    let h_cls = if tall { "h-9" } else { "h-7 sm:h-8" };

    let mode_badge = match mode {
        IbAuthorIdentityMode::Persistent => t("Device-local"),
        IbAuthorIdentityMode::SessionOnly => t("RAM only"),
        IbAuthorIdentityMode::BurnerPerPost => t("Burner"),
    };

    rsx! {
        div { class: "relative inline-flex flex-shrink-0",
            button {
                r#type: "button",
                class: if is_ephemeral_mode {
                    format!("{h_cls} inline-flex items-center justify-center gap-1.5 px-2 sm:px-2.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/45 text-amber-400 text-xs font-semibold transition-colors cursor-pointer")
                } else {
                    format!("{h_cls} inline-flex items-center justify-center gap-1.5 px-2 sm:px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text text-xs font-medium transition-colors cursor-pointer")
                },
                title: t("Anonymous posting privacy"),
                aria_label: t("Anonymous posting privacy"),
                aria_expanded: if is_open { "true" } else { "false" },
                onclick: move |evt| {
                    evt.stop_propagation();
                    let next = !*open.peek();
                    open.set(next);
                },
                Ld { icon: LdUserX, size: 13, class: "flex-shrink-0" }
                span { class: "hidden sm:inline", {t("Privacy")} }
            }
            if is_open {
                div {
                    class: "fixed inset-0 z-40 bg-black/25 sm:bg-transparent",
                    onclick: move |_| open.set(false),
                }
                div {
                    class: "fixed inset-x-3 top-24 mx-auto max-w-sm sm:mx-0 sm:inset-x-auto sm:absolute sm:right-0 sm:top-full sm:mt-1.5 z-50 sm:w-80 rounded-xl border border-border bg-panel shadow-2xl overflow-hidden text-xs",
                    onclick: move |evt| evt.stop_propagation(),
                    div { class: "px-3 py-2 border-b border-border bg-surface/50 flex items-center justify-between gap-2",
                        span { class: "font-semibold text-text", {t("Anonymous posting privacy")} }
                        span {
                            class: if is_ephemeral_mode {
                                "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-400 text-[10px] font-semibold"
                            } else {
                                "px-1.5 py-0.5 rounded-full bg-surface border border-border text-text-muted text-[10px] font-medium"
                            },
                            "{mode_badge}"
                        }
                    }
                    div { class: "p-3 space-y-2",
                        p { class: "text-[11px] text-text-muted leading-snug",
                            {t("Choose how this device stores the anonymous salt used for (You) tags, per-thread IDs, quick-edit, and self-delete.")}
                        }
                        div { class: "space-y-1.5",
                            button {
                                r#type: "button",
                                class: if mode == IbAuthorIdentityMode::Persistent {
                                    "w-full text-left p-2 rounded-lg border border-accent bg-accent/10 transition-colors"
                                } else {
                                    "w-full text-left p-2 rounded-lg border border-border bg-surface/50 hover:bg-surface-hover transition-colors"
                                },
                                onclick: move |_| set_ib_author_identity_mode(IbAuthorIdentityMode::Persistent),
                                div { class: "font-semibold text-text", {t("Device-local (default)")} }
                                div { class: "text-[11px] text-text-muted",
                                    {t("Keeps (You) tags, thread IDs, quick-edit, and self-delete across reloads.")}
                                }
                            }
                            button {
                                r#type: "button",
                                class: if mode == IbAuthorIdentityMode::SessionOnly {
                                    "w-full text-left p-2 rounded-lg border border-amber-500/60 bg-amber-500/10 transition-colors"
                                } else {
                                    "w-full text-left p-2 rounded-lg border border-border bg-surface/50 hover:bg-surface-hover transition-colors"
                                },
                                onclick: move |_| set_ib_author_identity_mode(IbAuthorIdentityMode::SessionOnly),
                                div { class: "font-semibold text-text", {t("Session only (RAM)")} }
                                div { class: "text-[11px] text-text-muted",
                                    {t("Never saved to disk. Clears (You) and author keys when you reload or close this tab.")}
                                }
                            }
                            button {
                                r#type: "button",
                                class: if mode == IbAuthorIdentityMode::BurnerPerPost {
                                    "w-full text-left p-2 rounded-lg border border-amber-500/60 bg-amber-500/10 transition-colors"
                                } else {
                                    "w-full text-left p-2 rounded-lg border border-border bg-surface/50 hover:bg-surface-hover transition-colors"
                                },
                                onclick: move |_| set_ib_author_identity_mode(IbAuthorIdentityMode::BurnerPerPost),
                                div { class: "font-semibold text-text", {t("Never save (burner per post)")} }
                                div { class: "text-[11px] text-text-muted",
                                    {t("Throwaway key for every post. No (You) tags, no self-delete, new ID on every reply.")}
                                }
                            }
                        }
                    }
                    div { class: "px-3 py-2.5 border-t border-border bg-surface/35 space-y-2",
                        label { class: "inline-flex items-center gap-2 cursor-pointer select-none text-[11px] text-text-muted",
                            input {
                                r#type: "checkbox",
                                class: "accent-accent",
                                checked: *clear_history.read(),
                                onchange: move |e| clear_history.set(e.checked()),
                            }
                            span { {t("Also clear watched threads & unread history")} }
                        }
                        button {
                            r#type: "button",
                            class: "w-full h-8 inline-flex items-center justify-center gap-1.5 px-3 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-red-400 font-semibold transition-colors cursor-pointer",
                            onclick: move |_| {
                                let also_hist = *clear_history.peek();
                                reset_ib_anonymous_identity(also_hist);
                                clear_history.set(false);
                                open.set(false);
                                crate::components::app::toasts::show(if also_hist {
                                    t("Anonymous identity and local thread history cleared.")
                                } else {
                                    t("Anonymous posting identity cleared.")
                                });
                            },
                            Ld { icon: LdRefreshCw, size: 12 }
                            span { {t("Reset anonymous identity")} }
                        }
                        p { class: "text-[10px] text-text-muted leading-snug",
                            {if has_salt {
                                t("Wipes your local author salt immediately. Previous posts will stop showing (You) and cannot be self-deleted.")
                            } else {
                                t("No local author salt is currently stored on this device.")
                            }}
                        }
                    }
                }
            }
        }
    }
}

/// Single Imageboard View (`/ib/:board_id`) — Classic Board default + Feed + Catalog.
#[component]
pub fn ImageboardBoardView(board_id: String) -> Element {
    let mut sort_mode = use_signal(|| "bump".to_string());
    let mut filter_q = use_signal(String::new);
    let mut show_new_thread = use_signal(|| false);
    let mut show_presidio = use_signal(|| false);
    let mut pending_report = use_signal(|| None::<PendingIbReport>);
    let media_nsfw = use_signal(|| false);
    #[allow(unused_mut)]
    let mut pending_media = use_signal(|| None::<PreparedIbMedia>);
    let mut mod_id_input = use_signal(String::new);
    let mut mod_label_input = use_signal(String::new);
    let dragging_files = use_signal(|| false);
    let mut show_hidden_threads_panel = use_signal(|| false);

    // Inline Quick Reply state (reply without leaving the board page!)
    let mut inline_reply_thread = use_signal(|| None::<[u8; 32]>);
    let inline_reply_nsfw = use_signal(|| false);
    #[allow(unused_mut)]
    let mut inline_reply_media = use_signal(|| None::<PreparedIbMedia>);

    // 4A Fork confirmation modal state
    let mut show_fork_modal = use_signal(|| false);
    let mut fork_slug = use_signal(String::new);
    let mut fork_title = use_signal(String::new);
    let mut fork_desc = use_signal(String::new);
    let mut fork_publish_dir = use_signal(|| true);
    let mut forking = use_signal(|| false);

    // 4B Delist / Step down & directory visibility state
    let mut confirm_owner_close = use_signal(|| false);
    let mut closing_board = use_signal(|| false);
    let mut toggling_visibility = use_signal(|| false);
    let mut confirm_remove_report = use_signal(|| None::<[u8; 32]>);
    let mut removing_report = use_signal(|| None::<[u8; 32]>);

    // Mobile 3-dots header menu, Time Machine rescue fork toggle, and revealed soft-hidden items
    let mut show_mobile_actions = use_signal(|| false);
    let mut show_rules = use_signal(|| false);
    let mut show_settings = use_signal(|| false);
    let mut fork_from_snapshot = use_signal(|| false);
    let mut revealed_hidden_threads = use_signal(HashSet::<[u8; 32]>::new);
    let mut revealed_hidden_posts = use_signal(HashSet::<[u8; 32]>::new);

    let board_bytes = parse_32_b58(&board_id).map(resolve_current_board_instance);
    let route_board_id_sync = board_id.clone();
    use_effect(use_reactive!(|route_board_id_sync| {
        sync_current_hash(&format!("/ib/{route_board_id_sync}"));
    }));
    let mut tracked_ib_board = use_signal(|| board_bytes);
    use_effect(use_reactive!(|board_bytes| {
        set_active_ib_route(board_bytes, None);
        if *tracked_ib_board.peek() != board_bytes {
            tracked_ib_board.set(board_bytes);
            *IB_BOARD_INFO_OPEN.write() = false;
        }
    }));
    use_drop(move || {
        clear_active_ib_route_if_matches(*tracked_ib_board.peek(), None);
    });

    // Ctrl+V clipboard image paste inside an Imageboard:
    // - If an inline Quick Reply is open, attaches to that reply.
    // - Otherwise automatically opens the New Thread composer with the pasted image ready.
    #[cfg(target_arch = "wasm32")]
    {
        let _paste_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_image_paste_listener(
                move |files| {
                    let Some(file) = files.into_iter().next() else {
                        return false;
                    };
                    if *show_settings.peek()
                        || *show_presidio.peek()
                        || *show_fork_modal.peek()
                        || *show_rules.peek()
                        || pending_report.peek().is_some()
                        || IB_LIGHTBOX.peek().is_some()
                    {
                        return false;
                    }
                    let Some(b_inst) = *tracked_ib_board.peek() else {
                        return false;
                    };
                    let Some(b_state) = IB_BOARDS.peek().get(&b_inst).cloned() else {
                        return false;
                    };
                    let now_val = now_ms();
                    if b_state.is_media_frozen()
                        || is_canary_expired(
                            b_state.presidio.last_heartbeat_ms,
                            b_state.config.canary_window_days,
                            now_val,
                        )
                    {
                        crate::components::app::toasts::show_error(t(
                            "Media uploads are currently frozen on this board.",
                        ));
                        return true;
                    }
                    let into_inline = inline_reply_thread.peek().is_some();
                    if !into_inline {
                        show_new_thread.set(true);
                    }
                    let is_nsfw = if into_inline {
                        *inline_reply_nsfw.peek()
                    } else {
                        *media_nsfw.peek()
                    };
                    let target_owner = ib_owner_founding_for_board(b_inst);
                    spawn(async move {
                        match crate::components::conversation::image_composer::read_web_file_bytes(
                            file,
                        )
                        .await
                        {
                            Ok((fname, mime, bytes)) => {
                                match prepare_media_v2_bytes(
                                    fname,
                                    mime,
                                    bytes,
                                    is_nsfw,
                                    target_owner,
                                )
                                .await
                                {
                                    Ok(prep) => {
                                        if into_inline {
                                            inline_reply_media.set(Some(prep));
                                        } else {
                                            pending_media.set(Some(prep));
                                            if let Some(el) = web_sys::window()
                                                .and_then(|w| w.document())
                                                .and_then(|d| {
                                                    d.get_element_by_id("ib-new-thread-composer")
                                                })
                                            {
                                                el.scroll_into_view();
                                            }
                                        }
                                        crate::components::app::toasts::show(t(
                                            "Image pasted from clipboard.",
                                        ));
                                    }
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            }
                            Err(err) => crate::components::app::toasts::show_error(err),
                        }
                    });
                    true
                },
            )
        });
        let _drop_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_file_drop_listener(
                dragging_files,
                move || {
                    if *show_settings.peek()
                        || *show_presidio.peek()
                        || *show_fork_modal.peek()
                        || *show_rules.peek()
                        || pending_report.peek().is_some()
                        || IB_LIGHTBOX.peek().is_some()
                    {
                        return false;
                    }
                    tracked_ib_board
                        .peek()
                        .and_then(|b_inst| IB_BOARDS.peek().get(&b_inst).cloned())
                        .is_some()
                },
                move |files| {
                    let total = files.len();
                    let Some(file) = files.into_iter().next() else {
                        return false;
                    };
                    let Some(b_inst) = *tracked_ib_board.peek() else {
                        return false;
                    };
                    let Some(b_state) = IB_BOARDS.peek().get(&b_inst).cloned() else {
                        return false;
                    };
                    let now_val = now_ms();
                    if b_state.is_media_frozen()
                        || is_canary_expired(
                            b_state.presidio.last_heartbeat_ms,
                            b_state.config.canary_window_days,
                            now_val,
                        )
                    {
                        crate::components::app::toasts::show_error(t(
                            "Media uploads are currently frozen on this board.",
                        ));
                        return true;
                    }
                    if total > 1 {
                        crate::components::app::toasts::show(t(
                            "Imageboard posts support one file at a time; attached the first file.",
                        ));
                    }
                    let into_inline = inline_reply_thread.peek().is_some();
                    if !into_inline {
                        show_new_thread.set(true);
                    }
                    let is_nsfw = if into_inline {
                        *inline_reply_nsfw.peek()
                    } else {
                        *media_nsfw.peek()
                    };
                    let target_owner = ib_owner_founding_for_board(b_inst);
                    spawn(async move {
                        match crate::components::conversation::image_composer::read_web_file_bytes(
                            file,
                        )
                        .await
                        {
                            Ok((fname, mime, bytes)) => {
                                match prepare_media_v2_bytes(
                                    fname,
                                    mime,
                                    bytes,
                                    is_nsfw,
                                    target_owner,
                                )
                                .await
                                {
                                    Ok(prep) => {
                                        if into_inline {
                                            inline_reply_media.set(Some(prep));
                                        } else {
                                            pending_media.set(Some(prep));
                                            if let Some(el) = web_sys::window()
                                                .and_then(|w| w.document())
                                                .and_then(|d| {
                                                    d.get_element_by_id("ib-new-thread-composer")
                                                })
                                            {
                                                el.scroll_into_view();
                                            }
                                        }
                                    }
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            }
                            Err(err) => crate::components::app::toasts::show_error(err),
                        }
                    });
                    true
                },
            )
        });
    }

    let mut last_fetched_board = use_signal(|| None::<([u8; 32], u64)>);
    let mut board_retry_nonce = use_signal(|| 0u64);
    use_effect(use_reactive!(|board_bytes| {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        let attempt = *board_retry_nonce.read();
        if ready {
            if let Some(inst) = board_bytes {
                if *last_fetched_board.peek() == Some((inst, attempt)) {
                    return;
                }
                last_fetched_board.set(Some((inst, attempt)));
                ensure_subscribed_overlays_loaded(KeySetId::from_bytes(inst));
                if let Some(cached) = IB_BOARDS.peek().get(&inst).cloned() {
                    record_board_observation(inst, &cached);
                }
                // Fetch the target board immediately at t=0 (hits local Freenet node
                // cache in milliseconds) instead of blocking behind `fetch_beta_directory`.
                crate::util::safe_spawn_local(async move {
                    let first = fetch_ib_board_with_migration(inst, true).await;
                    if first.is_err() && !IB_BOARDS.peek().contains_key(&inst) {
                        crate::util::sleep(std::time::Duration::from_secs(4)).await;
                        if !IB_BOARDS.peek().contains_key(&inst) {
                            let _ = fetch_ib_board_with_migration(inst, true).await;
                        }
                    }
                    sync_directory_entry_if_owner(inst).await;
                });
                crate::util::safe_spawn_local(async move {
                    fetch_beta_directory().await;
                    sync_directory_entry_if_owner(inst).await;
                });
            }
        }
    }));
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        let pow_engine = IB_PREFS.read().pow_signal_engine;
        if ready {
            ensure_recent_pow_signal_shards_loaded(
                PowSignalScope::ImageboardsDirectory,
                pow_engine,
            );
        }
    });
    use_effect(move || {
        let prefs_ready = cfg!(feature = "no-sync") || *IB_PREFS_LOADED_SIGNAL.read();
        if !prefs_ready {
            return;
        }
        let Some(inst) = board_bytes else {
            return;
        };
        let latest_bump = {
            let boards = IB_BOARDS.read();
            let cur = resolve_current_board_instance(inst);
            boards.get(&cur).map(|b| {
                b.threads
                    .values()
                    .map(|t| t.last_bump_ms)
                    .max()
                    .unwrap_or(1)
            })
        };
        if let Some(ts) = latest_bump {
            mark_ib_board_seen(inst, ts);
        }
    });
    // Smart auto-renew Presidio heartbeat when Owner/Safety Mod visits a clean board
    // (>= half the canary window elapsed, zero pending reports, not frozen/quarantined/overdue).
    let mut auto_renewed_board = use_signal(|| None::<[u8; 32]>);
    use_effect(move || {
        let ready = !cfg!(feature = "no-sync")
            && *SYNC_STATUS.read() == SynchronizerStatus::Connected
            && WEB_API.read().is_some()
            && *IB_PREFS_LOADED_SIGNAL.read();
        if !ready {
            return;
        }
        let Some(inst) = board_bytes else {
            return;
        };
        let cur = resolve_current_board_instance(inst);
        if *auto_renewed_board.peek() == Some(cur) {
            return;
        }
        let should_renew = {
            let prefs = IB_PREFS.read();
            let boards = IB_BOARDS.read();
            boards.get(&cur).is_some_and(|b| {
                let is_pres = resolve_presidio_role(cur, b).is_some();
                should_auto_renew_presidio_on_visit(
                    b,
                    is_pres,
                    prefs.auto_renew_presidio_on_visit,
                    &prefs.dismissed_reports,
                    now_ms(),
                )
            })
        };
        if should_renew {
            auto_renewed_board.set(Some(cur));
            crate::util::safe_spawn_local(async move {
                if let Ok(ep) =
                    presidio_advance_and_cleanup(cur, Vec::new(), Vec::new(), Vec::new()).await
                {
                    crate::components::app::toasts::show(tf(
                        "Presidio heartbeat auto-renewed (Epoch #{ep}).",
                        &[("ep", &ep.to_string())],
                    ));
                }
            });
        }
    });
    use_effect(move || {
        let pending = *IB_HEADER_CMD.read();
        let Some((target_inst, cmd)) = pending else {
            return;
        };
        if Some(target_inst) != board_bytes {
            return;
        }
        *IB_HEADER_CMD.write() = None;
        match cmd {
            IbHeaderCmd::ToggleNewThread => {
                let cur = *show_new_thread.peek();
                show_new_thread.set(!cur);
            }
            IbHeaderCmd::ToggleRules => {
                let cur = *show_rules.peek();
                show_rules.set(!cur);
            }
            IbHeaderCmd::ToggleSettings => {
                let cur = *show_settings.peek();
                show_settings.set(!cur);
            }
            IbHeaderCmd::TogglePresidio => {
                let cur = *show_presidio.peek();
                show_presidio.set(!cur);
            }
            IbHeaderCmd::OpenFork => {
                if let Some(b) = IB_BOARDS.peek().get(&target_inst) {
                    fork_from_snapshot.set(false);
                    fork_slug.set(b.config.slug.clone());
                    fork_title.set(b.config.title.clone());
                    fork_desc.set(b.config.description.clone());
                    fork_publish_dir.set(true);
                    show_fork_modal.set(true);
                }
            }
        }
    });

    let Some(board_inst) = board_bytes else {
        return rsx! {
            div { class: "p-6 text-center text-sm text-red-400", {t("Invalid imageboard ID.")} }
        };
    };

    let cur_board_id = bs58::encode(board_inst).into_string();
    let width_class = READING_WIDTH.read().container_class();
    let board_opt = IB_BOARDS.read().get(&board_inst).cloned();
    let view_mode = *IB_VIEW_MODE.read();
    let is_fav = IB_PREFS.read().favorites.contains(&cur_board_id)
        || IB_PREFS.read().favorites.contains(&board_id);
    let is_saved = IB_PREFS.read().saved_boards.contains(&cur_board_id)
        || IB_PREFS.read().saved_boards.contains(&board_id);
    let now = now_ms();

    let Some(board) = board_opt else {
        let ib_migrating = *IB_ACTIVE_MIGRATIONS.read() > 0 || *IB_DIRECTORY_MIGRATING.read();
        return rsx! {
            div { class: "flex-1 flex flex-col items-center justify-center p-8 gap-3 text-text-muted text-center",
                if ib_migrating {
                    div { class: "inline-flex items-center gap-2 text-sm font-medium text-info-fg",
                        Ld { icon: LdRefreshCw, size: 15, class: "animate-spin" }
                        span { {t("Automatically importing this imageboard from the previous contract version…")} }
                    }
                    p { class: "text-xs text-text-muted max-w-md",
                        {t("No need to refresh — it will open automatically.")}
                    }
                } else {
                    div { class: "inline-flex items-center gap-2 text-sm",
                        Ld { icon: LdRefreshCw, size: 14, class: "animate-spin" }
                        span { {t("Loading imageboard from Freenet…")} }
                    }
                }
                div { class: "flex items-center justify-center gap-2 flex-wrap",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text cursor-pointer",
                        onclick: move |_| {
                            let next = board_retry_nonce.peek().wrapping_add(1);
                            board_retry_nonce.set(next);
                        },
                        Ld { icon: LdRefreshCw, size: 12 }
                        span { {t("Retry")} }
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text cursor-pointer",
                        onclick: move |_| {
                            navigate_hash("/ib");
                        },
                        {t("Back to Imageboards")}
                    }
                }
            }
        };
    };

    let presidio_role = resolve_presidio_role(board_inst, &board);
    let can_presidio = presidio_role.is_some();
    let is_owner = presidio_role == Some(true);
    let media_in_epoch = board.media_count_in_current_epoch();
    let is_frozen = board.is_media_frozen();
    let is_quarantined = board.is_media_quarantined();
    let canary_expired =
        is_canary_expired(board.presidio.last_heartbeat_ms, board.config.canary_window_days, now);
    let cur_epoch = board.presidio.epoch;
    let sid = short_id_b58(&board_inst);
    let dot_color = board_color_hex(&board_inst);

    let (seen_map, watched_set, hidden_thread_set) = {
        let p = IB_PREFS.read();
        (
            p.thread_last_seen.clone(),
            p.watched_threads.keys().cloned().collect::<HashSet<String>>(),
            p.hidden_threads.clone(),
        )
    };
    let q = filter_q.read().trim().to_ascii_lowercase();
    let mut hidden_on_board: Vec<_> = Vec::new();
    let mut threads: Vec<_> = Vec::new();
    for t in board
        .threads
        .values()
        .filter(|t| !board.is_thread_hidden_by_author_delete(&t.thread_id))
    {
        let tid_b58 = bs58::encode(t.thread_id).into_string();
        if hidden_thread_set.contains(&tid_b58) {
            hidden_on_board.push(t.clone());
        } else {
            threads.push(t.clone());
        }
    }
    hidden_on_board.sort_by(|a, b| b.last_bump_ms.cmp(&a.last_bump_ms));
    if !q.is_empty() {
        threads.retain(|t| {
            let op_edit = effective_ib_post_edit(Some(&board), None, &t.op.post_id);
            let (eff_sub, eff_body) = effective_ib_post_text(&t.op, op_edit);
            eff_sub.to_ascii_lowercase().contains(&q)
                || eff_body.to_ascii_lowercase().contains(&q)
        });
    }
    let pinned_list = board.config.pinned_threads.clone();
    let pin_rank = |tid: &[u8; 32]| -> usize {
        pinned_list
            .iter()
            .position(|p| p == tid)
            .unwrap_or(usize::MAX)
    };
    match sort_mode.read().as_str() {
        "replies" => threads.sort_by(|a, b| {
            pin_rank(&a.thread_id)
                .cmp(&pin_rank(&b.thread_id))
                .then_with(|| b.reply_count.cmp(&a.reply_count))
        }),
        "media" => threads.sort_by(|a, b| {
            pin_rank(&a.thread_id)
                .cmp(&pin_rank(&b.thread_id))
                .then_with(|| b.media_count.cmp(&a.media_count))
        }),
        "newest" => threads.sort_by(|a, b| {
            pin_rank(&a.thread_id)
                .cmp(&pin_rank(&b.thread_id))
                .then_with(|| b.op.created_at_ms.cmp(&a.op.created_at_ms))
        }),
        _ => threads.sort_by(|a, b| {
            pin_rank(&a.thread_id)
                .cmp(&pin_rank(&b.thread_id))
                .then_with(|| b.last_bump_ms.cmp(&a.last_bump_ms))
        }),
    }

    let has_rules = !board.config.rules.trim().is_empty();
    let raid_active = board.config.pow_epoch > 0;
    let allow_tripcodes = board.config.effective_allow_tripcodes();
    let show_per_thread_ids = board.config.effective_per_thread_ids();
    let board_rating = board.config.effective_content_rating();
    let is_nsfw_board = board_rating == ContentRatingV2::Nsfw;
    let unblur_nsfw_thumbs = is_nsfw_board && IB_PREFS.read().unblur_nsfw_in_nsfw_boards;
    let board_id_for_fav = cur_board_id.clone();
    let board_id_for_fav_mob = cur_board_id.clone();
    let board_id_for_save = cur_board_id.clone();
    let board_id_for_save_mob = cur_board_id.clone();
    let board_id_for_save_banner = cur_board_id.clone();
    let board_id_for_copy = cur_board_id.clone();
    let board_id_for_copy_mob = cur_board_id.clone();
    let board_id_for_copy_id = cur_board_id.clone();
    let board_id_for_copy_id_mob = cur_board_id.clone();
    let board_id_for_copy_id_info = cur_board_id.clone();
    let board_id_for_post = cur_board_id.clone();
    let fork_cfg = board.config.clone();
    let fork_cfg_mob = board.config.clone();
    let fork_cfg_tm_info = board.config.clone();
    let fork_cfg_tm_alert = board.config.clone();
    let fork_cfg_modal = board.config.clone();
    let fork_threads_snapshot = board.threads.clone();
    let blocked_hashes_for_fork = board.presidio.blocked_media_hashes.clone();
    let resolved_board_rec = resolve_board_record_reactive(board_inst);
    let native_posts_count = resolved_board_rec
        .as_ref()
        .map(|rec| board.new_posts_count(rec.owner_founding, rec.salt, rec.fork_of))
        .unwrap_or(0);
    let (is_listed_in_dir, dir_entry_posts) = {
        let dir = IB_DIRECTORY.read();
        let entry = dir.entries.get(&board_inst).or_else(|| {
            resolved_board_rec.as_ref().and_then(|rec| {
                dir.entries.values().find(|e| {
                    e.owner_founding == rec.owner_founding
                        && e.salt == rec.salt
                        && e.fork_of == rec.fork_of
                })
            })
        });
        (
            entry.is_some(),
            entry.map(|e| e.new_posts_since_creation).unwrap_or(0),
        )
    };
    let has_community_posts = native_posts_count > 0 || dir_entry_posts > 0;
    let owner_stepped_down = board.config.owner_stepped_down;
    let info_open = *IB_BOARD_INFO_OPEN.read();
    let sidebar_mode_on_desktop =
        *BOARD_SWITCHER_LAYOUT.read() == BoardSwitcherLayout::Sidebar;

    let scope = KeySetId::from_bytes(board_inst);
    let scope_b58 = scope.to_base58();
    let active_mod_filter_count = MOD_OVERLAY_PREFS
        .read()
        .get(&scope_b58)
        .map(|p| p.subscribed_founders.len())
        .unwrap_or(0);
    let my_mod_seed = IB_PREFS.read().device_mod_seed;
    let writable_overlays = my_mod_seed
        .map(|seed| my_writable_public_overlays(scope, &seed))
        .unwrap_or_default();
    let tm_record = IB_TIME_MACHINE_RECORDS.read().get(&board_inst).cloned();
    let board_for_tm_dismiss = board.clone();
    let dismissed_reports = IB_PREFS.read().dismissed_reports.clone();
    let mut active_reports: Vec<_> = board
        .reports
        .values()
        .filter(|r| is_ib_report_active(&board, r, &dismissed_reports))
        .cloned()
        .collect();
    active_reports.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
    let mut reported_threads: std::collections::HashMap<[u8; 32], usize> =
        std::collections::HashMap::new();
    let mut reported_posts: std::collections::HashMap<[u8; 32], usize> =
        std::collections::HashMap::new();
    for r in &active_reports {
        *reported_threads.entry(r.thread_id).or_default() += 1;
        *reported_posts.entry(r.post_id).or_default() += 1;
    }
    let active_report_count = active_reports.len();
    let board_owner_founding = resolved_board_rec.as_ref().map(|rec| rec.owner_founding);
    let board_for_tm_export = board.clone();
    let board_for_tm_export_alert = board.clone();
    let board_for_settings = board.clone();
    let board_pow_eval = {
        let pow_engine = IB_PREFS.read().pow_signal_engine;
        let (pow_snapshot, dir_targets) = read_ib_pow_signal_snapshot(pow_engine);
        let pow_tid = ib_pow_signal_target_id(board_inst);
        let median_deboost = median_deboost_for_target(&pow_snapshot, &dir_targets, pow_tid);
        evaluate_signal(
            PowSignalScope::ImageboardsDirectory,
            &pow_snapshot,
            pow_tid,
            0,
            median_deboost,
        )
    };
    let dir_synced = cfg!(feature = "no-sync")
        || *IB_DIRECTORY_SYNCED.read()
        || !IB_DIRECTORY.read().entries.is_empty();
    let hide_contested_previews = should_hide_ib_contested_previews(
        is_listed_in_dir,
        dir_synced,
        is_fav,
        board_pow_eval.status,
    );

    rsx! {
        div { class: "flex-1 flex flex-col bg-bg overflow-hidden min-h-0",
            crate::components::conversation::image_composer::FileDropOverlay {
                active: *dragging_files.read(),
                title: if inline_reply_thread.read().is_some() {
                    t("Drop image or video to attach to reply")
                } else {
                    t("Drop image or video to start a new thread")
                },
                subtitle: t("PNG, JPEG, WebP, GIF, AVIF, WebM, MP4, MOV — you can add text before posting."),
            }
            div { class: "flex-1 min-h-0 overflow-y-auto flex flex-col",
                div { class: "{width_class} px-2 sm:px-4 py-2 sm:py-3 space-y-2.5 sm:space-y-3 flex-1",
                    // Streamlined Board Control Card:
                    // - Desktop TopBar mode (`!sidebar_mode`): title & global board actions live in the unified Top Bar;
                    //   this card holds ONLY the board-specific controls (Classic/Feed/Catalog + Contest/Defend + Filter + Sort).
                    // - Desktop Sidebar mode (`sidebar_mode`): Top Bar is hidden on desktop, so we keep a compact inline header row.
                    // - Mobile (`< md`, Option M1): board title stays in the top bar (not duplicated here);
                    //   Row 1: [←] [▤|☰|⊞] ... [⚑] [🛡] [🛡️] [⋮] [+]
                    //   Row 2: [Filter threads…] [Sort]
                    div { class: "rounded-xl border border-border bg-panel p-2 sm:p-3 space-y-2",
                        if sidebar_mode_on_desktop {
                            div { class: "hidden md:flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-border/50",
                                div { class: "flex items-center gap-1.5 min-w-0 flex-1",
                                    span { class: "w-2.5 h-2.5 rounded-full flex-shrink-0", style: "background-color: {dot_color};" }
                                    h1 { class: "text-base font-bold text-text truncate min-w-0", title: "/{board.config.slug}/ · {board.config.title}",
                                        "/{board.config.slug}/ · {board.config.title}"
                                    }
                                    if raid_active {
                                        span {
                                            class: "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-500 text-[10px] font-semibold flex-shrink-0",
                                            title: t("Elevated PoW is currently active on this board"),
                                            {t("Raid Mode")}
                                        }
                                    }
                                    if is_listed_in_dir && board_pow_eval.status == PowSignalStatus::Contested {
                                        span {
                                            class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-500 text-[10px] font-semibold flex-shrink-0",
                                            title: pow_signal_tooltip(&board_pow_eval),
                                            Ld { icon: LdTriangleAlert, size: 10 }
                                            span { {t("Contested")} }
                                        }
                                    } else if is_listed_in_dir && board_pow_eval.status == PowSignalStatus::Deboosted {
                                        span {
                                            class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-red-500/15 border border-red-500/35 text-red-400 text-[10px] font-semibold flex-shrink-0",
                                            title: pow_signal_tooltip(&board_pow_eval),
                                            Ld { icon: LdTriangleAlert, size: 10 }
                                            span { {t("Deboosted")} }
                                        }
                                    }
                                    if has_rules {
                                        button {
                                            r#type: "button",
                                            class: "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-[11px] font-medium text-text flex-shrink-0 transition-colors",
                                            title: t("Board rules"),
                                            aria_label: t("Board rules"),
                                            onclick: move |_| show_rules.set(true),
                                            Ld { icon: LdBookOpen, size: 12, class: "text-accent flex-shrink-0" }
                                            span { {t("Rules")} }
                                        }
                                    }
                                    if is_nsfw_board {
                                        button {
                                            r#type: "button",
                                            class: if unblur_nsfw_thumbs {
                                                "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-red-500/15 border border-red-500/45 text-[11px] font-semibold text-red-400 flex-shrink-0 transition-colors cursor-pointer"
                                            } else {
                                                "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-[11px] font-medium text-text-muted hover:text-text flex-shrink-0 transition-colors cursor-pointer"
                                            },
                                            title: t("Show NSFW thumbnails unblurred on NSFW boards (spoilers stay hidden)"),
                                            aria_label: t("NSFW previews"),
                                            aria_pressed: unblur_nsfw_thumbs,
                                            onclick: move |_| set_ib_unblur_nsfw_in_nsfw_boards(!unblur_nsfw_thumbs),
                                            if unblur_nsfw_thumbs {
                                                Ld { icon: LdEye, size: 12, class: "flex-shrink-0" }
                                            } else {
                                                Ld { icon: LdEyeOff, size: 12, class: "flex-shrink-0" }
                                            }
                                            span { {t("NSFW previews")} }
                                        }
                                    }
                                    if !is_listed_in_dir {
                                        span {
                                            class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-surface border border-border text-[10px] font-medium text-text-muted flex-shrink-0",
                                            title: t("Unlisted (invite-only by ID)"),
                                            Ld { icon: LdLock, size: 10 }
                                            span { {t("Unlisted")} }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 h-7 font-mono text-[11px] px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text flex-shrink-0 transition-colors cursor-pointer",
                                        title: t("Copy board ID"),
                                        aria_label: t("Copy board ID"),
                                        onclick: move |_| {
                                            crate::util::copy_to_clipboard(&board_id_for_copy_id);
                                            crate::components::app::toasts::show(t("Board ID copied."));
                                        },
                                        Ld { icon: LdCopy, size: 11, class: "flex-shrink-0" }
                                        span { "{sid}" }
                                    }
                                    button {
                                        r#type: "button",
                                        class: if info_open {
                                            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent/15 border border-accent/50 text-accent flex-shrink-0"
                                        } else {
                                            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text flex-shrink-0"
                                        },
                                        title: t("Board details, retention & presidio info"),
                                        aria_label: t("Board details, retention & presidio info"),
                                        onclick: move |_| {
                                            let cur = *IB_BOARD_INFO_OPEN.peek();
                                            *IB_BOARD_INFO_OPEN.write() = !cur;
                                        },
                                        Ld { icon: LdInfo, size: 13 }
                                    }
                                }
                                div { class: "flex items-center gap-1.5 flex-shrink-0",
                                    button {
                                        r#type: "button",
                                        class: if active_mod_filter_count > 0 {
                                            "h-8 inline-flex items-center justify-center gap-1 px-2.5 rounded-lg bg-accent/15 hover:bg-accent/20 border border-accent/40 text-xs text-accent font-medium transition-colors"
                                        } else {
                                            "h-8 inline-flex items-center justify-center gap-1 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors"
                                        },
                                        title: t("Mod Filters — optional user-chosen moderators & teams"),
                                        aria_label: t("Mod Filters"),
                                        onclick: move |_| open_ib_mod_overlay_modal(board_inst),
                                        if active_mod_filter_count > 0 {
                                            Ld { icon: LdShieldCheck, size: 14, class: "text-accent flex-shrink-0" }
                                        } else {
                                            Ld { icon: LdShield, size: 14, class: "flex-shrink-0" }
                                        }
                                        span { {t("Mod Filters")} }
                                        if active_mod_filter_count > 0 {
                                            span { class: "px-1.5 py-0.5 rounded-full text-[10px] leading-none font-semibold bg-accent/20 text-accent",
                                                "{active_mod_filter_count}"
                                            }
                                        }
                                    }
                                    if !is_listed_in_dir && !is_owner {
                                        button {
                                            r#type: "button",
                                            class: if is_saved {
                                                "h-8 inline-flex items-center justify-center gap-1 px-2.5 rounded-lg bg-accent/15 hover:bg-accent/20 border border-accent/40 text-xs text-accent font-medium transition-colors cursor-pointer"
                                            } else {
                                                "h-8 inline-flex items-center justify-center gap-1 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text hover:text-accent transition-colors cursor-pointer"
                                            },
                                            title: if is_saved { t("Saved to Private boards — click to remove") } else { t("Save board to Private boards") },
                                            aria_label: if is_saved { t("Remove from saved boards") } else { t("Save board") },
                                            aria_pressed: is_saved,
                                            onclick: move |_| {
                                                let was_saved = is_saved;
                                                toggle_ib_saved_board(&board_id_for_save);
                                                if !was_saved {
                                                    crate::components::app::toasts::show(t("Board saved to your Private boards list."));
                                                }
                                            },
                                            Ld { icon: LdBookmark, size: 13 }
                                            span { {if is_saved { t("Saved") } else { t("Save board") }} }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: if is_fav {
                                            "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-400"
                                        } else {
                                            "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted"
                                        },
                                        title: t("Toggle favorite"),
                                        aria_label: t("Toggle favorite"),
                                        onclick: move |_| toggle_ib_favorite(&board_id_for_fav),
                                        Ld { icon: LdStar, size: 14 }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text",
                                        title: t("Copy board link"),
                                        aria_label: t("Copy board link"),
                                        onclick: move |_| {
                                            let url = crate::util::freenet_open_url(&format!("/ib/{board_id_for_copy}"));
                                            crate::util::copy_to_clipboard(&url);
                                            crate::components::app::toasts::show(t("Board link copied."));
                                        },
                                        Ld { icon: LdLink, size: 14 }
                                    }
                                    if is_owner {
                                        button {
                                            r#type: "button",
                                            class: "h-8 inline-flex items-center justify-center gap-1 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text",
                                            title: t("Board Settings"),
                                            aria_label: t("Board Settings"),
                                            onclick: move |_| show_settings.set(true),
                                            Ld { icon: LdSlidersHorizontal, size: 13, class: "text-accent" }
                                            span { {t("Settings")} }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-8 inline-flex items-center justify-center gap-1 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text",
                                        title: t("Fork this imageboard"),
                                        aria_label: t("Fork this imageboard"),
                                        onclick: move |_| {
                                            fork_from_snapshot.set(false);
                                            fork_slug.set(fork_cfg.slug.clone());
                                            fork_title.set(fork_cfg.title.clone());
                                            fork_desc.set(fork_cfg.description.clone());
                                            fork_publish_dir.set(true);
                                            show_fork_modal.set(true);
                                        },
                                        Ld { icon: LdGitFork, size: 13, class: "text-accent" }
                                        span { {t("Fork")} }
                                    }
                                    if can_presidio {
                                        button {
                                            r#type: "button",
                                            class: "h-8 inline-flex items-center justify-center gap-1 px-2.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/50 text-xs text-amber-500 font-semibold transition-colors",
                                            title: if is_owner { t("Owner & Presidio control") } else { t("Safety Mod Presidio control") },
                                            aria_label: t("Presidio"),
                                            onclick: move |_| {
                                                let cur = *show_presidio.peek();
                                                show_presidio.set(!cur);
                                            },
                                            if is_owner {
                                                Ld { icon: LdCrown, size: 14 }
                                            } else {
                                                Ld { icon: LdShieldCheck, size: 14 }
                                            }
                                            span { {t("Presidio")} }
                                            if active_report_count > 0 {
                                                span { class: "px-1.5 py-0.5 rounded-full bg-red-500 text-white text-[10px] leading-none", "{active_report_count}" }
                                            }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-8 px-3 inline-flex items-center justify-center gap-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold",
                                        title: t("New thread"),
                                        aria_label: t("New thread"),
                                        onclick: move |_| {
                                            let cur = *show_new_thread.peek();
                                            show_new_thread.set(!cur);
                                        },
                                        Ld { icon: LdPlus, size: 15 }
                                        span { {t("New thread")} }
                                    }
                                }
                            }
                        }

                        // Mobile M1 Row 1: [←] [▤|☰|⊞] ... [⚑] [🛡] [🛡️] [⋮] [+]
                        div { class: "flex md:hidden items-center justify-between gap-1",
                            div { class: "flex items-center gap-1 flex-shrink-0",
                                button {
                                    r#type: "button",
                                    class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text flex-shrink-0",
                                    title: t("Back to Imageboards"),
                                    aria_label: t("Back to Imageboards"),
                                    onclick: move |_| { navigate_hash("/ib"); },
                                    Ld { icon: LdArrowLeft, size: 14 }
                                }
                                div {
                                    class: "inline-flex items-center p-0.5 rounded-lg bg-surface border border-border gap-0.5",
                                    role: "group",
                                    aria_label: t("Board view"),
                                    button {
                                        r#type: "button",
                                        class: if view_mode == IbViewMode::Classic {
                                            "h-6 w-7 inline-flex items-center justify-center rounded-md bg-accent/15 text-accent"
                                        } else {
                                            "h-6 w-7 inline-flex items-center justify-center rounded-md text-text-muted hover:text-text"
                                        },
                                        title: t("Classic Board"),
                                        aria_label: t("Classic Board"),
                                        aria_pressed: if view_mode == IbViewMode::Classic { "true" } else { "false" },
                                        onclick: move |_| set_ib_view_mode(IbViewMode::Classic),
                                        Ld { icon: LdMessagesSquare, size: 13 }
                                    }
                                    button {
                                        r#type: "button",
                                        class: if view_mode == IbViewMode::Feed {
                                            "h-6 w-7 inline-flex items-center justify-center rounded-md bg-accent/15 text-accent"
                                        } else {
                                            "h-6 w-7 inline-flex items-center justify-center rounded-md text-text-muted hover:text-text"
                                        },
                                        title: t("Feed"),
                                        aria_label: t("Feed"),
                                        aria_pressed: if view_mode == IbViewMode::Feed { "true" } else { "false" },
                                        onclick: move |_| set_ib_view_mode(IbViewMode::Feed),
                                        Ld { icon: LdList, size: 13 }
                                    }
                                    button {
                                        r#type: "button",
                                        class: if view_mode == IbViewMode::Catalog {
                                            "h-6 w-7 inline-flex items-center justify-center rounded-md bg-accent/15 text-accent"
                                        } else {
                                            "h-6 w-7 inline-flex items-center justify-center rounded-md text-text-muted hover:text-text"
                                        },
                                        title: t("Catalog"),
                                        aria_label: t("Catalog"),
                                        aria_pressed: if view_mode == IbViewMode::Catalog { "true" } else { "false" },
                                        onclick: move |_| set_ib_view_mode(IbViewMode::Catalog),
                                        Ld { icon: LdLayoutGrid, size: 13 }
                                    }
                                }
                            }
                            div { class: "flex items-center gap-1 flex-shrink-0",
                                if is_listed_in_dir {
                                    IbPowSignalActions {
                                        target_id: board_inst,
                                        eval: board_pow_eval,
                                        always_show_defend: true,
                                        icon_only: true,
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: if active_mod_filter_count > 0 {
                                        "relative h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent/15 border border-accent/40 text-accent transition-colors"
                                    } else {
                                        "relative h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors"
                                    },
                                    title: t("Mod Filters — optional user-chosen moderators & teams"),
                                    aria_label: t("Mod Filters"),
                                    aria_pressed: if active_mod_filter_count > 0 { "true" } else { "false" },
                                    onclick: move |_| open_ib_mod_overlay_modal(board_inst),
                                    if active_mod_filter_count > 0 {
                                        Ld { icon: LdShieldCheck, size: 13, class: "text-accent" }
                                        span { class: "absolute -top-1 -right-1 min-w-[14px] h-[14px] px-0.5 rounded-full bg-accent text-white text-[9px] leading-[14px] text-center font-bold",
                                            "{active_mod_filter_count}"
                                        }
                                    } else {
                                        Ld { icon: LdShield, size: 13 }
                                    }
                                }
                                IbPrivacyButton {}
                                div { class: "relative",
                                    button {
                                        r#type: "button",
                                        class: "relative h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text",
                                        title: t("Board actions"),
                                        aria_label: t("Board actions"),
                                        onclick: move |_| {
                                            let cur = *show_mobile_actions.peek();
                                            show_mobile_actions.set(!cur);
                                        },
                                        Ld { icon: LdEllipsisVertical, size: 14 }
                                        if can_presidio && active_report_count > 0 {
                                            span { class: "absolute -top-0.5 -right-0.5 w-2 h-2 rounded-full bg-red-500" }
                                        }
                                    }
                                    if *show_mobile_actions.read() {
                                        div {
                                            class: "fixed inset-0 z-30",
                                            onclick: move |_| show_mobile_actions.set(false),
                                        }
                                        div { class: "absolute right-0 top-8 z-40 w-52 rounded-xl border border-border bg-panel shadow-xl p-1 space-y-0.5 text-xs",
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                onclick: move |_| {
                                                    crate::util::copy_to_clipboard(&board_id_for_copy_id_mob);
                                                    crate::components::app::toasts::show(t("Board ID copied."));
                                                    show_mobile_actions.set(false);
                                                },
                                                span { class: "inline-flex items-center gap-2 min-w-0",
                                                    Ld { icon: LdCopy, size: 14, class: "text-text-muted flex-shrink-0" }
                                                    span { class: "truncate", {t("Copy board ID")} }
                                                }
                                                span { class: "font-mono text-[10px] text-text-muted flex-shrink-0", "{sid}" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                onclick: move |_| {
                                                    let cur = *IB_BOARD_INFO_OPEN.peek();
                                                    *IB_BOARD_INFO_OPEN.write() = !cur;
                                                    show_mobile_actions.set(false);
                                                },
                                                Ld { icon: LdInfo, size: 14, class: if info_open { "text-accent" } else { "text-text-muted" } }
                                                span { {t("Board details")} }
                                            }
                                            if has_rules {
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                    onclick: move |_| {
                                                        show_mobile_actions.set(false);
                                                        show_rules.set(true);
                                                    },
                                                    Ld { icon: LdBookOpen, size: 14, class: "text-accent" }
                                                    span { {t("Board rules")} }
                                                }
                                            }
                                            if !is_listed_in_dir && !is_owner {
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                    onclick: move |_| {
                                                        let was_saved = is_saved;
                                                        toggle_ib_saved_board(&board_id_for_save_mob);
                                                        if !was_saved {
                                                            crate::components::app::toasts::show(t("Board saved to your Private boards list."));
                                                        }
                                                        show_mobile_actions.set(false);
                                                    },
                                                    Ld { icon: LdBookmark, size: 14, class: if is_saved { "text-accent" } else { "text-text-muted" } }
                                                    span { {if is_saved { t("Remove from saved boards") } else { t("Save board") }} }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                onclick: move |_| {
                                                    toggle_ib_favorite(&board_id_for_fav_mob);
                                                    show_mobile_actions.set(false);
                                                },
                                                Ld { icon: LdStar, size: 14, class: if is_fav { "text-amber-400" } else { "text-text-muted" } }
                                                span { {if is_fav { t("Remove from favorites") } else { t("Toggle favorite") }} }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                onclick: move |_| {
                                                    let url = crate::util::freenet_open_url(&format!("/ib/{board_id_for_copy_mob}"));
                                                    crate::util::copy_to_clipboard(&url);
                                                    crate::components::app::toasts::show(t("Board link copied."));
                                                    show_mobile_actions.set(false);
                                                },
                                                Ld { icon: LdLink, size: 14, class: "text-text-muted" }
                                                span { {t("Copy board link")} }
                                            }
                                            if can_presidio {
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-amber-500 font-medium text-left",
                                                    onclick: move |_| {
                                                        let cur = *show_presidio.peek();
                                                        show_presidio.set(!cur);
                                                        show_mobile_actions.set(false);
                                                    },
                                                    span { class: "inline-flex items-center gap-2",
                                                        if is_owner {
                                                            Ld { icon: LdCrown, size: 14 }
                                                        } else {
                                                            Ld { icon: LdShieldCheck, size: 14 }
                                                        }
                                                        span { {t("Presidio")} }
                                                    }
                                                    if active_report_count > 0 {
                                                        span { class: "px-1.5 py-0.5 rounded-full bg-red-500 text-white text-[10px] leading-none", "{active_report_count}" }
                                                    }
                                                }
                                            }
                                            if is_owner {
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                    onclick: move |_| {
                                                        show_mobile_actions.set(false);
                                                        show_settings.set(true);
                                                    },
                                                    Ld { icon: LdSlidersHorizontal, size: 14, class: "text-accent" }
                                                    span { {t("Board Settings")} }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-surface text-text text-left",
                                                onclick: move |_| {
                                                    fork_from_snapshot.set(false);
                                                    fork_slug.set(fork_cfg_mob.slug.clone());
                                                    fork_title.set(fork_cfg_mob.title.clone());
                                                    fork_desc.set(fork_cfg_mob.description.clone());
                                                    fork_publish_dir.set(true);
                                                    show_mobile_actions.set(false);
                                                    show_fork_modal.set(true);
                                                },
                                                Ld { icon: LdGitFork, size: 14, class: "text-accent" }
                                                span { {t("Fork this imageboard")} }
                                            }
                                        }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold flex-shrink-0",
                                    title: t("New thread"),
                                    aria_label: t("New thread"),
                                    onclick: move |_| {
                                        let cur = *show_new_thread.peek();
                                        show_new_thread.set(!cur);
                                    },
                                    Ld { icon: LdPlus, size: 15 }
                                }
                            }
                        }

                        // Compact inline prompt for visitors on a private/unlisted board not yet saved
                        if dir_synced && !is_listed_in_dir && !is_owner && !is_saved {
                            div { class: "flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-accent/8 border border-accent/25 text-xs",
                                div { class: "flex items-center gap-1.5 text-text-muted min-w-0",
                                    Ld { icon: LdLock, size: 12, class: "text-accent flex-shrink-0" }
                                    span { class: "min-w-0",
                                        {t("Private board — not listed in the public directory.")}
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "h-7 inline-flex items-center gap-1 px-2.5 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors flex-shrink-0 cursor-pointer",
                                    onclick: move |_| {
                                        toggle_ib_saved_board(&board_id_for_save_banner);
                                        crate::components::app::toasts::show(t("Board saved to your Private boards list."));
                                    },
                                    Ld { icon: LdBookmark, size: 12 }
                                    span { {t("Save board")} }
                                }
                            }
                        }

                        // Desktop Single Bar + Mobile Row 2 (Filter + Sort)
                        div { class: "flex flex-wrap items-center justify-between gap-1.5",
                            div { class: "hidden md:flex items-center gap-1.5 text-xs",
                                button {
                                    r#type: "button",
                                    class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text flex-shrink-0 transition-colors cursor-pointer",
                                    title: t("Back to Imageboards"),
                                    aria_label: t("Back to Imageboards"),
                                    onclick: move |_| { navigate_hash("/ib"); },
                                    Ld { icon: LdArrowLeft, size: 14 }
                                }
                                button {
                                    r#type: "button",
                                    class: if view_mode == IbViewMode::Classic {
                                        "h-7 px-2.5 rounded-lg bg-accent/15 border border-accent text-accent font-semibold"
                                    } else {
                                        "h-7 px-2.5 rounded-lg bg-surface border border-border text-text-muted hover:text-text"
                                    },
                                    onclick: move |_| set_ib_view_mode(IbViewMode::Classic),
                                    {t("Classic Board")}
                                }
                                button {
                                    r#type: "button",
                                    class: if view_mode == IbViewMode::Feed {
                                        "h-7 px-2.5 rounded-lg bg-accent/15 border border-accent text-accent font-semibold"
                                    } else {
                                        "h-7 px-2.5 rounded-lg bg-surface border border-border text-text-muted hover:text-text"
                                    },
                                    onclick: move |_| set_ib_view_mode(IbViewMode::Feed),
                                    {t("Feed")}
                                }
                                button {
                                    r#type: "button",
                                    class: if view_mode == IbViewMode::Catalog {
                                        "h-7 px-2.5 rounded-lg bg-accent/15 border border-accent text-accent font-semibold"
                                    } else {
                                        "h-7 px-2.5 rounded-lg bg-surface border border-border text-text-muted hover:text-text"
                                    },
                                    onclick: move |_| set_ib_view_mode(IbViewMode::Catalog),
                                    {t("Catalog")}
                                }
                                if is_listed_in_dir {
                                    span { class: "h-4 w-px bg-border/80 mx-0.5 flex-shrink-0" }
                                    IbPowSignalActions {
                                        target_id: board_inst,
                                        eval: board_pow_eval,
                                        always_show_defend: true,
                                    }
                                }
                            }
                            div { class: "flex items-center gap-1.5 flex-1 min-w-0 md:flex-initial justify-end",
                                input {
                                    r#type: "text",
                                    class: "h-7 sm:h-8 px-2 rounded-lg bg-surface border border-border text-xs text-text placeholder:text-text-muted flex-1 md:flex-initial md:w-44 min-w-0",
                                    placeholder: t("Filter threads…"),
                                    value: "{filter_q}",
                                    oninput: move |e| filter_q.set(e.value()),
                                }
                                select {
                                    class: "h-7 sm:h-8 px-1.5 rounded-lg bg-surface border border-border text-xs text-text min-w-0 max-w-[138px] sm:max-w-none flex-shrink",
                                    value: "{sort_mode}",
                                    onchange: move |e| sort_mode.set(e.value()),
                                    option { value: "bump", {t("Sort: Latest bump")} }
                                    option { value: "replies", {t("Sort: Most replies")} }
                                    option { value: "media", {t("Sort: Most media")} }
                                    option { value: "newest", {t("Sort: Newest")} }
                                }
                                IbThreadWatcherButton {
                                    allow_nsfw: board_rating != ContentRatingV2::General,
                                }
                                div { class: "hidden md:inline-flex flex-shrink-0",
                                    IbPrivacyButton {}
                                }
                            }
                        }

                        // Collapsible board info (description, retention, PoW, presidio epoch)
                        if info_open {
                            div { class: "pt-2 border-t border-border/50 space-y-1.5 text-[11px] text-text-muted",
                                if !board.config.description.is_empty() {
                                    p { class: "text-text break-words", "{board.config.description}" }
                                }
                                div { class: "flex flex-wrap items-center gap-1.5",
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 font-mono px-1.5 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors cursor-pointer",
                                        title: t("Copy board ID"),
                                        aria_label: t("Copy board ID"),
                                        onclick: move |_| {
                                            crate::util::copy_to_clipboard(&board_id_for_copy_id_info);
                                            crate::components::app::toasts::show(t("Board ID copied."));
                                        },
                                        Ld { icon: LdCopy, size: 11, class: "flex-shrink-0" }
                                        span { "{sid}" }
                                    }
                                    if !is_listed_in_dir {
                                        span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted font-medium",
                                            Ld { icon: LdLock, size: 10 }
                                            span { {t("Unlisted")} }
                                        }
                                    }
                                    span {
                                        class: match board_rating {
                                            ContentRatingV2::Nsfw => "px-2 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-400 font-semibold",
                                            ContentRatingV2::Spicy => "px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-amber-500 font-semibold",
                                            _ => "px-2 py-0.5 rounded-full bg-surface border border-border",
                                        },
                                        {match board_rating {
                                            ContentRatingV2::Nsfw => t("NSFW"),
                                            ContentRatingV2::Spicy => t("Spicy"),
                                            _ => t("SFW"),
                                        }}
                                    }
                                    span { class: "px-2 py-0.5 rounded-full bg-surface border border-border",
                                        {tf("Max {n} threads", &[("n", &board.config.max_threads.to_string())])}
                                    }
                                    span { class: "px-2 py-0.5 rounded-full bg-surface border border-border",
                                        {tf("PoW {r}/{t}b", &[("r", &board.config.pow_bits_reply.to_string()), ("t", &board.config.pow_bits_thread.to_string())])}
                                    }
                                    if is_frozen || canary_expired {
                                        span { class: "px-2 py-0.5 rounded-full bg-red-500/15 border border-red-500/30 text-red-400 font-semibold",
                                            {t("Media frozen")}
                                        }
                                    } else {
                                        span { class: "px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-500 font-medium",
                                            {tf("Epoch #{ep} ({cur}/{max} media)", &[
                                                ("ep", &cur_epoch.to_string()),
                                                ("cur", &media_in_epoch.to_string()),
                                                ("max", &board.config.freeze_after_media.to_string()),
                                            ])}
                                        }
                                    }
                                }
                                // Local Time Machine snapshot controls
                                {
                                    let saved_threads = tm_record
                                        .as_ref()
                                        .map(|r| r.healthy.thread_count)
                                        .unwrap_or(board.threads.len());
                                    rsx! {
                                        div { class: "flex flex-wrap items-center justify-between gap-2 pt-2 mt-1 border-t border-border/50",
                                            div { class: "inline-flex items-center gap-1.5 text-text-muted",
                                                Ld { icon: LdHistory, size: 13, class: "text-accent flex-shrink-0" }
                                                span {
                                                    {tf("Local Time Machine: {n} threads saved on this device", &[("n", &saved_threads.to_string())])}
                                                }
                                            }
                                            div { class: "flex items-center gap-1.5 flex-wrap",
                                                if saved_threads > 0 {
                                                    button {
                                                        r#type: "button",
                                                        class: "h-7 inline-flex items-center gap-1 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-[11px] font-medium",
                                                        onclick: move |_| {
                                                            fork_from_snapshot.set(true);
                                                            fork_slug.set(fork_cfg_tm_info.slug.clone());
                                                            fork_title.set(fork_cfg_tm_info.title.clone());
                                                            fork_desc.set(fork_cfg_tm_info.description.clone());
                                                            fork_publish_dir.set(true);
                                                            show_fork_modal.set(true);
                                                        },
                                                        Ld { icon: LdGitFork, size: 11, class: "text-accent" }
                                                        span { {t("Fork from snapshot")} }
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "h-7 inline-flex items-center gap-1 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-[11px] font-medium",
                                                    onclick: move |_| {
                                                        match export_snapshot_json(board_inst, Some(&board_for_tm_export)) {
                                                            Ok(()) => crate::components::app::toasts::show(t("Local snapshot exported.")),
                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                        }
                                                    },
                                                    Ld { icon: LdDownload, size: 11 }
                                                    span { {t("Export (.json)")} }
                                                }
                                            }
                                        }
                                    }
                                }
                                // Directory PoW Signal (`Deboosted / Contested`) status details (public boards only)
                                if is_listed_in_dir {
                                    div { class: "flex flex-wrap items-center justify-between gap-2 pt-2 mt-1 border-t border-border/50",
                                        div { class: "inline-flex items-center gap-1.5 text-text-muted min-w-0",
                                            Ld { icon: LdFlag, size: 12, class: "text-amber-500 flex-shrink-0" }
                                            span { title: pow_signal_tooltip(&board_pow_eval),
                                                {match board_pow_eval.status {
                                                    PowSignalStatus::Contested => t("Directory prominence: Contested (72h review window)"),
                                                    PowSignalStatus::Deboosted => t("Directory prominence: Deboosted (collapsed by default)"),
                                                    PowSignalStatus::Normal => t("Directory prominence: Normal"),
                                                }}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "h-5 w-5 inline-flex items-center justify-center rounded text-accent hover:bg-surface transition-colors flex-shrink-0 cursor-pointer",
                                                title: t("How the Community PoW filter works"),
                                                aria_label: t("How the Community PoW filter works"),
                                                onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = true,
                                                Ld { icon: LdInfo, size: 12 }
                                            }
                                        }
                                        IbPowSignalActions {
                                            target_id: board_inst,
                                            eval: board_pow_eval,
                                            always_show_defend: true,
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if hide_contested_previews {
                        div { class: "rounded-xl border border-amber-500/45 bg-amber-500/10 px-3 py-2 text-xs text-amber-500 flex items-center justify-between gap-2",
                            div { class: "flex items-center gap-2 min-w-0",
                                Ld { icon: LdTriangleAlert, size: 14, class: "flex-shrink-0" }
                                span { class: "min-w-0",
                                    {t("Media previews are hidden automatically because this board is contested by community PoW signals.")}
                                }
                            }
                            button {
                                r#type: "button",
                                class: "h-6 w-6 inline-flex items-center justify-center rounded-md hover:bg-amber-500/15 flex-shrink-0 cursor-pointer",
                                title: t("How the Community PoW filter works"),
                                aria_label: t("How the Community PoW filter works"),
                                onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = true,
                                Ld { icon: LdInfo, size: 14 }
                            }
                        }
                    }

                    // Local Time Machine Mass-Deletion Alert Banner (frozen healthy snapshot ready to fork!)
                    if let Some(ref rec) = tm_record {
                        if let Some(ref alert) = rec.alert {
                            div { class: "rounded-xl border border-amber-500/60 bg-amber-500/10 p-3.5 text-xs space-y-2",
                                div { class: "flex items-start gap-2",
                                    Ld { icon: LdHistory, size: 16, class: "text-amber-500 flex-shrink-0 mt-0.5" }
                                    div { class: "space-y-0.5 min-w-0",
                                        p { class: "font-semibold text-amber-500",
                                            {tf("Local Time Machine: sudden mass deletion detected ({prev} → {cur} threads)", &[
                                                ("prev", &alert.prev_threads.to_string()),
                                                ("cur", &alert.cur_threads.to_string()),
                                            ])}
                                        }
                                        p { class: "text-text-muted leading-relaxed",
                                            {tf("Your browser froze the last healthy local snapshot ({saved} threads preserved, excluding any blocked media hashes). You can launch a 1-Click Fork from the saved snapshot to rescue this community.", &[
                                                ("saved", &rec.healthy.thread_count.to_string()),
                                            ])}
                                        }
                                    }
                                }
                                div { class: "flex flex-wrap items-center gap-2",
                                    button {
                                        r#type: "button",
                                        class: "h-8 inline-flex items-center gap-1.5 px-3 rounded-lg bg-amber-500 hover:bg-amber-600 text-black font-semibold",
                                        onclick: move |_| {
                                            fork_from_snapshot.set(true);
                                            fork_slug.set(fork_cfg_tm_alert.slug.clone());
                                            fork_title.set(fork_cfg_tm_alert.title.clone());
                                            fork_desc.set(fork_cfg_tm_alert.description.clone());
                                            fork_publish_dir.set(true);
                                            show_fork_modal.set(true);
                                        },
                                        Ld { icon: LdGitFork, size: 13 }
                                        span { {t("Fork from healthy snapshot")} }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-8 inline-flex items-center gap-1 px-2.5 rounded-lg bg-panel hover:bg-surface-hover border border-border text-text font-medium",
                                        onclick: move |_| {
                                            match export_snapshot_json(board_inst, Some(&board_for_tm_export_alert)) {
                                                Ok(()) => crate::components::app::toasts::show(t("Local snapshot exported.")),
                                                Err(e) => crate::components::app::toasts::show_error(e),
                                            }
                                        },
                                        Ld { icon: LdDownload, size: 12 }
                                        span { {t("Export (.json)")} }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-8 px-2.5 rounded-lg bg-transparent hover:bg-surface text-text-muted hover:text-text",
                                        onclick: move |_| {
                                            dismiss_alert_and_accept_current(board_inst, &board_for_tm_dismiss);
                                            crate::components::app::toasts::show(t("Time Machine alert dismissed."));
                                        },
                                        {t("Dismiss alert")}
                                    }
                                }
                            }
                        }
                    }

                    // Active replacement board callout when this board is abandoned or canary-overdue
                    if owner_stepped_down || canary_expired {
                        {
                            let cur_slug_lower = board.config.slug.to_ascii_lowercase();
                            let dir_snap = IB_DIRECTORY.read();
                            let live_snap = IB_BOARDS.read();
                            let pow_engine = IB_PREFS.read().pow_signal_engine;
                            let pow_filter_on = *IB_POW_SIGNAL_FILTER_ON.read();
                            let (pow_snapshot, all_dir_targets) = read_ib_pow_signal_snapshot(pow_engine);
                            let active_replacement = dir_snap
                                .entries
                                .values()
                                .filter_map(|e| {
                                    let resolved = ib_board_instance_from_parts(
                                        e.owner_founding,
                                        e.salt,
                                        e.fork_of,
                                    );
                                    if resolved == board_inst
                                        || e.slug.to_ascii_lowercase() != cur_slug_lower
                                        || dir_snap.delisted.contains_key(&e.board_instance)
                                        || dir_snap.delisted.contains_key(&resolved)
                                    {
                                        return None;
                                    }
                                    let eff_stepped = e.owner_stepped_down
                                        || live_snap
                                            .get(&resolved)
                                            .is_some_and(|lb| lb.config.owner_stepped_down);
                                    let eff_frozen = live_snap
                                        .get(&resolved)
                                        .map(|lb| lb.is_media_frozen())
                                        .unwrap_or(e.media_frozen);
                                    let eff_hb = live_snap
                                        .get(&resolved)
                                        .map(|lb| lb.presidio.last_heartbeat_ms.max(e.last_heartbeat_ms))
                                        .unwrap_or(e.last_heartbeat_ms);
                                    let eff_win = live_snap
                                        .get(&resolved)
                                        .map(|lb| lb.config.canary_window_days)
                                        .unwrap_or(e.canary_window_days);
                                    if eff_stepped
                                        || eff_frozen
                                        || is_canary_expired(eff_hb, eff_win, now)
                                    {
                                        return None;
                                    }
                                    if pow_filter_on {
                                        let pow_tid = ib_pow_signal_target_id(resolved);
                                        let median_deboost = median_deboost_for_target(
                                            &pow_snapshot,
                                            &all_dir_targets,
                                            pow_tid,
                                        );
                                        let eval = evaluate_signal(
                                            PowSignalScope::ImageboardsDirectory,
                                            &pow_snapshot,
                                            pow_tid,
                                            0,
                                            median_deboost,
                                        );
                                        if eval.status == PowSignalStatus::Deboosted {
                                            return None;
                                        }
                                    }
                                    Some((resolved, e))
                                })
                                .max_by_key(|(_, e)| (e.reply_count, e.thread_count, e.updated_at_ms))
                                .map(|(resolved, e)| {
                                    (
                                        resolved,
                                        e.slug.clone(),
                                        e.thread_count,
                                        e.reply_count,
                                    )
                                });

                            if let Some((alt_inst, alt_slug, alt_threads, alt_replies)) = active_replacement {
                                let alt_b58 = bs58::encode(alt_inst).into_string();
                                let alt_sid = short_id_b58(&alt_inst);
                                let overdue_days = (canary_overdue_ms(
                                    board.presidio.last_heartbeat_ms,
                                    board.config.canary_window_days,
                                    now,
                                ) / MS_PER_DAY)
                                    .max(1);
                                let msg = if owner_stepped_down {
                                    tf(
                                        "This board is abandoned. An actively moderated /{slug}/ board is available ({threads} threads, {replies} replies · #{id}).",
                                        &[
                                            ("slug", &alt_slug),
                                            ("threads", &alt_threads.to_string()),
                                            ("replies", &alt_replies.to_string()),
                                            ("id", &alt_sid),
                                        ],
                                    )
                                } else {
                                    tf(
                                        "This board has been unattended for {days} day(s). An actively moderated /{slug}/ board is available ({threads} threads, {replies} replies · #{id}).",
                                        &[
                                            ("days", &overdue_days.to_string()),
                                            ("slug", &alt_slug),
                                            ("threads", &alt_threads.to_string()),
                                            ("replies", &alt_replies.to_string()),
                                            ("id", &alt_sid),
                                        ],
                                    )
                                };
                                let open_lbl = tf("Open active /{slug}/", &[("slug", &alt_slug)]);
                                rsx! {
                                    div { class: "rounded-xl border border-accent/45 bg-accent/10 p-3.5 text-xs flex flex-wrap items-center justify-between gap-3",
                                        div { class: "space-y-0.5 min-w-0 flex-1",
                                            p { class: "font-semibold text-accent",
                                                {tf("An active /{slug}/ board is available", &[("slug", &alt_slug)])}
                                            }
                                            p { class: "text-text-muted",
                                                "{msg}"
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold transition-colors flex-shrink-0 cursor-pointer",
                                            onclick: move |_| {
                                                navigate_hash(&format!("/ib/{alt_b58}"));
                                            },
                                            "{open_lbl}"
                                        }
                                    }
                                }
                            } else {
                                rsx! {}
                            }
                        }
                    }

                    // 4B Owner Stepped Down Banner (community preserved, Fork invited!)
                    if owner_stepped_down {
                        div { class: "rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs flex flex-wrap items-center justify-between gap-2",
                            div { class: "space-y-0.5 min-w-0",
                                p { class: "font-semibold text-amber-500",
                                    {t("The Owner has stepped down from this board.")}
                                }
                                p { class: "text-text-muted",
                                    {t("All existing threads remain accessible. Use Fork above to continue this community under new moderation with all threads inherited.")}
                                }
                            }
                        }
                    }

                    // Activity-Budget Freeze / Auto-Quarantine / Canary Banner
                    if is_frozen || canary_expired {
                        div { class: "rounded-xl border border-red-500/40 bg-red-500/10 p-3.5 text-xs flex flex-wrap items-center justify-between gap-3",
                            div { class: "space-y-1 min-w-0 flex-1",
                                p { class: "font-semibold text-red-400",
                                    {t("Media uploads paused & recent epoch media quarantined.")}
                                }
                                p { class: "text-text-muted",
                                    {t("Owner or a delegated Safety Mod must review the current epoch and renew presidio, or the community can launch a 1-Click Fork above.")}
                                }
                            }
                            if can_presidio {
                                div { class: "flex items-center gap-2 flex-wrap flex-shrink-0",
                                    if !active_reports.is_empty() {
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-red-500/40 text-red-300 font-semibold transition-colors",
                                            onclick: move |_| show_presidio.set(true),
                                            {tf("Review reports ({n})", &[("n", &active_reports.len().to_string())])}
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold transition-colors",
                                        onclick: move |_| {
                                            spawn(async move {
                                                match presidio_advance_and_cleanup(board_inst, Vec::new(), Vec::new(), Vec::new()).await {
                                                    Ok(ep) => crate::components::app::toasts::show(
                                                        tf("Presidio renewed (Epoch #{ep}).", &[("ep", &ep.to_string())])
                                                    ),
                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                }
                                            });
                                        },
                                        {t("Renew Heartbeat & Advance Epoch")}
                                    }
                                }
                            }
                        }
                    } else if is_quarantined {
                        div { class: "rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs flex flex-wrap items-center justify-between gap-2.5",
                            span { class: "text-amber-500 min-w-0 flex-1",
                                {t("Auto-quarantine threshold reached for this epoch: newly uploaded media are hidden until Owner or Safety Mod reviews.")}
                            }
                            if can_presidio {
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold flex-shrink-0 transition-colors",
                                    onclick: move |_| {
                                        spawn(async move {
                                            match presidio_advance_and_cleanup(board_inst, Vec::new(), Vec::new(), Vec::new()).await {
                                                Ok(ep) => crate::components::app::toasts::show(
                                                    tf("Presidio renewed (Epoch #{ep}).", &[("ep", &ep.to_string())])
                                                ),
                                                Err(e) => crate::components::app::toasts::show_error(e),
                                            }
                                        });
                                    },
                                    {t("Renew Heartbeat & Advance Epoch")}
                                }
                            }
                        }
                    }

                    // Owner & Safety Mods Presidio Panel
                    if *show_presidio.read() && can_presidio {
                        div { class: "rounded-xl border border-accent/40 bg-panel p-4 space-y-3 text-xs",
                            div { class: "flex items-center justify-between gap-2 flex-wrap",
                                span { class: "font-bold text-sm text-text",
                                    {tf("Presidio & Safety Control (Epoch #{ep})", &[("ep", &cur_epoch.to_string())])}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold",
                                    onclick: move |_| {
                                        spawn(async move {
                                            match presidio_advance_and_cleanup(board_inst, Vec::new(), Vec::new(), Vec::new()).await {
                                                Ok(ep) => crate::components::app::toasts::show(
                                                    tf("Presidio renewed (Epoch #{ep}).", &[("ep", &ep.to_string())])
                                                ),
                                                Err(e) => crate::components::app::toasts::show_error(e),
                                            }
                                        });
                                    },
                                    {t("Renew Heartbeat & Advance Epoch")}
                                }
                            }

                            // Per-board notification mode (device-local)
                            {
                                let cur_notify_mode = effective_ib_board_notify_mode(
                                    &IB_PREFS.read(),
                                    board_inst,
                                    true,
                                );
                                rsx! {
                                    div { class: "flex items-center justify-between gap-2 flex-wrap pt-2 border-t border-border/60",
                                        span { class: "text-text-muted font-medium",
                                            {t("Notifications")}
                                        }
                                        select {
                                            class: "px-2 py-1 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                                            aria_label: t("Notifications"),
                                            value: "{cur_notify_mode.as_str()}",
                                            onchange: move |ev| {
                                                set_ib_board_notify_mode(
                                                    board_inst,
                                                    IbBoardNotificationMode::from_str(&ev.value()),
                                                );
                                            },
                                            option { value: "all", {t("All posts")} }
                                            option { value: "reports", {t("Reports only")} }
                                            option { value: "off", {t("Off")} }
                                        }
                                    }
                                    label { class: "flex items-center gap-2 pt-2 border-t border-border/60 text-xs text-text-muted cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "accent-accent",
                                            checked: IB_PREFS.read().auto_renew_presidio_on_visit,
                                            onchange: move |ev| set_ib_auto_renew_presidio(ev.checked()),
                                        }
                                        span {
                                            {t("Auto-renew Presidio heartbeat when opening a clean board (no pending reports or quarantine)")}
                                        }
                                    }
                                }
                            }

                            // Pending anonymous PoW reports queue (resolved & dismissed reports filtered out)
                            div { class: "space-y-2 pt-2 border-t border-border/60",
                                if active_reports.is_empty() {
                                    p { class: "text-[11px] text-text-muted",
                                        {t("No pending reports.")}
                                    }
                                } else {
                                    p { class: "font-semibold text-red-400",
                                        {tf("Pending Reports ({n})", &[("n", &active_reports.len().to_string())])}
                                    }
                                    for rep in active_reports.iter().cloned() {
                                        {
                                            let tid = rep.thread_id;
                                            let pid = rep.post_id;
                                            let rid = rep.report_id;
                                            let tid_b58 = bs58::encode(tid).into_string();
                                            let nav_b_rep = board_id.clone();
                                            let nav_t_rep = tid_b58.clone();
                                            let thread_summary = board.threads.get(&tid);
                                            let cached_ts = board_owner_founding.and_then(|of| {
                                                let ti = ib_instance_bytes(&ImageboardParamsV1::Thread {
                                                    protocol_version: PROTOCOL_VERSION,
                                                    board_instance: board_inst,
                                                    owner_founding: of,
                                                    thread_id: tid,
                                                });
                                                IB_THREADS.read().get(&ti).cloned()
                                            });
                                            let matched_post: Option<IbPostV1> = thread_summary
                                                .and_then(|t| {
                                                    if t.op.post_id == pid {
                                                        Some(t.op.clone())
                                                    } else {
                                                        t.last_replies
                                                            .iter()
                                                            .find(|r| r.post_id == pid)
                                                            .cloned()
                                                    }
                                                })
                                                .or_else(|| {
                                                    cached_ts.as_ref().and_then(|ts| {
                                                        if ts.op.as_ref().is_some_and(|op| op.post_id == pid) {
                                                            ts.op.clone()
                                                        } else {
                                                            ts.replies.get(&pid).cloned()
                                                        }
                                                    })
                                                });
                                            let is_op_rep = matched_post
                                                .as_ref()
                                                .map(|p| p.is_op)
                                                .unwrap_or_else(|| {
                                                    thread_summary.is_some_and(|t| t.op.post_id == pid)
                                                });
                                            let media_opt = matched_post
                                                .as_ref()
                                                .and_then(|p| p.media.clone());
                                            let has_media = media_opt.is_some() || rep.media_sha256.is_some();
                                            let thread_title = thread_summary
                                                .filter(|t| !t.op.subject.is_empty())
                                                .map(|t| t.op.subject.clone())
                                                .unwrap_or_else(|| short_id_b58(&tid));
                                            let post_excerpt = matched_post
                                                .as_ref()
                                                .map(|p| short_report_preview(&p.subject, &p.body))
                                                .unwrap_or_default();
                                            rsx! {
                                                div {
                                                    key: "rep-{bs58::encode(rid).into_string()}",
                                                    class: "p-2.5 rounded-lg bg-surface border border-red-500/30 space-y-1.5",
                                                    div { class: "flex items-start justify-between gap-2 flex-wrap",
                                                        div { class: "min-w-0 flex-1 space-y-1",
                                                            div { class: "flex items-center gap-1.5 flex-wrap",
                                                                span {
                                                                    class: if is_op_rep {
                                                                        "px-1.5 py-0.5 rounded bg-accent text-white text-[10px] font-semibold"
                                                                    } else {
                                                                        "px-1.5 py-0.5 rounded bg-panel border border-border text-text-muted text-[10px] font-semibold"
                                                                    },
                                                                    {if is_op_rep { t("OP") } else { t("Reply") }}
                                                                }
                                                                if has_media {
                                                                    span { class: "px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-amber-500 text-[10px] font-medium",
                                                                        {t("Media")}
                                                                    }
                                                                }
                                                                strong { class: "text-text truncate", "{thread_title}" }
                                                                span { class: "text-[10px] text-text-muted whitespace-nowrap",
                                                                    "{format_age_short(rep.created_at_ms, now)}"
                                                                }
                                                            }
                                                            if !post_excerpt.is_empty() {
                                                                p { class: "text-[11px] text-text-muted line-clamp-2 break-words bg-panel/60 rounded px-2 py-1 border border-border/50",
                                                                    "{post_excerpt}"
                                                                }
                                                            } else {
                                                                p { class: "text-[11px] text-text-muted italic",
                                                                    {t("Open thread to view this reply.")}
                                                                }
                                                            }
                                                            p { class: "text-[11px] text-red-400 break-words",
                                                                {tf("Reason: {reason}", &[("reason", &rep.reason)])}
                                                            }
                                                        }
                                                        div { class: "flex items-center gap-1.5 flex-wrap flex-shrink-0",
                                                            button {
                                                                r#type: "button",
                                                                class: "px-2 py-1 rounded bg-panel hover:bg-surface-hover border border-border text-text font-medium",
                                                                onclick: move |_| {
                                                                    navigate_hash(&format!("/ib/{nav_b_rep}/thread/{nav_t_rep}"));
                                                                },
                                                                {t("Open thread")}
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "px-2 py-1 rounded bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text font-medium",
                                                                title: t("Keep post and clear this report"),
                                                                onclick: move |_| {
                                                                    dismiss_ib_report_locally(&rid);
                                                                    crate::components::app::toasts::show(t("Report dismissed."));
                                                                },
                                                                {t("Dismiss")}
                                                            }
                                                            {
                                                                let rid_busy = *removing_report.read() == Some(rid);
                                                                let rid_confirm = *confirm_remove_report.read() == Some(rid);
                                                                if rid_busy {
                                                                    rsx! {
                                                                        button {
                                                                            r#type: "button",
                                                                            disabled: true,
                                                                            class: "px-2.5 py-1 rounded bg-red-500/15 border border-red-500/30 text-red-400/70 font-semibold cursor-wait",
                                                                            {t("Removing…")}
                                                                        }
                                                                    }
                                                                } else if rid_confirm {
                                                                    rsx! {
                                                                        div { class: "inline-flex items-center gap-1",
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "px-2.5 py-1 rounded bg-red-600 hover:bg-red-500 text-white font-semibold transition-colors",
                                                                                onclick: move |_| {
                                                                                    let rm_threads = if is_op_rep { vec![tid] } else { Vec::new() };
                                                                                    let rm_posts = if is_op_rep { Vec::new() } else { vec![(tid, pid)] };
                                                                                    let rm_media = media_opt.clone().into_iter().collect();
                                                                                    confirm_remove_report.set(None);
                                                                                    removing_report.set(Some(rid));
                                                                                    spawn(async move {
                                                                                        match presidio_advance_and_cleanup(board_inst, rm_threads, rm_posts, rm_media).await {
                                                                                            Ok(_) => {
                                                                                                dismiss_ib_report_locally(&rid);
                                                                                                crate::components::app::toasts::show(t("Removed & physically retired media."));
                                                                                            }
                                                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                                                        }
                                                                                        removing_report.set(None);
                                                                                    });
                                                                                },
                                                                                {t("Confirm removal")}
                                                                            }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "px-2 py-1 rounded bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text font-medium",
                                                                                onclick: move |_| confirm_remove_report.set(None),
                                                                                {t("Cancel")}
                                                                            }
                                                                        }
                                                                    }
                                                                } else {
                                                                    rsx! {
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "px-2.5 py-1 rounded bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-400 font-semibold",
                                                                            onclick: move |_| confirm_remove_report.set(Some(rid)),
                                                                            {t("Remove & Retire")}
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
                                }
                            }

                            // Owner-only Safety Mod delegation manager
                            if is_owner {
                                div { class: "space-y-2 pt-2 border-t border-border/60",
                                    p { class: "font-semibold text-text",
                                        {tf("Delegated Safety Mods ({n}) · Quorum {q}-of-N", &[
                                            ("n", &board.config.safety_mods.len().to_string()),
                                            ("q", &board.config.safety_mod_quorum.to_string()),
                                        ])}
                                    }
                                    div { class: "flex flex-wrap items-center gap-2",
                                        input {
                                            r#type: "text",
                                            class: "flex-1 min-w-[200px] h-8 px-2.5 rounded-lg bg-surface border border-border font-mono text-text",
                                            placeholder: t("Paste Safety Mod base58 ID…"),
                                            value: "{mod_id_input}",
                                            oninput: move |e| mod_id_input.set(e.value()),
                                        }
                                        input {
                                            r#type: "text",
                                            class: "w-36 h-8 px-2.5 rounded-lg bg-surface border border-border text-text",
                                            placeholder: t("Label (optional)"),
                                            value: "{mod_label_input}",
                                            oninput: move |e| mod_label_input.set(e.value()),
                                        }
                                        button {
                                            r#type: "button",
                                            class: "h-8 px-3 rounded-lg bg-accent text-white font-semibold",
                                            onclick: move |_| {
                                                let id = mod_id_input.peek().clone();
                                                let lbl = mod_label_input.peek().clone();
                                                let q = board.config.safety_mod_quorum;
                                                spawn(async move {
                                                    match add_safety_mod_to_board(board_inst, &id, lbl, q).await {
                                                        Ok(()) => {
                                                            mod_id_input.set(String::new());
                                                            mod_label_input.set(String::new());
                                                            crate::components::app::toasts::show(t("Safety Mod appointed."));
                                                        }
                                                        Err(e) => crate::components::app::toasts::show_error(e),
                                                    }
                                                });
                                            },
                                            {t("Appoint Safety Mod")}
                                        }
                                    }

                                    // Directory visibility control (Unlisted <-> Public)
                                    div { class: "pt-2.5 mt-2 border-t border-border/60 space-y-2",
                                        div { class: "flex flex-wrap items-center justify-between gap-2",
                                            div { class: "min-w-0",
                                                p { class: "font-semibold text-text",
                                                    {t("Directory visibility")}
                                                }
                                                p { class: "text-[11px] text-text-muted",
                                                    if !is_listed_in_dir {
                                                        {t("This board is currently unlisted (accessible only by Board ID or link). You can publish it to the public Imageboards directory anytime.")}
                                                    } else if !has_community_posts {
                                                        {t("This board is listed in the public directory. While it has 0 community posts, you can unlist it back to invite-only.")}
                                                    } else {
                                                        {t("This board is listed in the public directory. Boards with community posts cannot be unlisted (anti-destruction protection).")}
                                                    }
                                                }
                                                if board_pow_eval.status != PowSignalStatus::Normal {
                                                    if !is_listed_in_dir {
                                                        p { class: "text-[11px] text-amber-500/90 mt-1",
                                                            {t("Prior community PoW votes still exist for this board and will apply again if published.")}
                                                        }
                                                    } else if !has_community_posts {
                                                        p { class: "text-[11px] text-amber-500/90 mt-1",
                                                            {t("Unlisting restores media previews and hides PoW controls, while keeping prior PoW votes if you publish it again.")}
                                                        }
                                                    }
                                                }
                                            }
                                            if !is_listed_in_dir {
                                                button {
                                                    r#type: "button",
                                                    disabled: *toggling_visibility.read(),
                                                    class: "h-8 px-3 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold flex-shrink-0 disabled:opacity-50",
                                                    onclick: move |_| {
                                                        toggling_visibility.set(true);
                                                        spawn(async move {
                                                            match publish_ib_board_to_directory(board_inst).await {
                                                                Ok(()) => crate::components::app::toasts::show(t("Board published to the public directory.")),
                                                                Err(e) => crate::components::app::toasts::show_error(e),
                                                            }
                                                            toggling_visibility.set(false);
                                                        });
                                                    },
                                                    {t("Publish to directory")}
                                                }
                                            } else if !has_community_posts {
                                                button {
                                                    r#type: "button",
                                                    disabled: *toggling_visibility.read(),
                                                    class: "h-8 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text font-semibold flex-shrink-0 disabled:opacity-50",
                                                    onclick: move |_| {
                                                        toggling_visibility.set(true);
                                                        spawn(async move {
                                                            match delist_ib_board_keep_owner(board_inst).await {
                                                                Ok(()) => crate::components::app::toasts::show(t("Board removed from public directory (now unlisted).")),
                                                                Err(e) => crate::components::app::toasts::show_error(e),
                                                            }
                                                            toggling_visibility.set(false);
                                                        });
                                                    },
                                                    {t("Unlist from directory")}
                                                }
                                            }
                                        }
                                    }

                                    // Irreversible Owner Step Down & Key Destruction
                                    div { class: "pt-2.5 mt-2 border-t border-border/60 space-y-2",
                                        div { class: "flex flex-wrap items-center justify-between gap-2",
                                            div { class: "min-w-0",
                                                p { class: "font-semibold text-red-400",
                                                    {t("Step down & destroy owner key")}
                                                }
                                                p { class: "text-[11px] text-text-muted",
                                                    if !has_community_posts {
                                                        {t("Permanently destroys your owner key (irreversible), delists the board if public, and removes it completely from your page and Vault.")}
                                                    } else {
                                                        {t("Marks the board as abandoned so the community can Fork it, permanently destroys your owner key (cannot be undone or proven later), and removes it completely from your page and Vault.")}
                                                    }
                                                }
                                            }
                                            if *confirm_owner_close.read() {
                                                div { class: "flex items-center gap-1.5",
                                                    button {
                                                        r#type: "button",
                                                        class: "h-8 px-2.5 rounded-lg bg-surface border border-border text-text",
                                                        onclick: move |_| confirm_owner_close.set(false),
                                                        {t("Cancel")}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        disabled: *closing_board.read(),
                                                        class: "h-8 px-3 rounded-lg bg-red-500 hover:bg-red-600 text-white font-semibold disabled:opacity-50",
                                                        onclick: move |_| {
                                                            closing_board.set(true);
                                                            spawn(async move {
                                                                match step_down_and_burn_imageboard(board_inst).await {
                                                                    Ok(false) => {
                                                                        crate::components::app::toasts::show(t("Owner key destroyed and board removed from your page."));
                                                                        navigate_hash("/ib");
                                                                    }
                                                                    Ok(true) => {
                                                                        crate::components::app::toasts::show(t("Stepped down permanently. Owner key destroyed and board removed from your page."));
                                                                        navigate_hash("/ib");
                                                                    }
                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                }
                                                                closing_board.set(false);
                                                                confirm_owner_close.set(false);
                                                            });
                                                        },
                                                        {t("Destroy key & step down")}
                                                    }
                                                }
                                            } else {
                                                button {
                                                    r#type: "button",
                                                    class: "h-8 px-3 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-red-400 font-semibold flex-shrink-0",
                                                    onclick: move |_| confirm_owner_close.set(true),
                                                    {t("Step down & destroy key")}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // New Thread Composer (isolated component — typing never re-renders the board!)
                    if *show_new_thread.read() {
                        IbNewThreadComposer {
                            board_inst,
                            board_id_nav: board_id_for_post.clone(),
                            board_slug: board.config.slug.clone(),
                            board_is_nsfw: board_rating != ContentRatingV2::General,
                            has_rules,
                            allow_tripcodes,
                            is_frozen,
                            canary_expired,
                            pow_bits_no_media: board.required_pow_for_post(true, false),
                            pow_bits_with_media: board.required_pow_for_post(true, true),
                            show_new_thread,
                            show_rules,
                            media_nsfw,
                            pending_media,
                        }
                    }

                    // Locally hidden threads bar (device-local, 1-click unhide)
                    if !hidden_on_board.is_empty() {
                        {
                            let hidden_count = hidden_on_board.len();
                            let all_hidden_ids: Vec<String> = hidden_on_board
                                .iter()
                                .map(|h| bs58::encode(h.thread_id).into_string())
                                .collect();
                            let panel_open = *show_hidden_threads_panel.read();
                            rsx! {
                                div { class: "rounded-xl border border-border/70 bg-panel/70 px-3 py-2 text-xs space-y-2",
                                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1.5 text-text-muted hover:text-text font-medium transition-colors",
                                            onclick: move |_| {
                                                let cur = *show_hidden_threads_panel.peek();
                                                show_hidden_threads_panel.set(!cur);
                                            },
                                            Ld { icon: LdEyeOff, size: 13 }
                                            span { {tf("Hidden threads ({n})", &[("n", &hidden_count.to_string())])} }
                                            if panel_open {
                                                Ld { icon: LdChevronUp, size: 13 }
                                            } else {
                                                Ld { icon: LdChevronDown, size: 13 }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-[11px] text-text transition-colors",
                                            onclick: move |_| {
                                                unhide_ib_threads_batch(&all_hidden_ids);
                                                show_hidden_threads_panel.set(false);
                                            },
                                            {t("Unhide all")}
                                        }
                                    }
                                    if panel_open {
                                        div { class: "divide-y divide-border/50 border-t border-border/50 pt-1",
                                            for hthr in hidden_on_board {
                                                {
                                                    let h_tid = hthr.thread_id;
                                                    let h_tid_b58 = bs58::encode(h_tid).into_string();
                                                    let h_edit = effective_ib_post_edit(Some(&board), None, &hthr.op.post_id);
                                                    let (h_sub, h_body) = effective_ib_post_text(&hthr.op, h_edit);
                                                    let h_title = if !h_sub.trim().is_empty() {
                                                        h_sub
                                                    } else if !h_body.trim().is_empty() {
                                                        h_body.chars().take(72).collect::<String>()
                                                    } else {
                                                        short_id_b58(&h_tid)
                                                    };
                                                    rsx! {
                                                        div {
                                                            key: "hid-local-{h_tid_b58}",
                                                            class: "py-1.5 flex items-center justify-between gap-2",
                                                            span { class: "truncate min-w-0 text-text-muted", title: "{h_title}", "{h_title}" }
                                                            button {
                                                                r#type: "button",
                                                                class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-[11px] text-text flex-shrink-0",
                                                                onclick: move |_| {
                                                                    toggle_ib_hidden_thread(&h_tid);
                                                                },
                                                                {t("Unhide")}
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
                    }

                    // Threads display (Classic Board default | Feed | Catalog)
                    if threads.is_empty() {
                        div { class: "rounded-xl border border-border bg-panel p-8 text-center text-xs text-text-muted",
                            {t("No threads yet. Click 'New thread' above to start the first discussion.")}
                        }
                    } else if view_mode == IbViewMode::Catalog {
                        div { class: "grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3",
                            for thr in threads {
                                {
                                    let tid = thr.thread_id;
                                    let cat_op_pid = thr.op.post_id;
                                    let cat_op_sha = thr.op.media.as_ref().map(|m| m.sha256);
                                    let (eval, hide_stubs) = evaluate_public_topic_overlays(scope, tid);
                                    let is_revealed = revealed_hidden_threads.read().contains(&tid);
                                    if is_post_locally_hidden(&cat_op_pid) {
                                        let tid_b58 = bs58::encode(tid).into_string();
                                        rsx! {
                                            IbHiddenByReportBar {
                                                key: "cat-rep-hid-{tid_b58}",
                                                board_inst,
                                                post_id: cat_op_pid,
                                                media_sha256: cat_op_sha,
                                                stacked: true,
                                            }
                                        }
                                    } else if eval.is_soft_hidden && hide_stubs && !is_revealed {
                                        rsx! {}
                                    } else if eval.is_soft_hidden && !is_revealed {
                                        let names = eval
                                            .hidden_by
                                            .iter()
                                            .map(|h| h.overlay_name.clone())
                                            .collect::<Vec<_>>()
                                            .join(", ");
                                        let tid_b58 = bs58::encode(tid).into_string();
                                        rsx! {
                                            div {
                                                key: "cat-hid-{tid_b58}",
                                                class: "rounded-xl border border-border/60 bg-panel/50 p-3 flex flex-col justify-between gap-2 text-[11px] text-text-muted",
                                                span { {tf("Hidden by Mod Filters ({names})", &[("names", &names)])} }
                                                button {
                                                    r#type: "button",
                                                    class: "self-start px-2 py-1 rounded bg-surface hover:bg-surface-hover border border-border text-text",
                                                    onclick: move |_| {
                                                        revealed_hidden_threads.write().insert(tid);
                                                    },
                                                    {t("Show anyway")}
                                                }
                                            }
                                        }
                                    } else {
                                        let tid_b58 = bs58::encode(tid).into_string();
                                        let nav_b = cur_board_id.clone();
                                        let nav_t = tid_b58.clone();
                                        let q_op = (is_frozen || is_quarantined || canary_expired) && thr.op.media_epoch == cur_epoch;
                                        let b_op = thr.op.media.as_ref().is_some_and(|m| board.presidio.blocked_media_hashes.contains(&m.sha256));
                                        let has_endorse = !eval.endorsements.is_empty();
                                        let is_pinned = pinned_list.contains(&tid);
                                        let cat_op_prev = short_report_preview(&thr.op.subject, &thr.op.body);
                                        let cat_rep_count = if can_presidio { reported_threads.get(&tid).copied().unwrap_or(0) } else { 0 };
                                        let cat_unread = seen_map
                                            .get(&tid_b58)
                                            .map(|(c, _)| thr.reply_count.saturating_sub(*c))
                                            .unwrap_or(0);
                                        let cat_watched = watched_set.contains(&tid_b58);
                                        let cat_slug_watch = board.config.slug.clone();
                                        let cat_title_watch = cat_op_prev.clone();
                                        let cat_is_nsfw_watch = board_rating != ContentRatingV2::General;
                                        let cat_reply_cnt = thr.reply_count;
                                        rsx! {
                                            div {
                                                key: "cat-{tid_b58}",
                                                class: if cat_rep_count > 0 {
                                                    "group rounded-xl border border-red-500/50 bg-panel hover:border-red-400 p-2.5 flex flex-col gap-2 transition-colors cursor-pointer"
                                                } else if is_pinned {
                                                    "group rounded-xl border border-accent/45 bg-panel hover:border-accent/70 p-2.5 flex flex-col gap-2 transition-colors cursor-pointer"
                                                } else {
                                                    "group rounded-xl border border-border bg-panel hover:border-accent/60 p-2.5 flex flex-col gap-2 transition-colors cursor-pointer"
                                                },
                                                onclick: move |_| {
                                                    if has_active_text_selection() {
                                                        return;
                                                    }
                                                    navigate_hash(&format!("/ib/{nav_b}/thread/{nav_t}"));
                                                },
                                                if effective_ib_author_delete(Some(&board), None, &thr.op.post_id).is_none() {
                                                    if let Some(m) = thr.op.media.clone() {
                                                        IbMediaCard {
                                                            media: m,
                                                            quarantined: q_op,
                                                            board_blocked: b_op,
                                                            compact: true,
                                                            hide_preview: hide_contested_previews,
                                                            layout: IbMediaLayout::CatalogTile,
                                                            link_path: Some(format!("/ib/{cur_board_id}/thread/{tid_b58}")),
                                                            unblur_nsfw: unblur_nsfw_thumbs,
                                                        }
                                                    }
                                                }
                                                div { class: "flex items-center justify-between gap-1 text-[11px] font-mono text-text-muted",
                                                    div { class: "flex items-center gap-1.5 flex-wrap min-w-0",
                                                        span { "R: {thr.reply_count} / I: {thr.media_count}" }
                                                        if cat_unread > 0 {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-accent/15 border border-accent/35 text-accent font-sans text-[10px] font-semibold leading-none whitespace-nowrap",
                                                                {tf("+{n} new", &[("n", &cat_unread.to_string())])}
                                                            }
                                                        }
                                                    }
                                                    div {
                                                        class: "flex items-center gap-1 flex-shrink-0",
                                                        onclick: move |evt| evt.stop_propagation(),
                                                        if is_pinned {
                                                            span { class: "inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-accent/12 border border-accent/30 text-accent font-sans text-[10px] font-semibold",
                                                                Ld { icon: LdPin, size: 9 }
                                                                span { {t("Pinned")} }
                                                            }
                                                        }
                                                        if cat_rep_count > 0 {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-red-500/20 border border-red-500/40 text-red-400 font-sans text-[10px] font-semibold",
                                                                {t("⚑ Reported")}
                                                            }
                                                        }
                                                        if has_endorse {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-500 font-sans text-[10px] font-semibold",
                                                                {t("★ Recommended")}
                                                            }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: if cat_watched {
                                                                "h-6 w-6 inline-flex items-center justify-center rounded text-accent hover:bg-surface-hover transition-colors"
                                                            } else {
                                                                "h-6 w-6 inline-flex items-center justify-center rounded text-text-muted hover:text-accent hover:bg-surface-hover transition-colors"
                                                            },
                                                            title: if cat_watched { t("Unwatch thread") } else { t("Watch thread") },
                                                            aria_label: if cat_watched { t("Unwatch thread") } else { t("Watch thread") },
                                                            onclick: move |_| {
                                                                let now_w = toggle_ib_watch_thread(
                                                                    board_inst,
                                                                    tid,
                                                                    &cat_slug_watch,
                                                                    &cat_title_watch,
                                                                    cat_reply_cnt,
                                                                    cat_is_nsfw_watch,
                                                                );
                                                                crate::components::app::toasts::show(if now_w {
                                                                    t("Thread added to watcher.")
                                                                } else {
                                                                    t("Thread removed from watcher.")
                                                                });
                                                            },
                                                            Ld { icon: LdBell, size: 11 }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "h-6 w-6 inline-flex items-center justify-center rounded text-text-muted hover:text-text hover:bg-surface-hover transition-colors",
                                                            title: t("Hide thread locally"),
                                                            aria_label: t("Hide thread"),
                                                            onclick: move |_| {
                                                                toggle_ib_hidden_thread(&tid);
                                                                crate::components::app::toasts::show(t("Thread hidden locally."));
                                                            },
                                                            Ld { icon: LdEyeOff, size: 11 }
                                                        }
                                                        if is_owner {
                                                            button {
                                                                r#type: "button",
                                                                class: if is_pinned {
                                                                    "h-6 w-6 inline-flex items-center justify-center rounded text-accent hover:bg-surface-hover transition-colors"
                                                                } else {
                                                                    "h-6 w-6 inline-flex items-center justify-center rounded text-text-muted hover:text-accent hover:bg-surface-hover transition-colors"
                                                                },
                                                                title: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                                                aria_label: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        match toggle_pin_ib_thread(board_inst, tid).await {
                                                                            Ok(true) => crate::components::app::toasts::show(t("Thread pinned.")),
                                                                            Ok(false) => crate::components::app::toasts::show(t("Thread unpinned.")),
                                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                                        }
                                                                    });
                                                                },
                                                                Ld { icon: LdPin, size: 11 }
                                                            }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "h-6 w-6 inline-flex items-center justify-center rounded text-text-muted hover:text-red-400 hover:bg-surface-hover transition-colors",
                                                            title: t("Report illegal or abusive content"),
                                                            aria_label: t("Report"),
                                                            onclick: move |_| {
                                                                pending_report.set(Some(PendingIbReport {
                                                                    board_inst,
                                                                    thread_id: tid,
                                                                    post_id: cat_op_pid,
                                                                    media_sha256: cat_op_sha,
                                                                    preview: cat_op_prev.clone(),
                                                                }));
                                                            },
                                                            Ld { icon: LdFlag, size: 11 }
                                                        }
                                                    }
                                                }
                                                {
                                                    let cat_op_del = effective_ib_author_delete(Some(&board), None, &thr.op.post_id);
                                                    let cat_op_deleted = cat_op_del.is_some_and(|d| !matches!(d.kind, IbAuthorDeleteKindV1::FileOnly));
                                                    let cat_op_edit = effective_ib_post_edit(Some(&board), None, &thr.op.post_id);
                                                    let (cat_op_subject, cat_op_body) = effective_ib_post_text(&thr.op, cat_op_edit);
                                                    let (cat_body_nsfw, cat_body_spoiler, cat_body_clean) = ib_post_preview_summary(&cat_op_body);
                                                    rsx! {
                                                        div { class: "text-left space-y-1 min-w-0 flex-1",
                                                            if cat_op_deleted {
                                                                p { class: "text-xs italic text-text-muted", {t("OP deleted by author")} }
                                                            } else {
                                                                if !cat_op_subject.is_empty() {
                                                                    div { class: "text-xs font-bold text-text group-hover:text-accent transition-colors line-clamp-2 break-words", "{cat_op_subject}" }
                                                                }
                                                                if cat_body_nsfw || cat_body_spoiler {
                                                                    div { class: "flex items-center gap-1 flex-wrap pt-0.5",
                                                                        if cat_body_nsfw {
                                                                            span { class: "px-1.5 py-0.5 rounded-full bg-red-600/85 text-white text-[9px] font-semibold leading-none",
                                                                                "NSFW"
                                                                            }
                                                                        }
                                                                        if cat_body_spoiler {
                                                                            span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black text-[9px] font-bold uppercase leading-none",
                                                                                {t("Spoiler")}
                                                                            }
                                                                        }
                                                                    }
                                                                } else {
                                                                    p { class: "text-xs text-text-muted line-clamp-3 break-words", "{cat_body_clean}" }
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
                        }
                    } else if view_mode == IbViewMode::Feed {
                        div { class: "space-y-2",
                            for thr in threads {
                                {
                                    let tid = thr.thread_id;
                                    let tid_b58 = bs58::encode(tid).into_string();
                                    let feed_op_pid = thr.op.post_id;
                                    let feed_op_sha = thr.op.media.as_ref().map(|m| m.sha256);
                                    let (eval, hide_stubs) = evaluate_public_topic_overlays(scope, tid);
                                    let is_revealed = revealed_hidden_threads.read().contains(&tid);
                                    if is_post_locally_hidden(&feed_op_pid) {
                                        rsx! {
                                            IbHiddenByReportBar {
                                                key: "feed-rep-hid-{tid_b58}",
                                                board_inst,
                                                post_id: feed_op_pid,
                                                media_sha256: feed_op_sha,
                                            }
                                        }
                                    } else if eval.is_soft_hidden && hide_stubs && !is_revealed {
                                        rsx! {}
                                    } else if eval.is_soft_hidden && !is_revealed {
                                        let names = eval
                                            .hidden_by
                                            .iter()
                                            .map(|h| h.overlay_name.clone())
                                            .collect::<Vec<_>>()
                                            .join(", ");
                                        rsx! {
                                            div {
                                                key: "feed-hid-{tid_b58}",
                                                class: "rounded-xl border border-border/60 bg-panel/50 px-3 py-2 flex items-center justify-between gap-2 text-xs text-text-muted",
                                                span { {tf("Hidden by Mod Filters ({names})", &[("names", &names)])} }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-1 rounded bg-surface hover:bg-surface-hover border border-border text-text text-[11px] flex-shrink-0",
                                                    onclick: move |_| {
                                                        revealed_hidden_threads.write().insert(tid);
                                                    },
                                                    {t("Show anyway")}
                                                }
                                            }
                                        }
                                    } else {
                                        let nav_b = cur_board_id.clone();
                                        let nav_t = tid_b58.clone();
                                        let q_op = (is_frozen || is_quarantined || canary_expired) && thr.op.media_epoch == cur_epoch;
                                        let b_op = thr.op.media.as_ref().is_some_and(|m| board.presidio.blocked_media_hashes.contains(&m.sha256));
                                        let tag = per_thread_author_tag(&tid, &thr.op.author_ephemeral_id);
                                        let is_replying_here = *inline_reply_thread.read() == Some(tid);
                                        let has_endorse = !eval.endorsements.is_empty();
                                        let is_pinned = pinned_list.contains(&tid);
                                        let primary_writable = writable_overlays.first().cloned();
                                        let feed_op_del = effective_ib_author_delete(Some(&board), None, &thr.op.post_id).cloned();
                                        let feed_op_body_del = feed_op_del.as_ref().is_some_and(|d| !matches!(d.kind, IbAuthorDeleteKindV1::FileOnly));
                                        let feed_op_file_del = feed_op_del.is_some();
                                        let feed_op_edit = effective_ib_post_edit(Some(&board), None, &thr.op.post_id);
                                        let (feed_op_subject, feed_op_body) = effective_ib_post_text(&thr.op, feed_op_edit);
                                        let feed_op_prev = short_report_preview(&feed_op_subject, &feed_op_body);
                                        let feed_rep_count = if can_presidio { reported_threads.get(&tid).copied().unwrap_or(0) } else { 0 };
                                        let feed_unread = seen_map
                                            .get(&tid_b58)
                                            .map(|(c, _)| thr.reply_count.saturating_sub(*c))
                                            .unwrap_or(0);
                                        let feed_watched = watched_set.contains(&tid_b58);
                                        let feed_slug_watch = board.config.slug.clone();
                                        let feed_title_watch = feed_op_prev.clone();
                                        let feed_is_nsfw_watch = board_rating != ContentRatingV2::General;
                                        let feed_reply_cnt = thr.reply_count;
                                        rsx! {
                                            div {
                                                key: "feed-{tid_b58}",
                                                class: if feed_rep_count > 0 {
                                                    "group rounded-xl border border-red-500/50 bg-panel hover:border-red-400 p-2.5 sm:p-3 transition-colors space-y-2 cursor-pointer"
                                                } else if is_pinned {
                                                    "group rounded-xl border border-accent/45 bg-panel hover:border-accent/70 p-2.5 sm:p-3 transition-colors space-y-2 cursor-pointer"
                                                } else {
                                                    "group rounded-xl border border-border bg-panel hover:border-accent/60 p-2.5 sm:p-3 transition-colors space-y-2 cursor-pointer"
                                                },
                                                onclick: move |_| {
                                                    if has_active_text_selection() {
                                                        return;
                                                    }
                                                    navigate_hash(&format!("/ib/{nav_b}/thread/{nav_t}"));
                                                },
                                                div { class: "flex flex-wrap items-start gap-2.5 sm:gap-3.5",
                                                    if !feed_op_file_del {
                                                        if let Some(m) = thr.op.media.clone() {
                                                            IbMediaCard {
                                                                media: m,
                                                                quarantined: q_op,
                                                                board_blocked: b_op,
                                                                compact: true,
                                                                hide_preview: hide_contested_previews,
                                                                layout: IbMediaLayout::FeedSquare,
                                                                link_path: Some(format!("/ib/{cur_board_id}/thread/{tid_b58}")),
                                                                is_unlisted: !is_listed_in_dir,
                                                                source_label: Some(format!("/{}/ · {}", board.config.slug, board.config.title)),
                                                                default_title: if feed_op_subject.trim().is_empty() { None } else { Some(feed_op_subject.clone()) },
                                                                unblur_nsfw: unblur_nsfw_thumbs,
                                                            }
                                                        }
                                                    }
                                                    div { class: "flex-1 min-w-[180px] space-y-1.5",
                                                        div { class: "flex items-start justify-between gap-2",
                                                            div { class: "text-left min-w-0 flex-1 space-y-0.5",
                                                                div { class: "flex items-center gap-1.5 flex-wrap",
                                                                    if is_pinned {
                                                                        span { class: "inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-accent/12 border border-accent/30 text-accent text-[10px] font-semibold",
                                                                            Ld { icon: LdPin, size: 10 }
                                                                            span { {t("Pinned")} }
                                                                        }
                                                                    }
                                                                    h3 { class: "text-sm font-bold text-text group-hover:text-accent transition-colors break-words",
                                                                        {if feed_op_body_del {
                                                                            t("OP deleted by author")
                                                                        } else if feed_op_subject.is_empty() {
                                                                            short_id_b58(&tid)
                                                                        } else {
                                                                            feed_op_subject.clone()
                                                                        }}
                                                                    }
                                                                    if feed_rep_count > 0 {
                                                                        span { class: "px-1.5 py-0.5 rounded-full bg-red-500/20 border border-red-500/40 text-red-400 text-[10px] font-semibold",
                                                                            {if feed_rep_count > 1 { tf("⚑ Reported ({n})", &[("n", &feed_rep_count.to_string())]) } else { t("⚑ Reported") }}
                                                                        }
                                                                    }
                                                                    if has_endorse {
                                                                        span { class: "px-1.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-500 text-[10px] font-semibold",
                                                                            {t("★ Recommended")}
                                                                        }
                                                                    }
                                                                    if feed_unread > 0 {
                                                                        span { class: "px-1.5 py-0.5 rounded-full bg-accent/15 border border-accent/35 text-accent text-[10px] font-semibold leading-none whitespace-nowrap",
                                                                            {tf("+{n} new", &[("n", &feed_unread.to_string())])}
                                                                        }
                                                                    }
                                                                }
                                                                if !feed_op_body_del {
                                                                    {
                                                                        let (fb_nsfw, fb_spoiler, fb_clean) = ib_post_preview_summary(&feed_op_body);
                                                                        rsx! {
                                                                            if fb_nsfw || fb_spoiler {
                                                                                div { class: "flex items-center gap-1 flex-wrap pt-0.5",
                                                                                    if fb_nsfw {
                                                                                        span { class: "px-1.5 py-0.5 rounded-full bg-red-600/85 text-white text-[9px] font-semibold leading-none",
                                                                                            "NSFW"
                                                                                        }
                                                                                    }
                                                                                    if fb_spoiler {
                                                                                        span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black text-[9px] font-bold uppercase leading-none",
                                                                                            {t("Spoiler")}
                                                                                        }
                                                                                    }
                                                                                }
                                                                            } else {
                                                                                p { class: "text-xs text-text-muted line-clamp-2 break-words", "{fb_clean}" }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            div {
                                                                class: "flex items-center gap-1 flex-shrink-0",
                                                                onclick: move |evt| evt.stop_propagation(),
                                                                if let (Some((fvk, _, _, _, _)), Some(seed)) = (primary_writable.clone(), my_mod_seed) {
                                                                    {
                                                                        let vk_h = fvk.clone();
                                                                        let vk_e = fvk.clone();
                                                                        rsx! {
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-amber-400",
                                                                                title: t("Hide thread for your Mod Filter subscribers"),
                                                                                aria_label: t("Hide"),
                                                                                onclick: move |_| {
                                                                                    let vk = vk_h.clone();
                                                                                    spawn(async move {
                                                                                        let kind = OverlayActionKindV1::HideTopic { topic_id: tid };
                                                                                        match publish_public_overlay_action_with_seed(scope, &seed, vk, kind, true, None).await {
                                                                                            Ok(()) => crate::components::app::toasts::show(t("Thread hidden for your subscribers.")),
                                                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                                                        }
                                                                                    });
                                                                                },
                                                                                Ld { icon: LdEyeOff, size: 12 }
                                                                            }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-emerald-400",
                                                                                title: t("Recommend thread for your Mod Filter subscribers"),
                                                                                aria_label: t("Recommend"),
                                                                                onclick: move |_| {
                                                                                    let vk = vk_e.clone();
                                                                                    spawn(async move {
                                                                                        let kind = OverlayActionKindV1::EndorseTopic { topic_id: tid, label: None };
                                                                                        match publish_public_overlay_action_with_seed(scope, &seed, vk, kind, true, None).await {
                                                                                            Ok(()) => crate::components::app::toasts::show(t("Thread recommended for your subscribers.")),
                                                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                                                        }
                                                                                    });
                                                                                },
                                                                                Ld { icon: LdSparkles, size: 12 }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                                if is_owner {
                                                                    button {
                                                                        r#type: "button",
                                                                        class: if is_pinned {
                                                                            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent/15 border border-accent/40 text-accent transition-colors"
                                                                        } else {
                                                                            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-accent transition-colors"
                                                                        },
                                                                        title: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                                                        aria_label: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                                                        onclick: move |_| {
                                                                            spawn(async move {
                                                                                match toggle_pin_ib_thread(board_inst, tid).await {
                                                                                    Ok(true) => crate::components::app::toasts::show(t("Thread pinned.")),
                                                                                    Ok(false) => crate::components::app::toasts::show(t("Thread unpinned.")),
                                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                                }
                                                                            });
                                                                        },
                                                                        Ld { icon: LdPin, size: 12 }
                                                                    }
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: if feed_watched {
                                                                        "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent/15 border border-accent/40 text-accent transition-colors"
                                                                    } else {
                                                                        "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-accent transition-colors"
                                                                    },
                                                                    title: if feed_watched { t("Unwatch thread") } else { t("Watch thread") },
                                                                    aria_label: if feed_watched { t("Unwatch thread") } else { t("Watch thread") },
                                                                    onclick: move |_| {
                                                                        let now_w = toggle_ib_watch_thread(
                                                                            board_inst,
                                                                            tid,
                                                                            &feed_slug_watch,
                                                                            &feed_title_watch,
                                                                            feed_reply_cnt,
                                                                            feed_is_nsfw_watch,
                                                                        );
                                                                        crate::components::app::toasts::show(if now_w {
                                                                            t("Thread added to watcher.")
                                                                        } else {
                                                                            t("Thread removed from watcher.")
                                                                        });
                                                                    },
                                                                    Ld { icon: LdBell, size: 12 }
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                                                                    title: t("Hide thread locally"),
                                                                    aria_label: t("Hide thread"),
                                                                    onclick: move |_| {
                                                                        toggle_ib_hidden_thread(&tid);
                                                                        crate::components::app::toasts::show(t("Thread hidden locally."));
                                                                    },
                                                                    Ld { icon: LdEyeOff, size: 12 }
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-red-400 transition-colors",
                                                                    title: t("Report illegal or abusive content"),
                                                                    aria_label: t("Report"),
                                                                    onclick: move |_| {
                                                                        pending_report.set(Some(PendingIbReport {
                                                                            board_inst,
                                                                            thread_id: tid,
                                                                            post_id: feed_op_pid,
                                                                            media_sha256: feed_op_sha,
                                                                            preview: feed_op_prev.clone(),
                                                                        }));
                                                                    },
                                                                    Ld { icon: LdFlag, size: 12 }
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: if is_replying_here {
                                                                        "inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-accent/15 border border-accent text-accent text-[11px] font-semibold"
                                                                    } else {
                                                                        "inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-[11px] font-medium text-text"
                                                                    },
                                                                    title: t("Quick reply without leaving this page"),
                                                                    aria_label: t("Reply"),
                                                                    onclick: move |_| {
                                                                        if *inline_reply_thread.peek() == Some(tid) {
                                                                            inline_reply_thread.set(None);
                                                                        } else {
                                                                            inline_reply_thread.set(Some(tid));
                                                                        }
                                                                    },
                                                                    Ld { icon: LdMessageSquare, size: 11, class: "text-accent" }
                                                                    span { {t("Reply")} }
                                                                }
                                                            }
                                                        }
                                                        div { class: "text-[11px] text-text-muted flex items-center gap-2 flex-wrap",
                                                            span { class: "font-mono text-text-muted",
                                                                "{thr.reply_count}R · {thr.media_count}I"
                                                            }
                                                            {
                                                                let (tc_nick, tc_code) = thr
                                                                    .op
                                                                    .tripcode
                                                                    .as_deref()
                                                                    .map(split_display_tripcode)
                                                                    .map(|(n, c)| (n, Some(c)))
                                                                    .unwrap_or((None, None));
                                                                let author_label = tc_nick.unwrap_or("Anonymous");
                                                                let tag_style = per_thread_id_pill_style(&tag);
                                                                rsx! {
                                                                    span { class: "font-medium text-text", "{author_label}" }
                                                                    if let Some(code) = tc_code {
                                                                        span { class: "font-mono text-emerald-500", "{code}" }
                                                                    }
                                                                    if show_per_thread_ids {
                                                                        span {
                                                                            class: "font-mono px-1.5 py-0.5 rounded border text-[10px] font-semibold leading-none",
                                                                            style: "{tag_style}",
                                                                            title: t("Anonymous ID for this thread only"),
                                                                            "ID:{tag}"
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                            span { class: "whitespace-nowrap", "{format_age_short(thr.last_bump_ms, now)}" }
                                                        }
                                                    }
                                                }
                                                if is_replying_here {
                                                    IbInlineReplyComposer {
                                                        board_inst,
                                                        tid,
                                                        board_slug: board.config.slug.clone(),
                                                        thread_title: feed_op_prev.clone(),
                                                        reply_count: thr.reply_count,
                                                        board_is_nsfw: board_rating != ContentRatingV2::General,
                                                        show_header: false,
                                                        has_rules,
                                                        allow_tripcodes,
                                                        is_frozen,
                                                        canary_expired,
                                                        pow_bits_no_media: board.required_pow_for_post(false, false),
                                                        pow_bits_with_media: board.required_pow_for_post(false, true),
                                                        inline_reply_thread,
                                                        inline_reply_nsfw,
                                                        inline_reply_media,
                                                        show_rules,
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        // DEFAULT VIEW: Classic Board (OP + last 3 replies expanded + Inline Quick Reply!)
                        div { class: "space-y-2.5 sm:space-y-3.5",
                            for thr in threads {
                                {
                                    let tid = thr.thread_id;
                                    let tid_b58 = bs58::encode(tid).into_string();
                                    let classic_op_pid = thr.op.post_id;
                                    let classic_op_sha = thr.op.media.as_ref().map(|m| m.sha256);
                                    let (eval, hide_stubs) = evaluate_public_topic_overlays(scope, tid);
                                    let is_revealed = revealed_hidden_threads.read().contains(&tid);
                                    if is_post_locally_hidden(&classic_op_pid) {
                                        rsx! {
                                            IbHiddenByReportBar {
                                                key: "classic-rep-hid-{tid_b58}",
                                                board_inst,
                                                post_id: classic_op_pid,
                                                media_sha256: classic_op_sha,
                                            }
                                        }
                                    } else if eval.is_soft_hidden && hide_stubs && !is_revealed {
                                        rsx! {}
                                    } else if eval.is_soft_hidden && !is_revealed {
                                        let names = eval
                                            .hidden_by
                                            .iter()
                                            .map(|h| h.overlay_name.clone())
                                            .collect::<Vec<_>>()
                                            .join(", ");
                                        rsx! {
                                            div {
                                                key: "classic-hid-{tid_b58}",
                                                class: "rounded-xl border border-border/60 bg-panel/50 px-3 py-2 flex items-center justify-between gap-2 text-xs text-text-muted",
                                                span { {tf("Hidden by Mod Filters ({names})", &[("names", &names)])} }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-1 rounded bg-surface hover:bg-surface-hover border border-border text-text text-[11px] flex-shrink-0",
                                                    onclick: move |_| {
                                                        revealed_hidden_threads.write().insert(tid);
                                                    },
                                                    {t("Show anyway")}
                                                }
                                            }
                                        }
                                    } else {
                                        let nav_b = cur_board_id.clone();
                                        let nav_t = tid_b58.clone();
                                        let nav_b_card = cur_board_id.clone();
                                        let nav_t_card = tid_b58.clone();
                                        let q_op = (is_frozen || is_quarantined || canary_expired) && thr.op.media_epoch == cur_epoch;
                                        let b_op = thr.op.media.as_ref().is_some_and(|m| board.presidio.blocked_media_hashes.contains(&m.sha256));
                                        let op_tag = per_thread_author_tag(&tid, &thr.op.author_ephemeral_id);
                                        let omitted = thr.reply_count.saturating_sub(thr.last_replies.len() as u32);
                                        let is_replying_here = *inline_reply_thread.read() == Some(tid);
                                        let has_endorse = !eval.endorsements.is_empty();
                                        let is_pinned = pinned_list.contains(&tid);
                                        let primary_writable = writable_overlays.first().cloned();
                                        let classic_op_del = effective_ib_author_delete(Some(&board), None, &thr.op.post_id).cloned();
                                        let classic_op_body_del = classic_op_del.as_ref().is_some_and(|d| !matches!(d.kind, IbAuthorDeleteKindV1::FileOnly));
                                        let classic_op_file_del = classic_op_del.is_some();
                                        let classic_op_edit = effective_ib_post_edit(Some(&board), None, &thr.op.post_id).cloned();
                                        let (classic_op_subject, classic_op_body) = effective_ib_post_text(&thr.op, classic_op_edit.as_ref());
                                        let classic_op_prev = short_report_preview(&classic_op_subject, &classic_op_body);
                                        let classic_rep_count = if can_presidio { reported_threads.get(&tid).copied().unwrap_or(0) } else { 0 };
                                        let classic_unread = seen_map
                                            .get(&tid_b58)
                                            .map(|(c, _)| thr.reply_count.saturating_sub(*c))
                                            .unwrap_or(0);
                                        let classic_watched = watched_set.contains(&tid_b58);
                                        let classic_slug_watch = board.config.slug.clone();
                                        let classic_title_watch = classic_op_prev.clone();
                                        let classic_is_nsfw_watch = board_rating != ContentRatingV2::General;
                                        let classic_reply_cnt = thr.reply_count;
                                        rsx! {
                                            article {
                                                key: "classic-{tid_b58}",
                                                class: if classic_rep_count > 0 {
                                                    "group rounded-xl border border-red-500/50 border-l-4 border-l-red-500 bg-panel hover:border-red-400 p-2.5 sm:p-3.5 space-y-2 transition-colors cursor-pointer"
                                                } else if is_pinned {
                                                    "group rounded-xl border border-accent/45 border-l-4 border-l-accent bg-panel hover:border-accent/70 p-2.5 sm:p-3.5 space-y-2 transition-colors cursor-pointer"
                                                } else {
                                                    "group rounded-xl border border-border border-l-4 border-l-accent bg-panel hover:border-accent/60 p-2.5 sm:p-3.5 space-y-2 transition-colors cursor-pointer"
                                                },
                                                onclick: move |_| {
                                                    if has_active_text_selection() {
                                                        return;
                                                    }
                                                    navigate_hash(&format!("/ib/{nav_b_card}/thread/{nav_t_card}"));
                                                },
                                                // Compact OP Header + Reply + Open thread actions
                                                div { class: "flex flex-wrap items-center justify-between gap-1.5 text-xs",
                                                    div { class: "flex items-center gap-1.5 flex-wrap min-w-0",
                                                        span { class: "px-1.5 py-0.5 rounded bg-accent text-white font-semibold text-[10px]", "OP" }
                                                        if is_pinned {
                                                            span { class: "inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-accent/12 border border-accent/30 text-accent text-[10px] font-semibold",
                                                                Ld { icon: LdPin, size: 10 }
                                                                span { {t("Pinned")} }
                                                            }
                                                        }
                                                        if !classic_op_subject.is_empty() {
                                                            strong { class: "text-sm text-text group-hover:text-accent transition-colors break-words", "{classic_op_subject}" }
                                                        }
                                                        if classic_rep_count > 0 {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-red-500/20 border border-red-500/40 text-red-400 text-[10px] font-semibold",
                                                                {if classic_rep_count > 1 { tf("⚑ Reported ({n})", &[("n", &classic_rep_count.to_string())]) } else { t("⚑ Reported") }}
                                                            }
                                                        }
                                                        if has_endorse {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-500 text-[10px] font-semibold",
                                                                {t("★ Recommended")}
                                                            }
                                                        }
                                                        if classic_unread > 0 {
                                                            span { class: "px-1.5 py-0.5 rounded-full bg-accent/15 border border-accent/35 text-accent text-[10px] font-semibold leading-none whitespace-nowrap",
                                                                {tf("+{n} new", &[("n", &classic_unread.to_string())])}
                                                            }
                                                        }
                                                        {
                                                            let (tc_nick, tc_code) = thr
                                                                .op
                                                                .tripcode
                                                                .as_deref()
                                                                .map(split_display_tripcode)
                                                                .map(|(n, c)| (n, Some(c)))
                                                                .unwrap_or((None, None));
                                                            let author_label = tc_nick.unwrap_or("Anonymous");
                                                            let op_tag_style = per_thread_id_pill_style(&op_tag);
                                                            let op_no = stable_post_no(&thr.op.post_id);
                                                            let op_is_you = is_local_author_of_ib_post(&tid, &thr.op);
                                                            rsx! {
                                                                span { class: "font-semibold text-text", "{author_label}" }
                                                                if op_is_you {
                                                                    span { class: "px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-500/40 text-amber-400 font-semibold text-[10px] leading-none",
                                                                        {format!("({})", t("You"))}
                                                                    }
                                                                }
                                                                if show_per_thread_ids {
                                                                    span {
                                                                        class: "font-mono text-[10px] px-1.5 py-0.5 rounded border font-semibold leading-none",
                                                                        style: "{op_tag_style}",
                                                                        title: t("Anonymous ID for this thread only"),
                                                                        "ID:{op_tag}"
                                                                    }
                                                                }
                                                                if let Some(code) = tc_code {
                                                                    span { class: "font-mono text-[11px] text-emerald-500", "{code}" }
                                                                }
                                                                span { class: "font-mono text-[11px] text-text-muted whitespace-nowrap", "No. {op_no}" }
                                                            }
                                                        }
                                                        span { class: "text-text-muted text-[11px] whitespace-nowrap", "{format_age_short(thr.op.created_at_ms, now)}" }
                                                        if let Some(ref ed) = classic_op_edit {
                                                            if ed.kind == IbPostEditKindV1::OwnerPinnedOpEdit {
                                                                span { class: "px-1.5 py-0.5 rounded-full bg-accent/12 border border-accent/30 text-accent text-[10px] font-medium whitespace-nowrap",
                                                                    {tf("Updated by owner · {time}", &[("time", &format_age_short(ed.edited_at_ms, now))])}
                                                                }
                                                            } else {
                                                                span {
                                                                    class: "text-[11px] italic text-text-muted/80 whitespace-nowrap",
                                                                    title: format_age_short(ed.edited_at_ms, now),
                                                                    "· " {t("Edited")}
                                                                }
                                                            }
                                                        }
                                                    }
                                                    div {
                                                        class: "flex items-center gap-1.5 flex-shrink-0",
                                                        onclick: move |evt| evt.stop_propagation(),
                                                        if let (Some((fvk, _, _, _, _)), Some(seed)) = (primary_writable.clone(), my_mod_seed) {
                                                            {
                                                                let vk_h = fvk.clone();
                                                                let vk_e = fvk.clone();
                                                                rsx! {
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-amber-400",
                                                                        title: t("Hide thread for your Mod Filter subscribers"),
                                                                        aria_label: t("Hide"),
                                                                        onclick: move |_| {
                                                                            let vk = vk_h.clone();
                                                                            spawn(async move {
                                                                                let kind = OverlayActionKindV1::HideTopic { topic_id: tid };
                                                                                match publish_public_overlay_action_with_seed(scope, &seed, vk, kind, true, None).await {
                                                                                    Ok(()) => crate::components::app::toasts::show(t("Thread hidden for your subscribers.")),
                                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                                }
                                                                            });
                                                                        },
                                                                        Ld { icon: LdEyeOff, size: 12 }
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-emerald-400",
                                                                        title: t("Recommend thread for your Mod Filter subscribers"),
                                                                        aria_label: t("Recommend"),
                                                                        onclick: move |_| {
                                                                            let vk = vk_e.clone();
                                                                            spawn(async move {
                                                                                let kind = OverlayActionKindV1::EndorseTopic { topic_id: tid, label: None };
                                                                                match publish_public_overlay_action_with_seed(scope, &seed, vk, kind, true, None).await {
                                                                                    Ok(()) => crate::components::app::toasts::show(t("Thread recommended for your subscribers.")),
                                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                                }
                                                                            });
                                                                        },
                                                                        Ld { icon: LdSparkles, size: 12 }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        if is_owner {
                                                            button {
                                                                r#type: "button",
                                                                class: if is_pinned {
                                                                    "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent/15 border border-accent/40 text-accent transition-colors"
                                                                } else {
                                                                    "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-accent transition-colors"
                                                                },
                                                                title: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                                                aria_label: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                                                onclick: move |_| {
                                                                    spawn(async move {
                                                                        match toggle_pin_ib_thread(board_inst, tid).await {
                                                                            Ok(true) => crate::components::app::toasts::show(t("Thread pinned.")),
                                                                            Ok(false) => crate::components::app::toasts::show(t("Thread unpinned.")),
                                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                                        }
                                                                    });
                                                                },
                                                                Ld { icon: LdPin, size: 12 }
                                                            }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: if classic_watched {
                                                                "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent/15 border border-accent/40 text-accent transition-colors"
                                                            } else {
                                                                "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-accent transition-colors"
                                                            },
                                                            title: if classic_watched { t("Unwatch thread") } else { t("Watch thread") },
                                                            aria_label: if classic_watched { t("Unwatch thread") } else { t("Watch thread") },
                                                            onclick: move |_| {
                                                                let now_w = toggle_ib_watch_thread(
                                                                    board_inst,
                                                                    tid,
                                                                    &classic_slug_watch,
                                                                    &classic_title_watch,
                                                                    classic_reply_cnt,
                                                                    classic_is_nsfw_watch,
                                                                );
                                                                crate::components::app::toasts::show(if now_w {
                                                                    t("Thread added to watcher.")
                                                                } else {
                                                                    t("Thread removed from watcher.")
                                                                });
                                                            },
                                                            Ld { icon: LdBell, size: 12 }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                                                            title: t("Hide thread locally"),
                                                            aria_label: t("Hide thread"),
                                                            onclick: move |_| {
                                                                toggle_ib_hidden_thread(&tid);
                                                                crate::components::app::toasts::show(t("Thread hidden locally."));
                                                            },
                                                            Ld { icon: LdEyeOff, size: 12 }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-red-400 transition-colors",
                                                            title: t("Report illegal or abusive content"),
                                                            aria_label: t("Report"),
                                                            onclick: move |_| {
                                                                pending_report.set(Some(PendingIbReport {
                                                                    board_inst,
                                                                    thread_id: tid,
                                                                    post_id: classic_op_pid,
                                                                    media_sha256: classic_op_sha,
                                                                    preview: classic_op_prev.clone(),
                                                                }));
                                                            },
                                                            Ld { icon: LdFlag, size: 12 }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: if is_replying_here {
                                                                "inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-accent/15 border border-accent text-accent text-xs font-semibold"
                                                            } else {
                                                                "inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium"
                                                            },
                                                            title: t("Quick reply without leaving this page"),
                                                            aria_label: t("Reply"),
                                                            onclick: move |_| {
                                                                if *inline_reply_thread.peek() == Some(tid) {
                                                                    inline_reply_thread.set(None);
                                                                } else {
                                                                    inline_reply_thread.set(Some(tid));
                                                                }
                                                            },
                                                            Ld { icon: LdMessageSquare, size: 12, class: "text-accent" }
                                                            span { {t("Reply")} }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "px-2 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold flex-shrink-0",
                                                            onclick: move |_| {
                                                                navigate_hash(&format!("/ib/{nav_b}/thread/{nav_t}"));
                                                            },
                                                            {tf("Open ({n})", &[("n", &thr.reply_count.to_string())])}
                                                        }
                                                    }
                                                }
                                                div { class: "flow-root",
                                                    if classic_op_body_del {
                                                        p { class: "text-xs italic text-text-muted", {t("OP deleted by author")} }
                                                    } else {
                                                        if classic_op_file_del && thr.op.media.is_some() {
                                                            div { class: "mb-1.5 inline-flex items-center px-2 py-0.5 rounded bg-surface border border-border text-[11px] italic text-text-muted",
                                                                {t("File deleted by author")}
                                                            }
                                                        } else if let Some(m) = thr.op.media.clone() {
                                                            IbMediaCard {
                                                                media: m,
                                                                quarantined: q_op,
                                                                board_blocked: b_op,
                                                                compact: true,
                                                                hide_preview: hide_contested_previews,
                                                                float_desktop: true,
                                                                link_path: Some(format!("/ib/{cur_board_id}/thread/{tid_b58}")),
                                                                is_unlisted: !is_listed_in_dir,
                                                                source_label: Some(format!("/{}/ · {}", board.config.slug, board.config.title)),
                                                                default_title: if classic_op_subject.trim().is_empty() { None } else { Some(classic_op_subject.clone()) },
                                                                unblur_nsfw: unblur_nsfw_thumbs,
                                                            }
                                                        }
                                                        IbPostBody {
                                                            text: classic_op_body.clone(),
                                                            on_hover_quote: None,
                                                            on_click_quote: None,
                                                            quote_ctx: Some(IbQuoteContext {
                                                                op_post_no: Some(stable_post_no(&thr.op.post_id)),
                                                                present_post_nos: None,
                                                                removed_post_nos: board.presidio.removed_posts.iter().map(stable_post_no).collect(),
                                                                legacy_index_to_no: Vec::new(),
                                                                my_post_nos: {
                                                                    let mut mine = BTreeSet::new();
                                                                    if is_local_author_of_ib_post(&tid, &thr.op) {
                                                                        mine.insert(stable_post_no(&thr.op.post_id));
                                                                    }
                                                                    for r in &thr.last_replies {
                                                                        if is_local_author_of_ib_post(&tid, r) {
                                                                            mine.insert(stable_post_no(&r.post_id));
                                                                        }
                                                                    }
                                                                    mine
                                                                },
                                                            }),
                                                        }
                                                    }
                                                }

                                                if omitted > 0 {
                                                    p { class: "text-[11px] font-medium text-accent hover:underline",
                                                        {tf("{n} earlier replies omitted — open thread to read all.", &[("n", &omitted.to_string())])}
                                                    }
                                                }

                                                // Last 3 replies inline preview (Calliope-style indented cards, full-width media on mobile)
                                                if !thr.last_replies.is_empty() {
                                                    div { class: "ml-2 sm:ml-5 space-y-1.5",
                                                        for rep in thr.last_replies.iter() {
                                                            {
                                                                let rpid = rep.post_id;
                                                                let rep_sha_hid = rep.media.as_ref().map(|m| m.sha256);
                                                                let rep_eval = evaluate_public_message_overlays(scope, tid, rpid);
                                                                let rep_revealed = revealed_hidden_posts.read().contains(&rpid);
                                                                if is_post_locally_hidden(&rpid) {
                                                                    rsx! {
                                                                        IbHiddenByReportBar {
                                                                            key: "prev-rep-hid-{bs58::encode(rpid).into_string()}",
                                                                            board_inst,
                                                                            post_id: rpid,
                                                                            media_sha256: rep_sha_hid,
                                                                            compact: true,
                                                                        }
                                                                    }
                                                                } else if rep_eval.is_soft_hidden && rep_eval.hide_stubs && !rep_revealed {
                                                                    rsx! {}
                                                                } else if rep_eval.is_soft_hidden && !rep_revealed {
                                                                    let names = rep_eval
                                                                        .hidden_signals
                                                                        .iter()
                                                                        .map(|h| h.overlay_name.clone())
                                                                        .collect::<Vec<_>>()
                                                                        .join(", ");
                                                                    rsx! {
                                                                        div {
                                                                            key: "prev-hid-{bs58::encode(rpid).into_string()}",
                                                                            class: "rounded-lg border border-border/50 bg-surface/40 px-2.5 py-1.5 flex items-center justify-between gap-2 text-[11px] text-text-muted cursor-default",
                                                                            onclick: move |evt| evt.stop_propagation(),
                                                                            span { {tf("Hidden by Mod Filters ({names})", &[("names", &names)])} }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "px-2 py-0.5 rounded bg-panel hover:bg-surface-hover border border-border text-text flex-shrink-0",
                                                                                onclick: move |_| {
                                                                                    revealed_hidden_posts.write().insert(rpid);
                                                                                },
                                                                                {t("Show anyway")}
                                                                            }
                                                                        }
                                                                    }
                                                                } else {
                                                                    let r_tag = per_thread_author_tag(&tid, &rep.author_ephemeral_id);
                                                                    let q_rep = (is_frozen || is_quarantined || canary_expired) && rep.media_epoch == cur_epoch;
                                                                    let b_rep = rep.media.as_ref().is_some_and(|m| board.presidio.blocked_media_hashes.contains(&m.sha256));
                                                                    let rep_endorsed = !rep_eval.endorsements.is_empty();
                                                                    let rep_del = effective_ib_author_delete(Some(&board), None, &rpid).cloned();
                                                                    let rep_body_del = rep_del.as_ref().is_some_and(|d| !matches!(d.kind, IbAuthorDeleteKindV1::FileOnly));
                                                                    let rep_file_del = rep_del.is_some();
                                                                    let rep_edit = effective_ib_post_edit(Some(&board), None, &rpid).cloned();
                                                                    let (_, rep_body) = effective_ib_post_text(rep, rep_edit.as_ref());
                                                                    let rep_sha = rep.media.as_ref().map(|m| m.sha256);
                                                                    let rep_prev = short_report_preview("", &rep_body);
                                                                    let rep_flagged = can_presidio && reported_posts.get(&rpid).copied().unwrap_or(0) > 0;
                                                                    let rep_is_you = is_local_author_of_ib_post(&tid, rep);
                                                                    let rep_qctx = IbQuoteContext {
                                                                        op_post_no: Some(stable_post_no(&thr.op.post_id)),
                                                                        present_post_nos: None,
                                                                        removed_post_nos: board.presidio.removed_posts.iter().map(stable_post_no).collect(),
                                                                        legacy_index_to_no: Vec::new(),
                                                                        my_post_nos: {
                                                                            let mut mine = BTreeSet::new();
                                                                            if is_local_author_of_ib_post(&tid, &thr.op) {
                                                                                mine.insert(stable_post_no(&thr.op.post_id));
                                                                            }
                                                                            for r in &thr.last_replies {
                                                                                if is_local_author_of_ib_post(&tid, r) {
                                                                                    mine.insert(stable_post_no(&r.post_id));
                                                                                }
                                                                            }
                                                                            mine
                                                                        },
                                                                    };
                                                                    let rep_quotes_you = !rep_is_you && rep_qctx.quotes_you(&rep_body);
                                                                    rsx! {
                                                                        div {
                                                                            key: "prev-{bs58::encode(rpid).into_string()}",
                                                                            class: if rep_flagged {
                                                                                "rounded-lg border border-red-500/50 bg-surface/60 p-2 sm:p-2.5 space-y-1"
                                                                            } else if rep_quotes_you {
                                                                                "rounded-lg border border-amber-500/40 border-l-4 border-l-amber-400 bg-amber-500/[0.04] p-2 sm:p-2.5 space-y-1"
                                                                            } else {
                                                                                "rounded-lg border border-border/70 bg-surface/60 p-2 sm:p-2.5 space-y-1"
                                                                            },
                                                                            div { class: "flex items-center justify-between gap-1.5 text-[11px] text-text-muted",
                                                                                div { class: "flex items-center gap-1.5 flex-wrap min-w-0",
                                                                                    {
                                                                                        let (tc_nick, tc_code) = rep
                                                                                            .tripcode
                                                                                            .as_deref()
                                                                                            .map(split_display_tripcode)
                                                                                            .map(|(n, c)| (n, Some(c)))
                                                                                            .unwrap_or((None, None));
                                                                                        let author_label = tc_nick.unwrap_or("Anonymous");
                                                                                        let r_tag_style = per_thread_id_pill_style(&r_tag);
                                                                                        rsx! {
                                                                                            strong { class: "text-text", "{author_label}" }
                                                                                            if rep_is_you {
                                                                                                span { class: "px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-500/40 text-amber-400 font-semibold text-[10px] leading-none",
                                                                                                    {format!("({})", t("You"))}
                                                                                                }
                                                                                            } else if rep_quotes_you {
                                                                                                span { class: "px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-amber-400 font-medium text-[10px] leading-none",
                                                                                                    {t("Quotes you")}
                                                                                                }
                                                                                            }
                                                                                            if show_per_thread_ids {
                                                                                                span {
                                                                                                    class: "font-mono px-1.5 py-0.5 rounded border text-[10px] font-semibold leading-none",
                                                                                                    style: "{r_tag_style}",
                                                                                                    title: t("Anonymous ID for this thread only"),
                                                                                                    "ID:{r_tag}"
                                                                                                }
                                                                                            }
                                                                                            if let Some(code) = tc_code {
                                                                                                span { class: "font-mono text-emerald-500", "{code}" }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                    if rep.sage {
                                                                                        span { class: "font-mono px-1 rounded bg-panel border border-border", "sage" }
                                                                                    }
                                                                                    if rep_flagged {
                                                                                        span { class: "px-1.5 py-0.5 rounded-full bg-red-500/20 border border-red-500/40 text-red-400 text-[10px] font-semibold",
                                                                                            {t("⚑ Reported")}
                                                                                        }
                                                                                    }
                                                                                    if rep_endorsed {
                                                                                        span { class: "px-1.5 py-0.5 rounded-full bg-emerald-500/15 text-emerald-500 text-[10px] font-semibold",
                                                                                            {t("★ Recommended")}
                                                                                        }
                                                                                    }
                                                                                    span { class: "whitespace-nowrap", "{format_age_short(rep.created_at_ms, now)}" }
                                                                                    if let Some(ref ed) = rep_edit {
                                                                                        span {
                                                                                            class: "text-[10px] italic text-text-muted/80 whitespace-nowrap",
                                                                                            title: format_age_short(ed.edited_at_ms, now),
                                                                                            "· " {t("Edited")}
                                                                                        }
                                                                                    }
                                                                                    span { class: "font-mono text-text-muted whitespace-nowrap", "No. {stable_post_no(&rep.post_id)}" }
                                                                                }
                                                                                button {
                                                                                    r#type: "button",
                                                                                    class: "h-6 w-6 inline-flex items-center justify-center rounded text-text-muted hover:text-red-400 hover:bg-panel transition-colors flex-shrink-0",
                                                                                    title: t("Report illegal or abusive content"),
                                                                                    aria_label: t("Report"),
                                                                                    onclick: move |evt| {
                                                                                        evt.stop_propagation();
                                                                                        pending_report.set(Some(PendingIbReport {
                                                                                            board_inst,
                                                                                            thread_id: tid,
                                                                                            post_id: rpid,
                                                                                            media_sha256: rep_sha,
                                                                                            preview: rep_prev.clone(),
                                                                                        }));
                                                                                    },
                                                                                    Ld { icon: LdFlag, size: 11 }
                                                                                }
                                                                            }
                                                                            div { class: "flow-root",
                                                                                if rep_body_del {
                                                                                    p { class: "text-xs italic text-text-muted", {t("Deleted by author")} }
                                                                                } else {
                                                                                    if rep_file_del && rep.media.is_some() {
                                                                                        div { class: "mb-1 inline-flex items-center px-2 py-0.5 rounded bg-panel border border-border text-[11px] italic text-text-muted",
                                                                                            {t("File deleted by author")}
                                                                                        }
                                                                                    } else if let Some(m) = rep.media.clone() {
                                                                                        IbMediaCard {
                                                                                            media: m,
                                                                                            quarantined: q_rep,
                                                                                            board_blocked: b_rep,
                                                                                            compact: true,
                                                                                            hide_preview: hide_contested_previews,
                                                                                            float_desktop: true,
                                                                                            link_path: Some(format!("/ib/{cur_board_id}/thread/{tid_b58}")),
                                                                                            is_unlisted: !is_listed_in_dir,
                                                                                            source_label: Some(format!("/{}/ · {}", board.config.slug, board.config.title)),
                                                                                            default_title: if classic_op_subject.trim().is_empty() { None } else { Some(classic_op_subject.clone()) },
                                                                                            unblur_nsfw: unblur_nsfw_thumbs,
                                                                                        }
                                                                                    }
                                                                                    IbPostBody {
                                                                                        text: rep_body.clone(),
                                                                                        on_hover_quote: None,
                                                                                        on_click_quote: None,
                                                                                        quote_ctx: Some(rep_qctx),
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

                                                // Inline Quick Reply Composer (isolated — typing never re-renders the board!)
                                                if is_replying_here {
                                                    IbInlineReplyComposer {
                                                        board_inst,
                                                        tid,
                                                        board_slug: board.config.slug.clone(),
                                                        thread_title: classic_op_prev.clone(),
                                                        reply_count: thr.reply_count,
                                                        board_is_nsfw: board_rating != ContentRatingV2::General,
                                                        show_header: true,
                                                        has_rules,
                                                        allow_tripcodes,
                                                        is_frozen,
                                                        canary_expired,
                                                        pow_bits_no_media: board.required_pow_for_post(false, false),
                                                        pow_bits_with_media: board.required_pow_for_post(false, true),
                                                        inline_reply_thread,
                                                        inline_reply_nsfw,
                                                        inline_reply_media,
                                                        show_rules,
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
                AppFooter {}
            }

            // 4A + 5A Fork Confirmation Modal (supports live fork AND Local Time Machine rescue fork!)
            if *show_fork_modal.read() {
                {
                    let use_tm = *fork_from_snapshot.read();
                    let (rescued_threads, rescued_replies) = if use_tm {
                        if let Some(ref rec) = tm_record {
                            rescue_threads_for_fork(&rec.healthy, &blocked_hashes_for_fork)
                        } else {
                            (fork_threads_snapshot.clone(), BTreeMap::new())
                        }
                    } else {
                        (fork_threads_snapshot.clone(), BTreeMap::new())
                    };
                    let inherited_count = rescued_threads.len();
                    rsx! {
                        div { class: "fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-3 overflow-y-auto",
                            div { class: "w-full max-w-md rounded-2xl border border-border bg-panel p-5 space-y-4 my-auto shadow-2xl text-xs",
                                div { class: "flex items-center justify-between gap-2",
                                    div { class: "flex items-center gap-2",
                                        if use_tm {
                                            Ld { icon: LdHistory, size: 16, class: "text-accent" }
                                        } else {
                                            Ld { icon: LdGitFork, size: 16, class: "text-accent" }
                                        }
                                        h2 { class: "text-base font-bold text-text",
                                            {if use_tm { t("Fork from Local Time Machine") } else { t("Create Community Fork") }}
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "p-1 rounded-lg hover:bg-surface text-text-muted",
                                        onclick: move |_| show_fork_modal.set(false),
                                        Ld { icon: LdX, size: 16 }
                                    }
                                }
                                p { class: "text-text-muted leading-relaxed",
                                    {if use_tm {
                                        tf("This creates a new independent imageboard under your ownership rescuing {n} thread(s) and saved replies from your browser's frozen Time Machine snapshot (blocked media hashes are excluded automatically).", &[("n", &inherited_count.to_string())])
                                    } else {
                                        tf("This creates a new independent imageboard under your ownership inheriting all {n} current thread(s) and replies from this board, with an immutable 'Fork of' provenance badge.", &[("n", &inherited_count.to_string())])
                                    }}
                                }
                                div { class: "space-y-2.5",
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("Slug (e.g. tech, art, random)")} }
                                        input {
                                            r#type: "text",
                                            class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text font-mono",
                                            value: "{fork_slug}",
                                            oninput: move |e| fork_slug.set(e.value().to_ascii_lowercase()),
                                        }
                                    }
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("Board title")} }
                                        input {
                                            r#type: "text",
                                            class: "w-full h-9 px-2.5 rounded-lg bg-surface border border-border text-text",
                                            value: "{fork_title}",
                                            oninput: move |e| fork_title.set(e.value()),
                                        }
                                    }
                                    div { class: "space-y-1",
                                        label { class: "font-medium text-text", {t("Description")} }
                                        textarea {
                                            rows: 2,
                                            class: "w-full p-2.5 rounded-lg bg-surface border border-border text-text",
                                            value: "{fork_desc}",
                                            oninput: move |e| fork_desc.set(e.value()),
                                        }
                                    }
                                    label { class: "inline-flex items-center gap-2 cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            class: "accent-accent",
                                            checked: *fork_publish_dir.read(),
                                            onchange: move |e| fork_publish_dir.set(e.checked()),
                                        }
                                        span { {t("List publicly in the Imageboards directory")} }
                                    }
                                }
                                div { class: "flex items-center justify-end gap-2 pt-2 border-t border-border",
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text",
                                        onclick: move |_| show_fork_modal.set(false),
                                        {t("Cancel")}
                                    }
                                    button {
                                        r#type: "button",
                                        disabled: *forking.read(),
                                        class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white font-semibold disabled:opacity-50",
                                        onclick: move |_| {
                                            let mut cfg = fork_cfg_modal.clone();
                                            let s = fork_slug.peek().trim().to_ascii_lowercase();
                                            if !s.is_empty() {
                                                cfg.slug = s;
                                            }
                                            let ti = fork_title.peek().trim().to_string();
                                            if !ti.is_empty() {
                                                cfg.title = ti;
                                            }
                                            cfg.description = fork_desc.peek().trim().to_string();
                                            let list_public = *fork_publish_dir.peek();
                                            let inherited = rescued_threads.clone();
                                            let extra_reps = rescued_replies.clone();
                                            forking.set(true);
                                            spawn(async move {
                                                match create_imageboard_with_replies(
                                                    cfg,
                                                    Some(board_inst),
                                                    inherited,
                                                    extra_reps,
                                                    list_public,
                                                )
                                                .await
                                                {
                                                    Ok(new_id) => {
                                                        show_fork_modal.set(false);
                                                        crate::components::app::toasts::show(t("Community Fork created with all threads inherited."));
                                                        navigate_hash(&format!("/ib/{new_id}"));
                                                    }
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                forking.set(false);
                                            });
                                        },
                                        {if *forking.read() { t("Creating Fork…") } else { t("Create Fork") }}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            IbReportConfirmModal {
                pending: pending_report,
                has_rules,
                on_open_rules: Some(EventHandler::new(move |_| show_rules.set(true))),
            }
            IbRulesModal {
                open: show_rules,
                slug: board.config.slug.clone(),
                title: board.config.title.clone(),
                rules: board.config.rules.clone(),
            }
            if is_owner {
                IbBoardSettingsModal {
                    open: show_settings,
                    board_inst,
                    board: board_for_settings,
                }
            }
        }
    }
}

/// Full Imageboard Thread View (`/ib/:board_id/thread/:thread_id`)
/// with progressive `#1, #2, …`, `>>N` hover preview + backlinks, greentext, `sage`,
/// anonymous PoW reports, and Owner / Safety Mod physical Media v2 retirement!
#[component]
pub fn ImageboardThreadView(board_id: String, thread_id: String) -> Element {
    let mut reply_body = use_signal(String::new);
    let media_nsfw = use_signal(|| false);
    #[allow(unused_mut)]
    let mut pending_media = use_signal(|| None::<PreparedIbMedia>);
    let mut hovered_quote = use_signal(|| None::<u64>);
    let mut highlighted_author = use_signal(|| None::<[u8; 32]>);
    let dragging_files = use_signal(|| false);
    let mut revealed_hidden_posts = use_signal(HashSet::<[u8; 32]>::new);
    let mut pending_report = use_signal(|| None::<PendingIbReport>);
    let mut show_rules = use_signal(|| false);
    let mut confirm_remove_post = use_signal(|| None::<[u8; 32]>);
    let mut removing_post = use_signal(|| None::<[u8; 32]>);
    let mut editing_post = use_signal(|| None::<([u8; 32], bool)>);
    let mut confirm_self_delete = use_signal(|| None::<[u8; 32]>);
    let mut self_deleting_post = use_signal(|| None::<[u8; 32]>);
    // Unread divider baseline captured on thread open (before marking current replies seen)
    let mut initial_seen_state = use_signal(|| (String::new(), None::<u32>));

    let board_bytes = parse_32_b58(&board_id).map(resolve_current_board_instance);
    let thread_bytes = parse_32_b58(&thread_id);
    #[cfg(target_arch = "wasm32")]
    {
        let mut tracked_thread_ctx = use_signal(|| (board_bytes, thread_bytes));
        use_effect(use_reactive!(|board_bytes, thread_bytes| {
            if *tracked_thread_ctx.peek() != (board_bytes, thread_bytes) {
                tracked_thread_ctx.set((board_bytes, thread_bytes));
            }
        }));
        let _paste_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_image_paste_listener(
                move |files| {
                    let Some(file) = files.into_iter().next() else {
                        return false;
                    };
                    if *show_rules.peek()
                        || pending_report.peek().is_some()
                        || editing_post.peek().is_some()
                        || IB_LIGHTBOX.peek().is_some()
                    {
                        return false;
                    }
                    let (Some(b_inst), Some(tid_val)) = *tracked_thread_ctx.peek() else {
                        return false;
                    };
                    let Some(b_state) = IB_BOARDS.peek().get(&b_inst).cloned() else {
                        return false;
                    };
                    if b_state.presidio.removed_threads.contains(&tid_val) {
                        return false;
                    }
                    let now_val = now_ms();
                    if b_state.is_media_frozen()
                        || is_canary_expired(
                            b_state.presidio.last_heartbeat_ms,
                            b_state.config.canary_window_days,
                            now_val,
                        )
                    {
                        crate::components::app::toasts::show_error(t(
                            "Media uploads are currently frozen on this board.",
                        ));
                        return true;
                    }
                    let is_nsfw = *media_nsfw.peek();
                    let target_owner = ib_owner_founding_for_board(b_inst);
                    spawn(async move {
                        match crate::components::conversation::image_composer::read_web_file_bytes(
                            file,
                        )
                        .await
                        {
                            Ok((fname, mime, bytes)) => {
                                match prepare_media_v2_bytes(
                                    fname,
                                    mime,
                                    bytes,
                                    is_nsfw,
                                    target_owner,
                                )
                                .await
                                {
                                    Ok(prep) => {
                                        pending_media.set(Some(prep));
                                        if let Some(el) = web_sys::window()
                                            .and_then(|w| w.document())
                                            .and_then(|d| d.get_element_by_id("ib-thread-reply-box"))
                                        {
                                            el.scroll_into_view();
                                        }
                                        crate::components::app::toasts::show(t(
                                            "Image pasted from clipboard.",
                                        ));
                                    }
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            }
                            Err(err) => crate::components::app::toasts::show_error(err),
                        }
                    });
                    true
                },
            )
        });
        let _drop_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_file_drop_listener(
                dragging_files,
                move || {
                    if *show_rules.peek()
                        || pending_report.peek().is_some()
                        || editing_post.peek().is_some()
                        || IB_LIGHTBOX.peek().is_some()
                    {
                        return false;
                    }
                    let (Some(b_inst), Some(tid_val)) = *tracked_thread_ctx.peek() else {
                        return false;
                    };
                    IB_BOARDS
                        .peek()
                        .get(&b_inst)
                        .is_some_and(|b| !b.presidio.removed_threads.contains(&tid_val))
                },
                move |files| {
                    let total = files.len();
                    let Some(file) = files.into_iter().next() else {
                        return false;
                    };
                    let (Some(b_inst), Some(tid_val)) = *tracked_thread_ctx.peek() else {
                        return false;
                    };
                    let Some(b_state) = IB_BOARDS.peek().get(&b_inst).cloned() else {
                        return false;
                    };
                    if b_state.presidio.removed_threads.contains(&tid_val) {
                        return false;
                    }
                    let now_val = now_ms();
                    if b_state.is_media_frozen()
                        || is_canary_expired(
                            b_state.presidio.last_heartbeat_ms,
                            b_state.config.canary_window_days,
                            now_val,
                        )
                    {
                        crate::components::app::toasts::show_error(t(
                            "Media uploads are currently frozen on this board.",
                        ));
                        return true;
                    }
                    if total > 1 {
                        crate::components::app::toasts::show(t(
                            "Imageboard posts support one file at a time; attached the first file.",
                        ));
                    }
                    let is_nsfw = *media_nsfw.peek();
                    let target_owner = ib_owner_founding_for_board(b_inst);
                    spawn(async move {
                        match crate::components::conversation::image_composer::read_web_file_bytes(
                            file,
                        )
                        .await
                        {
                            Ok((fname, mime, bytes)) => {
                                match prepare_media_v2_bytes(
                                    fname,
                                    mime,
                                    bytes,
                                    is_nsfw,
                                    target_owner,
                                )
                                .await
                                {
                                    Ok(prep) => {
                                        pending_media.set(Some(prep));
                                        if let Some(el) = web_sys::window()
                                            .and_then(|w| w.document())
                                            .and_then(|d| d.get_element_by_id("ib-thread-reply-box"))
                                        {
                                            el.scroll_into_view();
                                        }
                                    }
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            }
                            Err(err) => crate::components::app::toasts::show_error(err),
                        }
                    });
                    true
                },
            )
        });
    }
    let route_thread_hash = format!("/ib/{board_id}/thread/{thread_id}");
    let mut tracked_ib_thread_route = use_signal(|| (board_bytes, thread_bytes));
    use_effect(use_reactive!(|route_thread_hash, board_bytes, thread_bytes| {
        sync_current_hash(&route_thread_hash);
        tracked_ib_thread_route.set((board_bytes, thread_bytes));
        set_active_ib_route(board_bytes, thread_bytes);
    }));
    use_drop(move || {
        let (b, t) = *tracked_ib_thread_route.peek();
        clear_active_ib_route_if_matches(b, t);
    });

    use_effect(use_reactive!(|board_bytes, thread_bytes| {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if ready {
            if let (Some(b_inst), Some(tid)) = (board_bytes, thread_bytes) {
                ensure_subscribed_overlays_loaded(KeySetId::from_bytes(b_inst));
                let pow_engine = IB_PREFS.peek().pow_signal_engine;
                ensure_recent_pow_signal_shards_loaded(
                    PowSignalScope::ImageboardsDirectory,
                    pow_engine,
                );
                // Fetch board & thread immediately without waiting for `fetch_beta_directory`.
                let has_board_params =
                    crate::components::app::imageboard_contract::resolve_board_record_readonly(
                        b_inst,
                    )
                    .is_some();
                if has_board_params {
                    crate::util::safe_spawn_local(async move {
                        let _ = fetch_ib_board_with_migration(b_inst, true).await;
                    });
                    crate::util::safe_spawn_local(async move {
                        let _ = fetch_ib_thread_with_migration(b_inst, tid, true).await;
                    });
                } else {
                    crate::util::safe_spawn_local(async move {
                        let _ = fetch_ib_board_with_migration(b_inst, true).await;
                        let _ = fetch_ib_thread_with_migration(b_inst, tid, true).await;
                    });
                }
                crate::util::safe_spawn_local(async move {
                    fetch_beta_directory().await;
                });
            }
        }
    }));

    // Background self-heal: if Board.last_replies holds valid non-removed replies missing from
    // the loaded standalone Thread contract, silently merge & republish them once for all peers.
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        if !ready {
            return;
        }
        let (Some(b_inst), Some(tid)) = (board_bytes, thread_bytes) else {
            return;
        };
        let Some(board) = IB_BOARDS.read().get(&b_inst).cloned() else {
            return;
        };
        let Some(rec) = resolve_board_record_reactive(b_inst) else {
            return;
        };
        let t_inst = ib_instance_bytes(&ImageboardParamsV1::Thread {
            protocol_version: PROTOCOL_VERSION,
            board_instance: b_inst,
            owner_founding: rec.owner_founding,
            thread_id: tid,
        });
        let Some(ts) = IB_THREADS.read().get(&t_inst).cloned() else {
            return;
        };
        let (_, missing) = assemble_thread_posts(&board, Some(&ts), tid);
        if !missing.is_empty() {
            spawn(async move {
                heal_ib_thread_from_board_preview(b_inst, tid).await;
            });
        }
    });

    // Capture the thread's prior last-seen reply count once per thread (for the "New replies"
    // divider) and advance the local seen / watcher watermark as posts load or arrive.
    use_effect(move || {
        let (Some(b_inst), Some(tid)) = (board_bytes, thread_bytes) else {
            return;
        };
        let tid_b58 = bs58::encode(tid).into_string();
        if initial_seen_state.peek().0 != tid_b58 {
            let prev_seen = IB_PREFS
                .peek()
                .thread_last_seen
                .get(&tid_b58)
                .map(|(c, _)| *c)
                .or_else(|| {
                    IB_PREFS
                        .peek()
                        .watched_threads
                        .get(&tid_b58)
                        .map(|w| w.last_seen_replies)
                });
            initial_seen_state.set((tid_b58, prev_seen));
        }
        let Some(board) = IB_BOARDS.read().get(&b_inst).cloned() else {
            return;
        };
        let rec = resolve_board_record_reactive(b_inst);
        let ts = rec.as_ref().and_then(|r| {
            let ti = ib_instance_bytes(&ImageboardParamsV1::Thread {
                protocol_version: PROTOCOL_VERSION,
                board_instance: b_inst,
                owner_founding: r.owner_founding,
                thread_id: tid,
            });
            IB_THREADS.read().get(&ti).cloned()
        });
        let (posts, _) = assemble_thread_posts(&board, ts.as_ref(), tid);
        let board_reply_cnt = board
            .threads
            .get(&tid)
            .map(|s| s.reply_count)
            .unwrap_or(0);
        let live_replies = (posts.len().saturating_sub(1) as u32).max(board_reply_cnt);
        if !posts.is_empty() || board_reply_cnt > 0 {
            mark_ib_thread_seen(&tid, live_replies);
        }
    });

    let (Some(board_inst), Some(tid)) = (board_bytes, thread_bytes) else {
        return rsx! {
            div { class: "p-6 text-center text-sm text-red-400", {t("Invalid thread link.")} }
        };
    };

    let width_class = READING_WIDTH.read().container_class();
    let board_opt = IB_BOARDS.read().get(&board_inst).cloned();
    let now = now_ms();

    let Some(board) = board_opt else {
        return rsx! {
            div { class: "flex-1 flex items-center justify-center p-8 text-sm text-text-muted",
                {t("Loading thread from Freenet…")}
            }
        };
    };

    let cur_board_id = bs58::encode(board_inst).into_string();
    let thread_board_rec = resolve_board_record_reactive(board_inst);
    let t_inst_opt = thread_board_rec.as_ref().map(|rec| {
        ib_instance_bytes(&ImageboardParamsV1::Thread {
            protocol_version: PROTOCOL_VERSION,
            board_instance: board_inst,
            owner_founding: rec.owner_founding,
            thread_id: tid,
        })
    });
    let thread_state = t_inst_opt.and_then(|ti| IB_THREADS.read().get(&ti).cloned());

    // Assemble ordered posts (OP + chronological replies, each keyed by its immutable
    // 7-digit `stable_post_no`, union-merged from Thread + Board preview replies).
    let (ordered_posts, _) = assemble_thread_posts(&board, thread_state.as_ref(), tid);

    let op_post_no = ordered_posts.first().filter(|(_, p)| p.is_op).map(|(no, _)| *no);
    let mut removed_post_nos: BTreeSet<u64> = board
        .presidio
        .removed_posts
        .iter()
        .map(stable_post_no)
        .collect();
    if let Some(ref ts) = thread_state {
        if let Some(ref m) = ts.moderation {
            for pid in &m.removed_posts {
                removed_post_nos.insert(stable_post_no(pid));
            }
        }
    }
    let mut my_post_nos: BTreeSet<u64> = BTreeSet::new();
    let mut author_post_counts: std::collections::HashMap<[u8; 32], usize> =
        std::collections::HashMap::new();
    for (no, p) in &ordered_posts {
        if is_local_author_of_ib_post(&tid, p) {
            my_post_nos.insert(*no);
        }
        *author_post_counts.entry(p.author_ephemeral_id).or_default() += 1;
    }
    let quote_ctx = IbQuoteContext {
        op_post_no,
        present_post_nos: Some(ordered_posts.iter().map(|(no, _)| *no).collect()),
        removed_post_nos,
        legacy_index_to_no: ordered_posts.iter().map(|(no, _)| *no).collect(),
        my_post_nos,
    };

    // Build backlinks map: target_post_no -> Vec<citing_post_no>
    let mut backlinks: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut by_no: BTreeMap<u64, IbPostV1> = BTreeMap::new();
    for (no, p) in &ordered_posts {
        by_no.insert(*no, p.clone());
        for target in extract_quote_numbers(&p.body) {
            if let IbQuoteTarget::Live { post_no: target_no, .. } = quote_ctx.resolve_quote(target) {
                let entry = backlinks.entry(target_no).or_default();
                if !entry.contains(no) {
                    entry.push(*no);
                }
            }
        }
    }

    let presidio_role_t = resolve_presidio_role(board_inst, &board);
    let can_presidio = presidio_role_t.is_some();
    let is_owner = presidio_role_t == Some(true);
    let is_thread_removed = board.presidio.removed_threads.contains(&tid);
    let is_pinned = board.config.pinned_threads.contains(&tid);
    let has_rules = !board.config.rules.trim().is_empty();
    let allow_tripcodes = board.config.effective_allow_tripcodes();
    let show_per_thread_ids = board.config.effective_per_thread_ids();
    let is_frozen = board.is_media_frozen();
    let is_quarantined = board.is_media_quarantined();
    let canary_expired =
        is_canary_expired(board.presidio.last_heartbeat_ms, board.config.canary_window_days, now);
    let cur_epoch = board.presidio.epoch;
    let board_id_back = cur_board_id.clone();
    let scope = KeySetId::from_bytes(board_inst);
    let scope_b58 = scope.to_base58();
    let active_mod_filter_count = MOD_OVERLAY_PREFS
        .read()
        .get(&scope_b58)
        .map(|p| p.subscribed_founders.len())
        .unwrap_or(0);
    let my_mod_seed = IB_PREFS.read().device_mod_seed;
    let writable_overlays = my_mod_seed
        .map(|seed| my_writable_public_overlays(scope, &seed))
        .unwrap_or_default();
    let dismissed_reports_t = IB_PREFS.read().dismissed_reports.clone();
    let thread_link_path = format!("/ib/{cur_board_id}/thread/{thread_id}");
    let thread_is_listed_in_dir = {
        let dir = IB_DIRECTORY.read();
        dir.entries.contains_key(&board_inst)
            || thread_board_rec.as_ref().is_some_and(|rec| {
                dir.entries.values().any(|e| {
                    e.owner_founding == rec.owner_founding
                        && e.salt == rec.salt
                        && e.fork_of == rec.fork_of
                })
            })
    };
    let thread_source_label = format!("/{}/ · {}", board.config.slug, board.config.title);
    let thread_default_title = ordered_posts
        .first()
        .map(|(_, p)| {
            let ed = effective_ib_post_edit(Some(&board), thread_state.as_ref(), &p.post_id);
            effective_ib_post_text(p, ed).0.trim().to_string()
        })
        .filter(|s| !s.is_empty());
    // Build ordered thread media gallery for ← / → Lightbox navigation.
    let thread_media_gallery: Vec<IbLightboxItem> = ordered_posts
        .iter()
        .filter_map(|(_, post)| {
            if effective_ib_author_delete(Some(&board), thread_state.as_ref(), &post.post_id)
                .is_some()
            {
                return None;
            }
            let m = post.media.as_ref()?;
            let q = (is_frozen || is_quarantined || canary_expired) && post.media_epoch == cur_epoch;
            let b = board.presidio.blocked_media_hashes.contains(&m.sha256)
                || is_media_hash_locally_blocked(&m.sha256);
            if q || b || is_post_locally_hidden(&post.post_id) {
                return None;
            }
            Some(IbLightboxItem {
                media: m.clone(),
                link_path: Some(thread_link_path.clone()),
                is_unlisted: !thread_is_listed_in_dir,
                source_label: Some(thread_source_label.clone()),
                default_title: thread_default_title.clone(),
            })
        })
        .collect();
    let mut reported_posts_t: std::collections::HashMap<[u8; 32], usize> =
        std::collections::HashMap::new();
    for r in board.reports.values() {
        if r.thread_id == tid && is_ib_report_active(&board, r, &dismissed_reports_t) {
            *reported_posts_t.entry(r.post_id).or_default() += 1;
        }
    }
    let thread_hide_contested_previews = {
        let dir = IB_DIRECTORY.read();
        let prefs = IB_PREFS.read();
        let is_listed_in_dir = thread_is_listed_in_dir;
        let dir_synced =
            cfg!(feature = "no-sync") || *IB_DIRECTORY_SYNCED.read() || !dir.entries.is_empty();
        let is_fav = prefs.favorites.contains(&cur_board_id)
            || prefs.favorites.contains(&board_id);
        let pow_engine = prefs.pow_signal_engine;
        drop(prefs);
        drop(dir);
        let (pow_snapshot, dir_targets) = read_ib_pow_signal_snapshot(pow_engine);
        let pow_tid = ib_pow_signal_target_id(board_inst);
        let median_deboost = median_deboost_for_target(&pow_snapshot, &dir_targets, pow_tid);
        let pow_status = evaluate_signal(
            PowSignalScope::ImageboardsDirectory,
            &pow_snapshot,
            pow_tid,
            0,
            median_deboost,
        )
        .status;
        should_hide_ib_contested_previews(is_listed_in_dir, dir_synced, is_fav, pow_status)
    };

    let total_replies_for_composer = ordered_posts.len().saturating_sub(1) as u32;

    rsx! {
        div { class: "flex-1 flex flex-col bg-bg overflow-hidden min-h-0 relative",
            crate::components::conversation::image_composer::FileDropOverlay {
                active: *dragging_files.read(),
                title: t("Drop image or video to attach to reply"),
                subtitle: t("PNG, JPEG, WebP, GIF, AVIF, WebM, MP4, MOV — you can add text before posting."),
            }
            div { class: "flex-1 min-h-0 overflow-y-auto flex flex-col",
                div { class: "{width_class} py-4 space-y-3 flex-1",
                    // Thread Header
                    div { class: "flex items-center justify-between gap-2 flex-wrap pb-2 border-b border-border",
                        div { class: "flex items-center gap-2 flex-wrap min-w-0",
                            button {
                                r#type: "button",
                                class: "h-8 inline-flex items-center gap-1 px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text flex-shrink-0",
                                onclick: move |_| {
                                    navigate_hash(&format!("/ib/{board_id_back}"));
                                },
                                Ld { icon: LdArrowLeft, size: 14 }
                                span { "/{board.config.slug}/" }
                            }
                            span { class: "text-sm font-bold text-text truncate min-w-0",
                                {ordered_posts
                                    .first()
                                    .map(|(_, p)| {
                                        let ed = effective_ib_post_edit(Some(&board), thread_state.as_ref(), &p.post_id);
                                        effective_ib_post_text(p, ed).0
                                    })
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| short_id_b58(&tid))}
                            }
                            if is_pinned {
                                span { class: "inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded-full bg-accent/12 border border-accent/30 text-accent text-[10px] font-semibold flex-shrink-0",
                                    Ld { icon: LdPin, size: 10 }
                                    span { {t("Pinned")} }
                                }
                            }
                            if has_rules {
                                button {
                                    r#type: "button",
                                    class: "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-[11px] font-medium text-text flex-shrink-0 transition-colors",
                                    title: t("Board rules"),
                                    aria_label: t("Board rules"),
                                    onclick: move |_| show_rules.set(true),
                                    Ld { icon: LdBookOpen, size: 12, class: "text-accent flex-shrink-0" }
                                    span { class: "hidden sm:inline", {t("Rules")} }
                                }
                            }
                            if board.config.effective_content_rating() == ContentRatingV2::Nsfw {
                                {
                                    let unblur_t = IB_PREFS.read().unblur_nsfw_in_nsfw_boards;
                                    rsx! {
                                        button {
                                            r#type: "button",
                                            class: if unblur_t {
                                                "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-red-500/15 border border-red-500/45 text-[11px] font-semibold text-red-400 flex-shrink-0 transition-colors cursor-pointer"
                                            } else {
                                                "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-[11px] font-medium text-text-muted hover:text-text flex-shrink-0 transition-colors cursor-pointer"
                                            },
                                            title: t("Show NSFW thumbnails unblurred on NSFW boards (spoilers stay hidden)"),
                                            aria_label: t("NSFW previews"),
                                            aria_pressed: unblur_t,
                                            onclick: move |_| set_ib_unblur_nsfw_in_nsfw_boards(!unblur_t),
                                            if unblur_t {
                                                Ld { icon: LdEye, size: 12, class: "flex-shrink-0" }
                                            } else {
                                                Ld { icon: LdEyeOff, size: 12, class: "flex-shrink-0" }
                                            }
                                            span { class: "hidden sm:inline", {t("NSFW previews")} }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "flex items-center gap-2 flex-shrink-0",
                            {
                                let tid_b58_hdr = bs58::encode(tid).into_string();
                                let watch_slug = board.config.slug.clone();
                                let watch_title = thread_default_title
                                    .clone()
                                    .or_else(|| {
                                        ordered_posts
                                            .first()
                                            .map(|(_, p)| short_report_preview(&p.subject, &p.body))
                                    })
                                    .unwrap_or_default();
                                let watch_reply_cnt = ordered_posts.len().saturating_sub(1) as u32;
                                let watch_is_nsfw =
                                    board.config.effective_content_rating() != ContentRatingV2::General;
                                rsx! {
                                    IbThreadWatcherButton {
                                        allow_nsfw: watch_is_nsfw,
                                        current_thread: Some(IbCurrentThreadWatchTarget {
                                            board_inst,
                                            tid,
                                            tid_b58: tid_b58_hdr,
                                            slug: watch_slug,
                                            title: watch_title,
                                            reply_count: watch_reply_cnt,
                                            is_nsfw: watch_is_nsfw,
                                        }),
                                    }
                                }
                            }
                            if is_owner {
                                button {
                                    r#type: "button",
                                    class: if is_pinned {
                                        "h-8 inline-flex items-center gap-1 px-2 sm:px-2.5 rounded-lg bg-accent/15 border border-accent/40 text-xs text-accent font-semibold transition-colors"
                                    } else {
                                        "h-8 inline-flex items-center gap-1 px-2 sm:px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text transition-colors"
                                    },
                                    title: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                    aria_label: if is_pinned { t("Unpin thread") } else { t("Pin thread") },
                                    onclick: move |_| {
                                        spawn(async move {
                                            match toggle_pin_ib_thread(board_inst, tid).await {
                                                Ok(true) => crate::components::app::toasts::show(t("Thread pinned.")),
                                                Ok(false) => crate::components::app::toasts::show(t("Thread unpinned.")),
                                                Err(e) => crate::components::app::toasts::show_error(e),
                                            }
                                        });
                                    },
                                    Ld { icon: LdPin, size: 13, class: "flex-shrink-0" }
                                    span { class: "hidden sm:inline", {if is_pinned { t("Unpin") } else { t("Pin") }} }
                                }
                            }
                            {
                                let mf_badge_class = if active_mod_filter_count > 0 {
                                    "px-1.5 py-0.5 rounded-full text-[10px] leading-none font-semibold bg-accent/15 text-accent border border-accent/30"
                                } else {
                                    "px-1.5 py-0.5 rounded-full text-[10px] leading-none font-medium bg-panel text-text-muted border border-border/70"
                                };
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: "h-8 inline-flex items-center justify-center gap-1 px-2 sm:px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text transition-colors",
                                        title: t("Mod Filters — optional user-chosen moderators & teams"),
                                        aria_label: t("Mod Filters"),
                                        onclick: move |_| open_ib_mod_overlay_modal(board_inst),
                                        Ld { icon: LdShieldCheck, size: 14, class: "text-accent flex-shrink-0" }
                                        span { class: "hidden sm:inline", {t("Mod Filters")} }
                                        span { class: "{mf_badge_class}",
                                            if active_mod_filter_count > 0 {
                                                "{active_mod_filter_count}"
                                            } else {
                                                {t("Off")}
                                            }
                                        }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: "h-8 inline-flex items-center gap-1 px-2 sm:px-2.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text transition-colors",
                                title: t("Jump to reply box"),
                                aria_label: t("Bottom"),
                                onclick: move |_| {
                                    #[cfg(target_arch = "wasm32")]
                                    if let Some(el) = web_sys::window()
                                        .and_then(|w| w.document())
                                        .and_then(|d| d.get_element_by_id("ib-thread-reply-box"))
                                    {
                                        el.scroll_into_view();
                                    }
                                },
                                Ld { icon: LdArrowDown, size: 13, class: "text-accent flex-shrink-0" }
                                span { class: "hidden sm:inline", {t("Bottom")} }
                            }
                            span { class: "text-xs text-text-muted whitespace-nowrap",
                                {tf("{n} posts", &[("n", &ordered_posts.len().to_string())])}
                            }
                        }
                    }

                    if thread_hide_contested_previews {
                        div { class: "rounded-xl border border-amber-500/35 bg-amber-500/10 px-3 py-2 flex items-center justify-between gap-2 text-xs text-amber-300",
                            div { class: "flex items-center gap-2 min-w-0",
                                Ld { icon: LdTriangleAlert, size: 14, class: "text-amber-400 flex-shrink-0" }
                                span { class: "min-w-0 break-words",
                                    {t("Media previews are hidden automatically because this board is contested by community PoW signals.")}
                                }
                            }
                            button {
                                r#type: "button",
                                class: "p-1 rounded-full text-amber-300 hover:bg-amber-500/20 flex-shrink-0 transition-colors",
                                title: t("How the Community PoW filter works"),
                                aria_label: t("How the Community PoW filter works"),
                                onclick: move |_| *POW_SIGNAL_INFO_MODAL.write() = true,
                                Ld { icon: LdInfo, size: 14 }
                            }
                        }
                    }

                    // Active Poster ID highlight bar
                    if let Some(hl_author) = *highlighted_author.read() {
                        {
                            let hl_tag = per_thread_author_tag(&tid, &hl_author);
                            let hl_style = per_thread_id_pill_style(&hl_tag);
                            let hl_count = author_post_counts.get(&hl_author).copied().unwrap_or(0);
                            rsx! {
                                div { class: "sticky top-2 z-20 rounded-xl border border-accent/60 bg-panel/95 backdrop-blur px-3 py-2 shadow-md flex items-center justify-between gap-2 text-xs",
                                    div { class: "flex items-center gap-2 flex-wrap min-w-0",
                                        span {
                                            class: "font-mono text-[10px] px-1.5 py-0.5 rounded border font-semibold leading-none",
                                            style: "{hl_style}",
                                            "ID:{hl_tag}"
                                        }
                                        span { class: "text-text",
                                            {tf("Highlighting {n} posts by this poster", &[("n", &hl_count.to_string())])}
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text text-[11px] flex-shrink-0",
                                        onclick: move |_| highlighted_author.set(None),
                                        {t("Clear")}
                                    }
                                }
                            }
                        }
                    }

                    // Floating >>quote Hover Preview Bar (clean, zero viewport clipping!)
                    if let Some(qno) = *hovered_quote.read() {
                        if let Some(preview_post) = by_no.get(&qno) {
                            {
                                let prev_del = effective_ib_author_delete(Some(&board), thread_state.as_ref(), &preview_post.post_id);
                                let prev_body = if prev_del.is_some_and(|d| !matches!(d.kind, IbAuthorDeleteKindV1::FileOnly)) {
                                    t("Deleted by author")
                                } else {
                                    let prev_ed = effective_ib_post_edit(Some(&board), thread_state.as_ref(), &preview_post.post_id);
                                    effective_ib_post_text(preview_post, prev_ed).1
                                };
                                let (prev_nsfw, prev_spoiler, prev_clean) = ib_post_preview_summary(&prev_body);
                                rsx! {
                                    div { class: "sticky top-2 z-30 rounded-xl border border-accent bg-panel/95 backdrop-blur p-3 shadow-xl text-xs space-y-1",
                                        div { class: "font-mono text-accent font-semibold",
                                            {if op_post_no == Some(qno) {
                                                format!("Preview >>{qno} (OP) · Anonymous")
                                            } else {
                                                format!("Preview >>{qno} · Anonymous")
                                            }}
                                        }
                                        if prev_nsfw || prev_spoiler {
                                            div { class: "flex items-center gap-1.5 flex-wrap",
                                                if prev_nsfw {
                                                    span { class: "px-1.5 py-0.5 rounded-full bg-red-600/85 text-white text-[10px] font-semibold leading-none",
                                                        "NSFW"
                                                    }
                                                }
                                                if prev_spoiler {
                                                    span { class: "px-1.5 py-0.5 rounded-full bg-amber-500/90 text-black text-[10px] font-bold uppercase leading-none",
                                                        {t("Spoiler")}
                                                    }
                                                }
                                                span { class: "text-text-muted", {t("Hidden content — jump to post to reveal")} }
                                            }
                                        } else {
                                            p { class: "text-text line-clamp-3 whitespace-pre-wrap break-words",
                                                "{prev_clean}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if is_thread_removed || (board.is_thread_hidden_by_author_delete(&tid) && ordered_posts.len() <= 1) {
                        {
                            let back_board_removed = cur_board_id.clone();
                            let removed_msg = if is_thread_removed {
                                t("This thread was removed by board moderation.")
                            } else {
                                t("This thread was deleted by its author.")
                            };
                            rsx! {
                                div { class: "rounded-xl border border-red-500/30 bg-red-500/10 p-6 text-center space-y-3",
                                    p { class: "text-sm font-medium text-red-400",
                                        "{removed_msg}"
                                    }
                                    button {
                                        r#type: "button",
                                        class: "h-8 inline-flex items-center gap-1.5 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors",
                                        onclick: move |_| {
                                            navigate_hash(&format!("/ib/{back_board_removed}"));
                                        },
                                        Ld { icon: LdArrowLeft, size: 13 }
                                        span { {t("Back to board")} }
                                    }
                                }
                            }
                        }
                    }

                    // Posts list
                    {
                        let total_posts_len = ordered_posts.len();
                        let tid_b58_list = bs58::encode(tid).into_string();
                        let initial_seen_replies = {
                            let s = initial_seen_state.read();
                            if s.0 == tid_b58_list { s.1 } else { None }
                        };
                        let new_replies_delta = initial_seen_replies
                            .map(|seen| {
                                (total_posts_len.saturating_sub(1) as u32).saturating_sub(seen)
                            })
                            .unwrap_or(0);
                        let board_has_replies = board
                            .threads
                            .get(&tid)
                            .is_some_and(|s| s.reply_count > 0 || !s.last_replies.is_empty());
                        rsx! {
                    for (post_idx, (post_no, post)) in ordered_posts.into_iter().enumerate() {
                        {
                            let show_new_divider = new_replies_delta > 0
                                && !post.is_op
                                && initial_seen_replies
                                    .is_some_and(|seen| post_idx as u32 == seen + 1);
                            let pid = post.post_id;
                            let post_sha_hid = post.media.as_ref().map(|m| m.sha256);
                            let post_eval = evaluate_public_message_overlays(scope, tid, pid);
                            let post_revealed = revealed_hidden_posts.read().contains(&pid);
                            if is_post_locally_hidden(&pid) {
                                rsx! {
                                    IbHiddenByReportBar {
                                        key: "post-rep-hid-{post_no}-{bs58::encode(pid).into_string()}",
                                        board_inst,
                                        post_id: pid,
                                        media_sha256: post_sha_hid,
                                        prefix: Some(format!("No. {post_no}")),
                                        indented: !post.is_op,
                                    }
                                }
                            } else if post_eval.is_soft_hidden && post_eval.hide_stubs && !post_revealed {
                                rsx! {}
                            } else if post_eval.is_soft_hidden && !post_revealed {
                                let names = post_eval
                                    .hidden_signals
                                    .iter()
                                    .map(|h| h.overlay_name.clone())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                rsx! {
                                    div {
                                        key: "post-hid-{post_no}-{bs58::encode(pid).into_string()}",
                                        class: "rounded-xl border border-border/60 bg-panel/50 px-3 py-2 flex items-center justify-between gap-2 text-xs text-text-muted",
                                        span { "No. {post_no} · " {tf("Hidden by Mod Filters ({names})", &[("names", &names)])} }
                                        button {
                                            r#type: "button",
                                            class: "px-2 py-1 rounded bg-surface hover:bg-surface-hover border border-border text-text text-[11px] flex-shrink-0",
                                            onclick: move |_| {
                                                revealed_hidden_posts.write().insert(pid);
                                            },
                                            {t("Show anyway")}
                                        }
                                    }
                                }
                            } else {
                                let p_tag = per_thread_author_tag(&tid, &post.author_ephemeral_id);
                                let q_media = (is_frozen || is_quarantined || canary_expired) && post.media_epoch == cur_epoch;
                                let b_media = post.media.as_ref().is_some_and(|m| board.presidio.blocked_media_hashes.contains(&m.sha256));
                                let post_backlinks = backlinks.get(&post_no).cloned().unwrap_or_default();
                                let is_op_post = post.is_op;
                                let media_for_rep = post.media.clone();
                                let media_for_mod = post.media.clone();
                                let post_endorsed = !post_eval.endorsements.is_empty();
                                let primary_writable = writable_overlays.first().cloned();
                                let post_rep_count = if can_presidio { reported_posts_t.get(&pid).copied().unwrap_or(0) } else { 0 };
                                let post_del = effective_ib_author_delete(Some(&board), thread_state.as_ref(), &pid).cloned();
                                let post_body_deleted = post_del
                                    .as_ref()
                                    .is_some_and(|d| !matches!(d.kind, IbAuthorDeleteKindV1::FileOnly));
                                let post_file_deleted = post_del.is_some();
                                let post_edit = effective_ib_post_edit(Some(&board), thread_state.as_ref(), &pid).cloned();
                                let (eff_subject, eff_body) = effective_ib_post_text(&post, post_edit.as_ref());
                                let has_later_reply = post_idx + 1 < total_posts_len || (is_op_post && board_has_replies);
                                let is_my_post = is_local_author_of_ib_post(&tid, &post);
                                let post_quotes_you = !is_my_post && !post_body_deleted && quote_ctx.quotes_you(&eff_body);
                                let author_ephem = post.author_ephemeral_id;
                                let author_count = author_post_counts.get(&author_ephem).copied().unwrap_or(1);
                                let is_author_highlighted = *highlighted_author.read() == Some(author_ephem);
                                let is_author_dimmed = highlighted_author.read().is_some() && !is_author_highlighted;
                                let can_self_delete = !is_thread_removed && is_my_post && !post_body_deleted;
                                let can_quick_edit = !is_thread_removed
                                    && !post_body_deleted
                                    && can_author_quick_edit_ib_post(&tid, &post, has_later_reply, now);
                                let can_owner_edit_pinned = !is_thread_removed && !post_body_deleted && is_op_post && is_owner && is_pinned;
                                let editing_state = *editing_post.read();
                                let is_editing_this = editing_state.is_some_and(|(ep, _)| ep == pid);
                                let editing_owner_mode = editing_state.is_some_and(|(ep, om)| ep == pid && om);
                                let base_article_cls = match (is_op_post, post_rep_count > 0, post_quotes_you) {
                                    (true, true, _) => "rounded-xl border border-red-500/50 border-l-4 border-l-red-500 bg-panel p-3 sm:p-4 space-y-2",
                                    (true, false, _) => "rounded-xl border border-border border-l-4 border-l-accent bg-panel p-3 sm:p-4 space-y-2",
                                    (false, true, _) => "ml-2 sm:ml-5 rounded-xl border border-red-500/50 bg-panel/95 p-2.5 sm:p-3.5 space-y-1.5",
                                    (false, false, true) => "ml-2 sm:ml-5 rounded-xl border border-amber-500/45 border-l-4 border-l-amber-400 bg-amber-500/[0.04] p-2.5 sm:p-3.5 space-y-1.5",
                                    (false, false, false) => "ml-2 sm:ml-5 rounded-xl border border-border bg-panel/95 p-2.5 sm:p-3.5 space-y-1.5",
                                };
                                let article_cls = if is_author_highlighted {
                                    format!("{base_article_cls} ring-2 ring-accent/70")
                                } else if is_author_dimmed {
                                    format!("{base_article_cls} opacity-55 transition-opacity")
                                } else {
                                    base_article_cls.to_string()
                                };
                                rsx! {
                                    Fragment {
                                        key: "post-{post_no}-{bs58::encode(pid).into_string()}",
                                        if show_new_divider {
                                            div {
                                                class: "flex items-center gap-2 py-1 text-[11px] font-semibold text-accent",
                                                div { class: "flex-1 h-px bg-accent/40" }
                                                span { class: "px-2 py-0.5 rounded-full bg-accent/12 border border-accent/30 whitespace-nowrap",
                                                    {tf("New replies ({n})", &[("n", &new_replies_delta.to_string())])}
                                                }
                                                div { class: "flex-1 h-px bg-accent/40" }
                                            }
                                        }
                                        article {
                                            class: "{article_cls}",
                                        div { class: "flex flex-wrap items-center justify-between gap-2 text-xs",
                                            div { class: "flex items-center gap-2 flex-wrap",
                                                if is_op_post {
                                                    span { class: "px-1.5 py-0.5 rounded bg-accent text-white font-semibold text-[10px]", "OP" }
                                                }
                                                {
                                                    let (tc_nick, tc_code) = post
                                                        .tripcode
                                                        .as_deref()
                                                        .map(split_display_tripcode)
                                                        .map(|(n, c)| (n, Some(c)))
                                                        .unwrap_or((None, None));
                                                    let author_label = tc_nick.unwrap_or("Anonymous");
                                                    let p_tag_style = per_thread_id_pill_style(&p_tag);
                                                    rsx! {
                                                        strong { class: "text-text", "{author_label}" }
                                                        if is_my_post {
                                                            span { class: "px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-500/40 text-amber-400 font-semibold text-[10px] leading-none",
                                                                {format!("({})", t("You"))}
                                                            }
                                                        } else if post_quotes_you {
                                                            span { class: "px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-amber-400 font-medium text-[10px] leading-none",
                                                                {t("Quotes you")}
                                                            }
                                                        }
                                                        if show_per_thread_ids {
                                                            button {
                                                                r#type: "button",
                                                                class: if is_author_highlighted {
                                                                    "font-mono text-[10px] px-1.5 py-0.5 rounded border font-semibold leading-none ring-2 ring-accent cursor-pointer"
                                                                } else {
                                                                    "font-mono text-[10px] px-1.5 py-0.5 rounded border font-semibold leading-none hover:opacity-85 cursor-pointer"
                                                                },
                                                                style: "{p_tag_style}",
                                                                title: tf("Click to highlight all {n} posts by this poster", &[("n", &author_count.to_string())]),
                                                                onclick: move |_| {
                                                                    let cur = *highlighted_author.peek();
                                                                    if cur == Some(author_ephem) {
                                                                        highlighted_author.set(None);
                                                                    } else {
                                                                        highlighted_author.set(Some(author_ephem));
                                                                    }
                                                                },
                                                                {if author_count > 1 {
                                                                    format!("ID:{p_tag} ({author_count})")
                                                                } else {
                                                                    format!("ID:{p_tag}")
                                                                }}
                                                            }
                                                        }
                                                        if let Some(code) = tc_code {
                                                            span { class: "font-mono text-[11px] text-emerald-500", "{code}" }
                                                        }
                                                    }
                                                }
                                                if post.sage {
                                                    span { class: "font-mono text-[10px] px-1.5 py-0.2 rounded bg-surface border border-border text-text-muted", "sage" }
                                                }
                                                if post_rep_count > 0 {
                                                    span { class: "px-1.5 py-0.5 rounded-full bg-red-500/20 border border-red-500/40 text-red-400 text-[10px] font-semibold",
                                                        {if post_rep_count > 1 { tf("⚑ Reported ({n})", &[("n", &post_rep_count.to_string())]) } else { t("⚑ Reported") }}
                                                    }
                                                }
                                                if post_endorsed {
                                                    span { class: "px-1.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-500 text-[10px] font-semibold",
                                                        {t("★ Recommended")}
                                                    }
                                                }
                                                span { class: "text-text-muted whitespace-nowrap", "{format_age_short(post.created_at_ms, now)}" }
                                                if let Some(ref ed) = post_edit {
                                                    if ed.kind == IbPostEditKindV1::OwnerPinnedOpEdit {
                                                        span { class: "px-1.5 py-0.5 rounded-full bg-accent/12 border border-accent/30 text-accent text-[10px] font-medium whitespace-nowrap",
                                                            {tf("Updated by owner · {time}", &[("time", &format_age_short(ed.edited_at_ms, now))])}
                                                        }
                                                    } else {
                                                        span {
                                                            class: "text-[11px] italic text-text-muted/80 whitespace-nowrap",
                                                            title: format_age_short(ed.edited_at_ms, now),
                                                            "· " {t("Edited")}
                                                        }
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "font-mono text-accent hover:underline font-semibold",
                                                    title: t("Quote this post (includes highlighted text as >greentext)"),
                                                    onclick: move |_| {
                                                        let sel = active_text_selection();
                                                        let insertion = format_ib_quote_insertion(post_no, sel.as_deref());
                                                        reply_body.with_mut(|cur| {
                                                            if !cur.is_empty() && !cur.ends_with('\n') {
                                                                cur.push('\n');
                                                            }
                                                            cur.push_str(&insertion);
                                                        });
                                                    },
                                                    "No. {post_no}"
                                                }
                                            }
                                            div { class: "flex items-center gap-2 flex-wrap",
                                                if !post_backlinks.is_empty() {
                                                    div { class: "flex items-center gap-1 flex-wrap text-[11px]",
                                                        for bl in post_backlinks {
                                                            button {
                                                                key: "bl-{post_no}-{bl}",
                                                                r#type: "button",
                                                                class: "font-mono text-accent underline underline-offset-2",
                                                                onmouseenter: move |_| hovered_quote.set(Some(bl)),
                                                                onmouseleave: move |_| hovered_quote.set(None),
                                                                onclick: move |_| {
                                                                    reply_body.with_mut(|cur| {
                                                                        if !cur.is_empty() && !cur.ends_with('\n') {
                                                                            cur.push('\n');
                                                                        }
                                                                        cur.push_str(&format!(">>{bl}\n"));
                                                                    });
                                                                },
                                                                ">>{bl}"
                                                            }
                                                        }
                                                    }
                                                }
                                                if let (Some((fvk, _, _, _, _)), Some(seed)) = (primary_writable.clone(), my_mod_seed) {
                                                    {
                                                        let vk_h = fvk.clone();
                                                        let vk_e = fvk.clone();
                                                        rsx! {
                                                            button {
                                                                r#type: "button",
                                                                class: "inline-flex items-center gap-1 text-[11px] text-text-muted hover:text-amber-400",
                                                                title: t("Hide post for your Mod Filter subscribers"),
                                                                aria_label: t("Hide"),
                                                                onclick: move |_| {
                                                                    let vk = vk_h.clone();
                                                                    spawn(async move {
                                                                        let kind = OverlayActionKindV1::HideMessage { topic_id: tid, message_id: pid };
                                                                        match publish_public_overlay_action_with_seed(scope, &seed, vk, kind, true, None).await {
                                                                            Ok(()) => crate::components::app::toasts::show(t("Post hidden for your subscribers.")),
                                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                                        }
                                                                    });
                                                                },
                                                                Ld { icon: LdEyeOff, size: 11 }
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "inline-flex items-center gap-1 text-[11px] text-text-muted hover:text-emerald-400",
                                                                title: t("Recommend post for your Mod Filter subscribers"),
                                                                aria_label: t("Recommend"),
                                                                onclick: move |_| {
                                                                    let vk = vk_e.clone();
                                                                    spawn(async move {
                                                                        let kind = OverlayActionKindV1::EndorseMessage { topic_id: tid, message_id: pid, label: None };
                                                                        match publish_public_overlay_action_with_seed(scope, &seed, vk, kind, true, None).await {
                                                                            Ok(()) => crate::components::app::toasts::show(t("Post recommended for your subscribers.")),
                                                                            Err(e) => crate::components::app::toasts::show_error(e),
                                                                        }
                                                                    });
                                                                },
                                                                Ld { icon: LdSparkles, size: 11 }
                                                            }
                                                        }
                                                    }
                                                }
                                                if (can_owner_edit_pinned || can_quick_edit) && !is_editing_this {
                                                    {
                                                        let use_owner_mode = can_owner_edit_pinned;
                                                        let btn_label = if use_owner_mode {
                                                            t("Edit pinned OP")
                                                        } else {
                                                            t("Edit")
                                                        };
                                                        let btn_title = if use_owner_mode {
                                                            t("Update this pinned thread OP (keeps all replies)")
                                                        } else {
                                                            t("Edit post (5-minute window before any reply)")
                                                        };
                                                        rsx! {
                                                            button {
                                                                r#type: "button",
                                                                class: "inline-flex items-center gap-1 text-[11px] text-text-muted hover:text-accent",
                                                                title: btn_title,
                                                                aria_label: btn_label.clone(),
                                                                onclick: move |_| {
                                                                    editing_post.set(Some((pid, use_owner_mode)));
                                                                },
                                                                Ld { icon: LdPencil, size: 11 }
                                                                span { class: "hidden sm:inline", "{btn_label}" }
                                                            }
                                                        }
                                                    }
                                                }
                                                if can_self_delete && !is_editing_this {
                                                    {
                                                        let is_self_deleting = *self_deleting_post.read() == Some(pid);
                                                        let is_confirming_sd = *confirm_self_delete.read() == Some(pid);
                                                        let has_live_file = post.media.is_some() && !post_file_deleted;
                                                        let will_hide_thread = is_op_post && !has_later_reply && !is_pinned;
                                                        let board_id_after_sd = cur_board_id.clone();
                                                        let primary_del_label = if will_hide_thread {
                                                            t("Delete thread")
                                                        } else {
                                                            t("Delete post")
                                                        };
                                                        if is_self_deleting {
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    disabled: true,
                                                                    class: "inline-flex items-center gap-1 text-[11px] text-text-muted/70 cursor-wait",
                                                                    Ld { icon: LdTrash2, size: 11 }
                                                                    span { {t("Deleting…")} }
                                                                }
                                                            }
                                                        } else if is_confirming_sd {
                                                            rsx! {
                                                                div { class: "inline-flex items-center gap-1.5 flex-wrap",
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "px-2 py-0.5 rounded bg-red-600 hover:bg-red-500 text-white text-[11px] font-semibold transition-colors",
                                                                        aria_label: primary_del_label.clone(),
                                                                        title: primary_del_label.clone(),
                                                                        onclick: move |_| {
                                                                            let nav_board = board_id_after_sd.clone();
                                                                            confirm_self_delete.set(None);
                                                                            self_deleting_post.set(Some(pid));
                                                                            spawn(async move {
                                                                                match self_delete_ib_post(board_inst, tid, pid, false).await {
                                                                                    Ok(true) => {
                                                                                        crate::components::app::toasts::show(t("Thread deleted."));
                                                                                        navigate_hash(&format!("/ib/{nav_board}"));
                                                                                    }
                                                                                    Ok(false) => {
                                                                                        crate::components::app::toasts::show(t("Post deleted."));
                                                                                    }
                                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                                }
                                                                                self_deleting_post.set(None);
                                                                            });
                                                                        },
                                                                        "{primary_del_label}"
                                                                    }
                                                                    if has_live_file {
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "px-2 py-0.5 rounded bg-amber-600 hover:bg-amber-500 text-white text-[11px] font-semibold transition-colors",
                                                                            aria_label: t("Delete file only"),
                                                                            title: t("Remove only the attached file and keep text"),
                                                                            onclick: move |_| {
                                                                                confirm_self_delete.set(None);
                                                                                self_deleting_post.set(Some(pid));
                                                                                spawn(async move {
                                                                                    match self_delete_ib_post(board_inst, tid, pid, true).await {
                                                                                        Ok(_) => crate::components::app::toasts::show(t("File deleted.")),
                                                                                        Err(e) => crate::components::app::toasts::show_error(e),
                                                                                    }
                                                                                    self_deleting_post.set(None);
                                                                                });
                                                                            },
                                                                            {t("Delete file only")}
                                                                        }
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "px-1.5 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text transition-colors",
                                                                        aria_label: t("Cancel"),
                                                                        title: t("Cancel"),
                                                                        onclick: move |_| confirm_self_delete.set(None),
                                                                        {t("Cancel")}
                                                                    }
                                                                }
                                                            }
                                                        } else {
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "inline-flex items-center gap-1 text-[11px] text-text-muted hover:text-red-400",
                                                                    title: t("Delete your post or attached file"),
                                                                    aria_label: t("Delete"),
                                                                    onclick: move |_| confirm_self_delete.set(Some(pid)),
                                                                    Ld { icon: LdTrash2, size: 11 }
                                                                    span { class: "hidden sm:inline", {t("Delete")} }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                {
                                                    let rep_preview = short_report_preview(&eff_subject, &eff_body);
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "inline-flex items-center gap-1 text-[11px] text-text-muted hover:text-red-400",
                                                            title: t("Report illegal or abusive content"),
                                                            aria_label: t("Report"),
                                                            onclick: move |_| {
                                                                let sha = media_for_rep.as_ref().map(|m| m.sha256);
                                                                pending_report.set(Some(PendingIbReport {
                                                                    board_inst,
                                                                    thread_id: tid,
                                                                    post_id: pid,
                                                                    media_sha256: sha,
                                                                    preview: rep_preview.clone(),
                                                                }));
                                                            },
                                                            Ld { icon: LdFlag, size: 11 }
                                                            span { class: "hidden sm:inline", {t("Report")} }
                                                        }
                                                    }
                                                }
                                                if can_presidio {
                                                    {
                                                        let is_removing_this = *removing_post.read() == Some(pid);
                                                        let is_confirming_this = *confirm_remove_post.read() == Some(pid);
                                                        let board_id_after_op_rm = cur_board_id.clone();
                                                        if is_removing_this {
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    disabled: true,
                                                                    class: "inline-flex items-center gap-1 text-[11px] text-red-400/70 cursor-wait",
                                                                    Ld { icon: LdTrash2, size: 11 }
                                                                    span { {t("Removing…")} }
                                                                }
                                                            }
                                                        } else if is_confirming_this {
                                                            rsx! {
                                                                div { class: "inline-flex items-center gap-1.5",
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "px-2 py-0.5 rounded bg-red-600 hover:bg-red-500 text-white text-[11px] font-semibold transition-colors",
                                                                        aria_label: t("Confirm removal"),
                                                                        title: t("Confirm removal"),
                                                                        onclick: move |_| {
                                                                            let rm_t = if is_op_post { vec![tid] } else { Vec::new() };
                                                                            let rm_p = if is_op_post { Vec::new() } else { vec![(tid, pid)] };
                                                                            let rm_m = media_for_mod.clone().into_iter().collect();
                                                                            let nav_board = board_id_after_op_rm.clone();
                                                                            confirm_remove_post.set(None);
                                                                            removing_post.set(Some(pid));
                                                                            spawn(async move {
                                                                                match presidio_advance_and_cleanup(board_inst, rm_t, rm_p, rm_m).await {
                                                                                    Ok(_) => {
                                                                                        if is_op_post {
                                                                                            crate::components::app::toasts::show(t("Thread removed."));
                                                                                            navigate_hash(&format!("/ib/{nav_board}"));
                                                                                        } else {
                                                                                            crate::components::app::toasts::show(t("Post removed & media retired."));
                                                                                        }
                                                                                    }
                                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                                }
                                                                                removing_post.set(None);
                                                                            });
                                                                        },
                                                                        {t("Confirm removal")}
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "px-1.5 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text transition-colors",
                                                                        aria_label: t("Cancel"),
                                                                        title: t("Cancel"),
                                                                        onclick: move |_| confirm_remove_post.set(None),
                                                                        {t("Cancel")}
                                                                    }
                                                                }
                                                            }
                                                        } else {
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "inline-flex items-center gap-1 text-[11px] text-red-400 hover:underline",
                                                                    aria_label: t("Remove"),
                                                                    title: t("Remove"),
                                                                    onclick: move |_| confirm_remove_post.set(Some(pid)),
                                                                    Ld { icon: LdTrash2, size: 11 }
                                                                    span { {t("Remove")} }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "flow-root",
                                            if post_body_deleted {
                                                p { class: "text-xs italic text-text-muted",
                                                    {if is_op_post {
                                                        t("OP deleted by author")
                                                    } else {
                                                        t("Deleted by author")
                                                    }}
                                                }
                                            } else {
                                                if post_file_deleted && post.media.is_some() {
                                                    div { class: "mb-2 inline-flex items-center px-2 py-0.5 rounded bg-surface border border-border text-[11px] italic text-text-muted",
                                                        {t("File deleted by author")}
                                                    }
                                                } else if let Some(m) = post.media.clone() {
                                                    IbMediaCard {
                                                        media: m,
                                                        quarantined: q_media,
                                                        board_blocked: b_media,
                                                        compact: false,
                                                        hide_preview: thread_hide_contested_previews,
                                                        float_desktop: true,
                                                        gallery: thread_media_gallery.clone(),
                                                        link_path: Some(thread_link_path.clone()),
                                                        is_unlisted: !thread_is_listed_in_dir,
                                                        source_label: Some(thread_source_label.clone()),
                                                        default_title: thread_default_title.clone(),
                                                        unblur_nsfw: board.config.effective_content_rating() == ContentRatingV2::Nsfw
                                                            && IB_PREFS.read().unblur_nsfw_in_nsfw_boards,
                                                    }
                                                }
                                                if is_editing_this {
                                                    IbPostEditComposer {
                                                        key: "edit-{bs58::encode(pid).into_string()}",
                                                        board_inst,
                                                        tid,
                                                        pid,
                                                        is_op_post,
                                                        owner_mode: editing_owner_mode,
                                                        initial_subject: eff_subject.clone(),
                                                        initial_body: eff_body.clone(),
                                                        editing_post,
                                                    }
                                                } else {
                                                IbPostBody {
                                                    text: eff_body.clone(),
                                                    on_hover_quote: Some(EventHandler::new(move |q| hovered_quote.set(q))),
                                                    on_click_quote: Some(EventHandler::new(move |q| {
                                                        reply_body.with_mut(|cur| {
                                                            if !cur.is_empty() && !cur.ends_with('\n') {
                                                                cur.push('\n');
                                                            }
                                                            cur.push_str(&format!(">>{q}\n"));
                                                        });
                                                    })),
                                                        quote_ctx: Some(quote_ctx.clone()),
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
                        }
                    }

                    // Anonymous Quick Reply Box (isolated — typing never re-renders the thread!)
                    if !is_thread_removed {
                        IbThreadReplyComposer {
                            board_inst,
                            tid,
                            board_slug: board.config.slug.clone(),
                            thread_title: thread_default_title.clone().unwrap_or_default(),
                            reply_count: total_replies_for_composer,
                            board_is_nsfw: board.config.effective_content_rating() != ContentRatingV2::General,
                            has_rules,
                            allow_tripcodes,
                            is_frozen,
                            canary_expired,
                            pow_bits_no_media: board.required_pow_for_post(false, false),
                            pow_bits_with_media: board.required_pow_for_post(false, true),
                            reply_body,
                            media_nsfw,
                            pending_media,
                            show_rules,
                        }
                    }
                }
                AppFooter {}
            }
            IbReportConfirmModal {
                pending: pending_report,
                has_rules,
                on_open_rules: Some(EventHandler::new(move |_| show_rules.set(true))),
            }
            IbRulesModal {
                open: show_rules,
                slug: board.config.slug.clone(),
                title: board.config.title.clone(),
                rules: board.config.rules.clone(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tripcode_field_supports_plain_secret_progressive_nick_and_hash_syntax() {
        assert_eq!(build_tripcode_field("", ""), None);
        assert_eq!(build_tripcode_field("   ", "Alice"), None);

        let plain = build_tripcode_field("mysecret", "").unwrap();
        assert!(plain.starts_with('!'));
        assert_eq!(plain.len(), 9);
        assert_eq!(split_display_tripcode(&plain), (None, plain.as_str()));

        let with_nick = build_tripcode_field("mysecret", "Marco").unwrap();
        assert!(with_nick.len() <= fora_imageboard_core::MAX_TRIPCODE_LEN);
        assert_eq!(split_display_tripcode(&with_nick), (Some("Marco"), plain.as_str()));

        // Classic 4chan `Name#secret` syntax in the secret box produces identical output.
        let hash_syntax = build_tripcode_field("Marco#mysecret", "").unwrap();
        assert_eq!(hash_syntax, with_nick);

        // Long UTF-8 nickname truncates safely on char boundaries within MAX_TRIPCODE_LEN (24).
        let long_utf8 = build_tripcode_field("sec", "日本語の長い名前テスト!#").unwrap();
        assert!(long_utf8.len() <= fora_imageboard_core::MAX_TRIPCODE_LEN);
        let (nick, code) = split_display_tripcode(&long_utf8);
        assert!(nick.is_some());
        assert!(code.starts_with('!'));
        assert!(!nick.unwrap().contains('!'));
    }

    #[test]
    fn per_thread_id_pill_style_is_deterministic_and_high_contrast() {
        let dark_bg = per_thread_id_pill_style("102030");
        assert!(dark_bg.contains("rgb(16, 32, 48)"));
        assert!(dark_bg.contains("#ffffff"));

        let light_bg = per_thread_id_pill_style("f0f0c0");
        assert!(light_bg.contains("rgb(240, 240, 192)"));
        assert!(light_bg.contains("#111827"));
    }

    #[test]
    fn quote_context_resolves_stable_ids_removed_targets_and_legacy_quotes() {
        let op_no = 4_829_173;
        let rep_removed = 5_100_001;
        let rep_live = 7_654_321;
        let ctx = IbQuoteContext {
            op_post_no: Some(op_no),
            present_post_nos: Some([op_no, rep_live].into_iter().collect()),
            removed_post_nos: [rep_removed].into_iter().collect(),
            legacy_index_to_no: vec![op_no, rep_live],
            my_post_nos: [rep_live].into_iter().collect(),
        };

        assert_eq!(
            ctx.resolve_quote(op_no),
            IbQuoteTarget::Live {
                post_no: op_no,
                is_op: true,
                is_you: false,
            }
        );
        assert_eq!(
            ctx.resolve_quote(rep_live),
            IbQuoteTarget::Live {
                post_no: rep_live,
                is_op: false,
                is_you: true,
            }
        );
        assert_eq!(ctx.resolve_quote(rep_removed), IbQuoteTarget::Removed);
        assert_eq!(ctx.resolve_quote(9_999_999), IbQuoteTarget::Removed);
        // Legacy `>>1` still resolves to OP
        assert_eq!(
            ctx.resolve_quote(1),
            IbQuoteTarget::Live {
                post_no: op_no,
                is_op: true,
                is_you: false,
            }
        );
        assert!(ctx.quotes_you(&format!("Hey >>{rep_live} good point")));
        assert!(!ctx.quotes_you(&format!("Hey >>{op_no} good point")));
    }

    #[test]
    fn ib_spoiler_text_filename_and_greentext_quote_helpers_work() {
        assert_eq!(
            parse_ib_line_segments("Hi ||hidden 1|| and [spoiler]hidden 2[/spoiler] [SPOILER]èù[/SPOILER]"),
            vec![
                IbLineSegment::Plain("Hi ".to_string()),
                IbLineSegment::Spoiler("hidden 1".to_string()),
                IbLineSegment::Plain(" and ".to_string()),
                IbLineSegment::Spoiler("hidden 2".to_string()),
                IbLineSegment::Plain(" ".to_string()),
                IbLineSegment::Spoiler("èù".to_string()),
            ]
        );
        assert!(!is_ib_spoiler_filename("cat.png"));
        assert_eq!(apply_ib_spoiler_filename("cat.png", true), "SPOILER_cat.png");
        assert!(is_ib_spoiler_filename("SPOILER_cat.png"));
        assert_eq!(strip_ib_spoiler_filename("SPOILER_cat.png"), "cat.png");
        assert_eq!(apply_ib_spoiler_filename("SPOILER_cat.png", false), "cat.png");

        assert_eq!(format_ib_quote_insertion(12345, None), ">>12345\n");
        assert_eq!(
            format_ib_quote_insertion(12345, Some("line one\n>already green\n")),
            ">>12345\n> line one\n>already green\n"
        );

        // Post-level NSFW & Spoiler text wrappers roundtrip cleanly and never leak in previews
        assert_eq!(wrap_ib_post_body_flags("   ", true, true), "   ");
        let only_nsfw = wrap_ib_post_body_flags("hello world", true, false);
        assert_eq!(only_nsfw, "[nsfw]hello world[/nsfw]");
        assert_eq!(unwrap_ib_post_body_flags(&only_nsfw), (true, false, "hello world"));
        assert_eq!(ib_post_preview_summary(&only_nsfw), (true, false, String::new()));

        let both = wrap_ib_post_body_flags("secret", true, true);
        assert_eq!(both, "[nsfw][spoiler]secret[/spoiler][/nsfw]");
        assert_eq!(unwrap_ib_post_body_flags(&both), (true, true, "secret"));
        assert_eq!(wrap_ib_post_body_flags(&both, true, true), both);

        // Two separate inline spoilers on one line must NOT be collapsed into a full-post wrapper
        let two_inline = "[spoiler]a[/spoiler] mid [spoiler]b[/spoiler]";
        assert_eq!(unwrap_ib_post_body_flags(two_inline), (false, false, two_inline));
    }

    #[test]
    fn contested_previews_unlock_for_unlisted_and_favorites_but_stay_safe_on_cold_start() {
        // Normal board never hides previews
        assert!(!should_hide_ib_contested_previews(
            true,
            true,
            false,
            PowSignalStatus::Normal
        ));
        // Public Contested / Deboosted board hides previews for non-favorites
        assert!(should_hide_ib_contested_previews(
            true,
            true,
            false,
            PowSignalStatus::Contested
        ));
        assert!(should_hide_ib_contested_previews(
            true,
            true,
            false,
            PowSignalStatus::Deboosted
        ));
        // Favorited public board unlocks previews even when Contested / Deboosted
        assert!(!should_hide_ib_contested_previews(
            true,
            true,
            true,
            PowSignalStatus::Contested
        ));
        assert!(!should_hide_ib_contested_previews(
            true,
            true,
            true,
            PowSignalStatus::Deboosted
        ));
        // Unlisted board unlocks previews once directory sync confirms it is unlisted
        assert!(!should_hide_ib_contested_previews(
            false,
            true,
            false,
            PowSignalStatus::Contested
        ));
        assert!(!should_hide_ib_contested_previews(
            false,
            true,
            false,
            PowSignalStatus::Deboosted
        ));
        // Direct link cold-start before directory finishes syncing stays conservative
        assert!(should_hide_ib_contested_previews(
            false,
            false,
            false,
            PowSignalStatus::Contested
        ));
        // Even during cold-start, a favorited board stays unlocked
        assert!(!should_hide_ib_contested_previews(
            false,
            false,
            true,
            PowSignalStatus::Deboosted
        ));
    }

    #[test]
    fn popular_threads_filter_and_board_cap_work() {
        // WorksafeOnly excludes Spicy, NSFW boards, and NSFW-tagged posts on General boards
        assert!(popular_thread_matches_filter(
            IbPopularThreadsFilter::WorksafeOnly,
            ContentRatingV2::General,
            false
        ));
        assert!(!popular_thread_matches_filter(
            IbPopularThreadsFilter::WorksafeOnly,
            ContentRatingV2::General,
            true
        ));
        assert!(!popular_thread_matches_filter(
            IbPopularThreadsFilter::WorksafeOnly,
            ContentRatingV2::Spicy,
            false
        ));
        assert!(!popular_thread_matches_filter(
            IbPopularThreadsFilter::WorksafeOnly,
            ContentRatingV2::Nsfw,
            false
        ));

        // WorksafeAndSpicy includes General + Spicy, excludes NSFW boards and NSFW posts
        assert!(popular_thread_matches_filter(
            IbPopularThreadsFilter::WorksafeAndSpicy,
            ContentRatingV2::Spicy,
            false
        ));
        assert!(!popular_thread_matches_filter(
            IbPopularThreadsFilter::WorksafeAndSpicy,
            ContentRatingV2::Spicy,
            true
        ));
        assert!(!popular_thread_matches_filter(
            IbPopularThreadsFilter::WorksafeAndSpicy,
            ContentRatingV2::Nsfw,
            false
        ));

        // NsfwOnly strictly includes NSFW boards or NSFW-tagged posts, excluding Spicy non-NSFW
        assert!(popular_thread_matches_filter(
            IbPopularThreadsFilter::NsfwOnly,
            ContentRatingV2::Nsfw,
            false
        ));
        assert!(popular_thread_matches_filter(
            IbPopularThreadsFilter::NsfwOnly,
            ContentRatingV2::General,
            true
        ));
        assert!(!popular_thread_matches_filter(
            IbPopularThreadsFilter::NsfwOnly,
            ContentRatingV2::Spicy,
            false
        ));

        // All includes everything
        assert!(popular_thread_matches_filter(
            IbPopularThreadsFilter::All,
            ContentRatingV2::Spicy,
            false
        ));
        assert!(popular_thread_matches_filter(
            IbPopularThreadsFilter::All,
            ContentRatingV2::Nsfw,
            true
        ));

        // Board cap gives diversity to other boards before filling remaining slots,
        // and A1 prefers media threads exclusively whenever at least one exists.
        let mk = |b: u8, t: u8, score: f64, has_media: bool| PopularThreadCard {
            board_inst: [b; 32],
            board_b58: format!("b{b}"),
            board_slug: format!("s{b}"),
            board_title: format!("Board {b}"),
            board_color: "#22c55e".to_string(),
            board_rating: ContentRatingV2::General,
            thread_id: [t; 32],
            thread_b58: format!("t{t}"),
            subject: format!("Thread {t}"),
            excerpt: String::new(),
            reply_count: 1,
            last_bump_ms: 1_000,
            thumb_data_url: None,
            is_video: false,
            is_spoiler: false,
            is_quarantined: false,
            is_nsfw_post: false,
            has_media,
            score,
        };
        let picked = select_popular_threads_with_board_cap(
            vec![
                mk(1, 1, 10.0, true),
                mk(1, 2, 9.0, true),
                mk(1, 3, 8.0, true),
                mk(2, 4, 5.0, true),
                mk(3, 5, 99.0, false),
            ],
            3,
            2,
        );
        assert_eq!(picked.len(), 3);
        assert_eq!(picked[0].thread_id, [1; 32]);
        assert_eq!(picked[1].thread_id, [2; 32]);
        assert_eq!(picked[2].thread_id, [4; 32]);

        // Fallback to text-only threads when zero media threads exist
        let fallback = select_popular_threads_with_board_cap(
            vec![mk(1, 9, 5.0, false)],
            3,
            2,
        );
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback[0].thread_id, [9; 32]);
    }

    #[test]
    fn unattended_imageboard_grace_periods_depend_on_healthy_replacement() {
        let hb = 1_000_000_000u64;
        let window_days = 7u16;
        let expiry = hb + (window_days as u64) * MS_PER_DAY;

        // Within Canary window or right at expiry: never unattended.
        assert!(!is_long_unattended_board(hb, window_days, expiry, true));
        assert!(!is_long_unattended_board(hb, window_days, expiry, false));

        // 2 days overdue: still inside 3-day grace period even with a healthy replacement.
        let two_days_over = expiry + 2 * MS_PER_DAY;
        assert!(!is_long_unattended_board(hb, window_days, two_days_over, true));
        assert!(!is_long_unattended_board(hb, window_days, two_days_over, false));

        // 3 days overdue: collapses if a healthy replacement exists, stays visible if not.
        let three_days_over = expiry + 3 * MS_PER_DAY;
        assert!(is_long_unattended_board(hb, window_days, three_days_over, true));
        assert!(!is_long_unattended_board(hb, window_days, three_days_over, false));

        // 13 days overdue without replacement: still visible so users can fork it.
        let thirteen_days_over = expiry + 13 * MS_PER_DAY;
        assert!(!is_long_unattended_board(hb, window_days, thirteen_days_over, false));

        // 14 days overdue without replacement: collapses into Abandoned / Unattended.
        let fourteen_days_over = expiry + 14 * MS_PER_DAY;
        assert!(is_long_unattended_board(hb, window_days, fourteen_days_over, false));

        // If the old owner returns and renews heartbeat, it immediately recovers.
        assert!(!is_long_unattended_board(
            fourteen_days_over,
            window_days,
            fourteen_days_over + 1000,
            true
        ));
    }
}
