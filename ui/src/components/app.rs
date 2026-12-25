#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod chat_delegate;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod contract_migration;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod directory_contract;
pub mod fork_contract;
pub mod topic_meta_contract;
pub mod file_contract;
pub mod attestation_contract;
pub mod ephemeral_contract;
pub mod canary_contract;
pub mod mod_overlay_contract;
pub mod media_v2_contract;
pub mod imageboard_contract;
pub mod freenet_bitcoin;
pub mod pow_signal_contract;
pub mod ib_time_machine;
pub mod time_machine;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod vault_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod dm_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod dm_delegate;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod dm_inbox_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod ghostkey;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod viso_client;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod activity_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod moderation_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod profile_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod member_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod secret_contract;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod section_contract;
pub mod search_index;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod outbox;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod topic_contract;
pub mod document_title;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod freenet_api;
#[cfg(all(target_arch = "wasm32", any(debug_assertions, feature = "example-data")))]
pub mod notifications;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod put_guard;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod sync_info;
pub mod toasts;
pub mod unsubscribe;
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub mod web_update;

use super::{admin_view::AdminView, board_list::BoardList, members::MembersView, top_bar::TopBar};
use crate::board_data::{Boards, CurrentBoard};
use crate::components::about_modal::AboutModal;
use crate::components::app::document_title::DocumentTitleUpdater;
use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerMessage;
use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerStatus;
use crate::components::app::freenet_api::FreenetSynchronizer;
use crate::components::board_list::create_board_modal::CreateBoardModal;
use crate::components::board_list::edit_board_modal::EditBoardModal;
use crate::components::board_list::receive_invitation_modal::ReceiveInvitationModal;
use crate::components::members::member_info_modal::MemberInfoModal;
use crate::components::members::Invitation;
use crate::components::messages_view::{MessagesView, DM_SELECTED};
use crate::components::notifications_view::NotificationsView;
use crate::components::profile_view::ProfileView;
use crate::components::search_view::SearchView;
use crate::i18n::{t, tf};
use crate::invites::PendingInvites;
use dioxus::document::{Link, Stylesheet};
use dioxus::logger::tracing::{debug, error, info};
use dioxus::prelude::*;
use freenet_stdlib::client_api::{ClientRequest, WebApi};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::KeySetId;
use std::rc::Rc;
#[cfg(not(feature = "no-sync"))]
use wasm_bindgen_futures::spawn_local;
use web_sys::window;

/// Central hook invoked whenever a client contract cache evicts an entry under
/// its LRU memory budget. Releases the corresponding Freenet node subscription
/// slot via `ContractRequest::Unsubscribe`.
pub fn notify_contract_evicted(
    kind: &'static str,
    contract_id: freenet_stdlib::prelude::ContractInstanceId,
) {
    dioxus::logger::tracing::debug!(
        "evicted cached {kind} contract {contract_id} under LRU budget"
    );
    unsubscribe::request_unsubscribe(kind, contract_id);
}

/// Application routes
#[derive(Clone, Debug, PartialEq, Routable)]
#[rustfmt::skip]
pub enum Route {
    #[route("/")]
    Home,
    #[route("/explore")]
    Explore,
    #[route("/ib")]
    ImageboardsBeta,
    #[route("/ib/:board_id")]
    ImageboardBoard { board_id: String },
    #[route("/ib/:board_id/thread/:thread_id")]
    ImageboardThread { board_id: String, thread_id: String },
    #[route("/media")]
    Media,
    #[route("/media/save/:payload")]
    MediaSave { payload: String },
    #[route("/feed")]
    Feed,
    #[route("/invite/:invite_code")]
    Invite { invite_code: String },
    #[route("/join/:token")]
    JoinBoard { token: String },
    #[route("/enable-topics")]
    EnableTopics,
    #[route("/enable-sections")]
    EnableSections,
    #[route("/enable-sections/:page_size")]
    EnableSectionsPage { page_size: u32 },
    #[route("/test-reset")]
    TestReset,
    #[route("/test-clear-section-pages")]
    TestClearSectionPages,
    #[route("/dm/join/:contract_id/:token/:key_version/:key_b58")]
    DmJoin {
        contract_id: String,
        token: String,
        key_version: String,
        key_b58: String,
    },
    #[route("/view/:board_id")]
    ViewOnly { board_id: String },
    #[route("/view/:board_id/topic/:topic_id")]
    ViewOnlyTopic { board_id: String, topic_id: String },
    #[route("/forum/:board_id")]
    Posts { board_id: String },
    #[route("/forum/:board_id/post/:post_id")]
    Post { board_id: String, post_id: String },
    #[route("/forum/:board_id/topic/:topic_id")]
    Topic { board_id: String, topic_id: String },
    #[route("/forum/:board_id/ephemeral/:topic_id")]
    EphemeralTopic { board_id: String, topic_id: String },
    #[route("/forum/:board_id/category/:category_id")]
    PostsInCategory { board_id: String, category_id: String },
    #[route("/forum/:board_id/conversation")]
    ConversationView { board_id: String },
    #[route("/forum/:board_id/admin")]
    Admin { board_id: String },
    #[route("/forum/:board_id/admin/banned")]
    AdminBanned { board_id: String },
    #[route("/forum/:board_id/admin/moderation")]
    AdminModeration { board_id: String },
    #[route("/forum/:board_id/admin/structure")]
    AdminStructure { board_id: String },
    #[route("/forum/:board_id/admin/audit")]
    AdminAudit { board_id: String },
    #[route("/forum/:board_id/purge/:post_id")]
    AdminPurge { board_id: String, post_id: String },
    #[route("/forum/:board_id/admin/roles")]
    AdminRoles { board_id: String },
    #[route("/forum/:board_id/admin/links")]
    AdminLinks { board_id: String },
    #[route("/forum/:board_id/admin/ownership")]
    AdminOwnership { board_id: String },
    #[route("/forum/:board_id/admin/settings")]
    AdminSettings { board_id: String },
    #[route("/forum/:board_id/members")]
    Members { board_id: String },
    #[route("/forum/:board_id/messages")]
    Messages { board_id: String },
    #[route("/forum/:board_id/search")]
    Search { board_id: String },
    #[route("/forum/:board_id/notifications")]
    Notifications { board_id: String },
    #[route("/forum/:board_id/member/:member_key")]
    Profile {
        board_id: String,
        member_key: String,
    },
    #[route("/:..route")]
    NotFound { route: Vec<String> },
}

/// Preferred reading width for board pages and topic threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadingWidth {
    /// Automatic responsive width: fluid 100% up to 1800px (default).
    Auto,
    /// Compact centered column (max 960px).
    Compact,
    /// Medium centered container (max 1280px).
    Medium,
    /// Wide centered container (max 1536px).
    Wide,
    /// Full viewport width (100%, no max-width cap).
    Full,
    /// User-defined custom width in pixels (clamped to 640..=2400).
    Custom(u16),
}

impl ReadingWidth {
    pub const MIN_CUSTOM_PX: u16 = 640;
    pub const MAX_CUSTOM_PX: u16 = 2400;

    pub const PRESETS: [Self; 5] = [
        Self::Auto,
        Self::Compact,
        Self::Medium,
        Self::Wide,
        Self::Full,
    ];

    pub fn custom(px: u16) -> Self {
        Self::Custom(px.clamp(Self::MIN_CUSTOM_PX, Self::MAX_CUSTOM_PX))
    }

    pub fn parse_custom_px(input: &str) -> Option<u16> {
        let trimmed = input.trim().trim_end_matches("px").trim();
        let px = trimmed.parse::<u16>().ok()?;
        Some(px.clamp(Self::MIN_CUSTOM_PX, Self::MAX_CUSTOM_PX))
    }

    /// CSS value assigned to `--fora-container-max-w`.
    pub fn css_max_width(self) -> String {
        match self {
            Self::Auto => "1800px".to_string(),
            Self::Compact => "960px".to_string(),
            Self::Medium => "1280px".to_string(),
            Self::Wide => "1536px".to_string(),
            Self::Full => "100%".to_string(),
            Self::Custom(px) => format!("{}px", px.clamp(Self::MIN_CUSTOM_PX, Self::MAX_CUSTOM_PX)),
        }
    }

    /// Compact label for buttons/pills.
    pub fn short_label(self) -> String {
        match self {
            Self::Auto => t("Auto"),
            Self::Compact => "960px".to_string(),
            Self::Medium => "1280px".to_string(),
            Self::Wide => "1536px".to_string(),
            Self::Full => "100%".to_string(),
            Self::Custom(px) => format!("{}px", px.clamp(Self::MIN_CUSTOM_PX, Self::MAX_CUSTOM_PX)),
        }
    }

    /// Descriptive label shown inside preset menus.
    pub fn preset_label(self) -> String {
        match self {
            Self::Auto => t("Auto (up to 1800px)"),
            Self::Compact => t("Compact (960px)"),
            Self::Medium => t("Medium (1280px)"),
            Self::Wide => t("Wide (1536px)"),
            Self::Full => t("Full (100%)"),
            Self::Custom(px) => format!("{}px", px.clamp(Self::MIN_CUSTOM_PX, Self::MAX_CUSTOM_PX)),
        }
    }

    /// Responsive container width driven by `--fora-container-max-w`.
    pub fn container_class(self) -> &'static str {
        let _ = self;
        "w-full fora-container mx-auto px-2 sm:px-4 lg:px-6"
    }

    pub fn storage_value(self) -> String {
        match self {
            Self::Auto => "auto".to_string(),
            Self::Compact => "compact".to_string(),
            Self::Medium => "medium".to_string(),
            Self::Wide => "wide".to_string(),
            Self::Full => "100%".to_string(),
            Self::Custom(px) => format!("px:{}", px.clamp(Self::MIN_CUSTOM_PX, Self::MAX_CUSTOM_PX)),
        }
    }

    pub fn from_storage_value(val: &str) -> Self {
        let trimmed = val.trim();
        if let Some(rest) = trimmed.strip_prefix("px:") {
            if let Ok(px) = rest.parse::<u16>() {
                return Self::custom(px);
            }
        }
        match trimmed {
            "compact" => Self::Compact,
            "medium" => Self::Medium,
            "wide" => Self::Wide,
            "100%" | "full-bleed" => Self::Full,
            // Legacy `"full"` was the untouched default before custom widths existed.
            "auto" | "full" | _ => Self::Auto,
        }
    }
}

fn load_reading_width() -> ReadingWidth {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-reading-width").ok().flatten())
        {
            return ReadingWidth::from_storage_value(&val);
        }
    }
    ReadingWidth::Auto
}

fn save_reading_width_to_local_storage(width: ReadingWidth) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item("fora-reading-width", &width.storage_value());
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = width;
    }
}

pub fn set_reading_width(width: ReadingWidth) {
    *READING_WIDTH.write() = width;
    save_reading_width_to_local_storage(width);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_WIDTH);
}

/// Selectable UI theme (Dark Hacker D1–D3 and Light L1–L3). Default: D1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppTheme {
    D1,
    D2,
    D3,
    L1,
    L2,
    L3,
}

impl AppTheme {
    pub const DARK: [Self; 3] = [Self::D1, Self::D2, Self::D3];
    pub const LIGHT: [Self; 3] = [Self::L1, Self::L2, Self::L3];

    pub fn code(self) -> &'static str {
        match self {
            Self::D1 => "d1",
            Self::D2 => "d2",
            Self::D3 => "d3",
            Self::L1 => "l1",
            Self::L2 => "l2",
            Self::L3 => "l3",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::D1 => "D1 · Terminal Emerald",
            Self::D2 => "D2 · Cyber Cyan",
            Self::D3 => "D3 · Amber Phosphor",
            Self::L1 => "L1 · Classic Forum Steel",
            Self::L2 => "L2 · Crisp Hacker Mint",
            Self::L3 => "L3 · Warm Paper",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::D1 => "Emerald",
            Self::D2 => "Cyan",
            Self::D3 => "Amber",
            Self::L1 => "Steel",
            Self::L2 => "Mint",
            Self::L3 => "Paper",
        }
    }

    pub fn is_dark(self) -> bool {
        matches!(self, Self::D1 | Self::D2 | Self::D3)
    }

    pub fn swatches(self) -> (&'static str, &'static str) {
        match self {
            Self::D1 => ("#0e1111", "#3ba37c"),
            Self::D2 => ("#0e1116", "#4aaec4"),
            Self::D3 => ("#12110f", "#d1973c"),
            Self::L1 => ("#ebeff4", "#2b63a8"),
            Self::L2 => ("#eff3f1", "#2e7d63"),
            Self::L3 => ("#f3efe6", "#355b9c"),
        }
    }

    pub fn from_code(code: &str) -> Self {
        match code {
            "d2" => Self::D2,
            "d3" => Self::D3,
            "l1" => Self::L1,
            "l2" => Self::L2,
            "l3" => Self::L3,
            _ => Self::D1,
        }
    }
}

pub fn apply_theme_to_dom(theme: AppTheme) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(root) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.document_element())
        {
            let _ = root.set_attribute("data-theme", theme.code());
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = theme;
    }
}

fn load_app_theme() -> AppTheme {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-theme").ok().flatten())
        {
            return AppTheme::from_code(&val);
        }
    }
    AppTheme::D1
}

fn save_app_theme_to_local_storage(theme: AppTheme) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item("fora-theme", theme.code());
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = theme;
    }
}

pub fn set_app_theme(theme: AppTheme) {
    *APP_THEME.write() = theme;
    apply_theme_to_dom(theme);
    save_app_theme_to_local_storage(theme);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_THEME);
}

fn normalize_page_size(val: usize) -> Option<usize> {
    matches!(val, 10 | 20 | 30 | 50).then_some(val)
}

fn load_page_size(key: &str, default: usize) -> usize {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(key).ok().flatten())
            .and_then(|v| v.parse::<usize>().ok())
            .and_then(normalize_page_size)
        {
            return val;
        }
    }
    let _ = key;
    default
}

fn save_page_size_to_local_storage(key: &str, value: usize) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(key, &value.to_string());
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (key, value);
    }
}

pub fn set_topics_per_page(value: usize) {
    let clamped = normalize_page_size(value).unwrap_or(20);
    *TOPICS_PER_PAGE.write() = clamped;
    save_page_size_to_local_storage("fora-topics-per-page", clamped);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_TOPICS_PER_PAGE);
}

pub fn set_replies_per_page(value: usize) {
    let clamped = normalize_page_size(value).unwrap_or(20);
    *REPLIES_PER_PAGE.write() = clamped;
    save_page_size_to_local_storage("fora-replies-per-page", clamped);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_REPLIES_PER_PAGE);
}

const UI_PREF_DIRTY_THEME: u32 = 1 << 0;
const UI_PREF_DIRTY_WIDTH: u32 = 1 << 1;
const UI_PREF_DIRTY_TOPICS_PER_PAGE: u32 = 1 << 2;
const UI_PREF_DIRTY_REPLIES_PER_PAGE: u32 = 1 << 3;
const UI_PREF_DIRTY_DIRECTORY_ACTIVITY: u32 = 1 << 4;
const UI_PREF_DIRTY_DIRECTORY_BOARD_OVERRIDES: u32 = 1 << 5;
const UI_PREF_DIRTY_DIRECTORY_HIDDEN_BOARDS: u32 = 1 << 6;
const UI_PREF_DIRTY_VISO_SITE_ID: u32 = 1 << 7;
const UI_PREF_DIRTY_BOARD_ALIASES: u32 = 1 << 8;
const UI_PREF_DIRTY_BOARD_SWITCHER: u32 = 1 << 9;
const UI_PREF_DIRTY_LANGUAGE: u32 = 1 << 10;
const UI_PREF_DIRTY_DIRECTORY_FILTERS: u32 = 1 << 11;
const UI_PREF_DIRTY_DISMISSED_NOTICES: u32 = 1 << 12;
const UI_PREF_DIRTY_BACKUP_BANNER_DISMISSED: u32 = 1 << 13;
const UI_PREF_DIRTY_PUBLISHED_SITES: u32 = 1 << 14;
const UI_PREF_DIRTY_LAST_SEEN_WEB_VERSION: u32 = 1 << 15;
const UI_PREF_DIRTY_MOD_OVERLAYS: u32 = 1 << 16;
const UI_PREF_DIRTY_AUTO_LOAD_NSFW_BOARDS: u32 = 1 << 17;
const UI_PREF_DIRTY_AUTO_LOAD_IMAGES_BOARDS: u32 = 1 << 18;
const UI_PREF_DIRTY_AUTO_LOAD_VIDEO_BOARDS: u32 = 1 << 19;
const UI_PREF_DIRTY_GATEWAY_BANNER_DISMISSED: u32 = 1 << 20;
const UI_PREF_DIRTY_SHOW_SECTION_COLORS: u32 = 1 << 21;
const UI_PREF_DIRTY_STARRED_FORUMS: u32 = 1 << 22;
const UI_PREF_DIRTY_REMEMBERED_DEBOOSTED: u32 = 1 << 23;

pub static AUTO_LOAD_VIDEO_MAX_MB_BOARDS: GlobalSignal<std::collections::BTreeMap<String, u16>> =
    Global::new(load_auto_load_video_max_mb_boards);

fn normalize_video_auto_load_mb(mb: u16) -> u16 {
    match mb {
        0 => 0,
        1..=2 => 2,
        3..=5 => 5,
        6..=10 => 10,
        _ => 20,
    }
}

fn load_auto_load_video_max_mb_boards() -> std::collections::BTreeMap<String, u16> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| {
                s.get_item("fora-auto-load-video-mb-boards-v1")
                    .ok()
                    .flatten()
            })
        {
            if let Ok(parsed) = freenet_stdlib::prelude::serde_json::from_str::<
                std::collections::BTreeMap<String, u16>,
            >(&raw)
            {
                return parsed
                    .into_iter()
                    .filter_map(|(k, v)| {
                        let norm = normalize_video_auto_load_mb(v);
                        (norm > 0).then_some((k, norm))
                    })
                    .collect();
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_auto_load_video_max_mb_boards_to_local_storage(
    map: &std::collections::BTreeMap<String, u16>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(map) {
                let _ = storage.set_item("fora-auto-load-video-mb-boards-v1", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = map;
    }
}

/// Per-forum video auto-load size ceiling in MiB (`0` = Off / click-to-load).
pub fn auto_load_video_max_mb_for_board(owner: KeySetId) -> u16 {
    AUTO_LOAD_VIDEO_MAX_MB_BOARDS
        .read()
        .get(&owner.to_base58())
        .copied()
        .unwrap_or(0)
}

pub fn set_auto_load_video_max_mb_for_board(owner: KeySetId, max_mb: u16) {
    let key = owner.to_base58();
    let norm = normalize_video_auto_load_mb(max_mb);
    let updated = {
        let mut map = AUTO_LOAD_VIDEO_MAX_MB_BOARDS.write();
        if norm == 0 {
            map.remove(&key);
        } else {
            map.insert(key, norm);
        }
        map.clone()
    };
    save_auto_load_video_max_mb_boards_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_AUTO_LOAD_VIDEO_BOARDS);
}

pub static AUTO_LOAD_IMAGES_BOARDS: GlobalSignal<std::collections::BTreeSet<String>> =
    Global::new(load_auto_load_images_boards);

fn load_auto_load_images_boards() -> std::collections::BTreeSet<String> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-auto-load-images-boards-v1").ok().flatten())
        {
            if let Ok(parsed) =
                freenet_stdlib::prelude::serde_json::from_str::<std::collections::BTreeSet<String>>(
                    &raw,
                )
            {
                return parsed;
            }
        }
    }
    std::collections::BTreeSet::new()
}

fn save_auto_load_images_boards_to_local_storage(set: &std::collections::BTreeSet<String>) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(set) {
                let _ = storage.set_item("fora-auto-load-images-boards-v1", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = set;
    }
}

/// Whether this device opts in to auto-loading all normal images across every
/// topic in `owner` without clicking (defaults to `false` for every forum).
pub fn auto_load_images_enabled_for_board(owner: KeySetId) -> bool {
    AUTO_LOAD_IMAGES_BOARDS
        .read()
        .contains(&owner.to_base58())
}

pub fn set_auto_load_images_for_board(owner: KeySetId, enabled: bool) {
    let key = owner.to_base58();
    let updated = {
        let mut set = AUTO_LOAD_IMAGES_BOARDS.write();
        if enabled {
            set.insert(key);
        } else {
            set.remove(&key);
        }
        set.clone()
    };
    save_auto_load_images_boards_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_AUTO_LOAD_IMAGES_BOARDS);
}

pub static AUTO_LOAD_NSFW_BOARDS: GlobalSignal<std::collections::BTreeSet<String>> =
    Global::new(load_auto_load_nsfw_boards);

fn load_auto_load_nsfw_boards() -> std::collections::BTreeSet<String> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-auto-load-nsfw-boards-v1").ok().flatten())
        {
            if let Ok(parsed) =
                freenet_stdlib::prelude::serde_json::from_str::<std::collections::BTreeSet<String>>(
                    &raw,
                )
            {
                return parsed;
            }
        }
    }
    std::collections::BTreeSet::new()
}

fn save_auto_load_nsfw_boards_to_local_storage(set: &std::collections::BTreeSet<String>) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(set) {
                let _ = storage.set_item("fora-auto-load-nsfw-boards-v1", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = set;
    }
}

/// Whether this device opts in to auto-loading NSFW images in `owner` when image
/// auto-load is enabled (defaults to `false` for every forum).
pub fn auto_load_nsfw_enabled_for_board(owner: KeySetId) -> bool {
    AUTO_LOAD_NSFW_BOARDS
        .read()
        .contains(&owner.to_base58())
}

pub fn set_auto_load_nsfw_for_board(owner: KeySetId, enabled: bool) {
    let key = owner.to_base58();
    let updated = {
        let mut set = AUTO_LOAD_NSFW_BOARDS.write();
        if enabled {
            set.insert(key);
        } else {
            set.remove(&key);
        }
        set.clone()
    };
    save_auto_load_nsfw_boards_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_AUTO_LOAD_NSFW_BOARDS);
}

fn default_overlay_quorum() -> u8 {
    1
}

/// Per-forum device-local preferences for Community Soft Moderation Overlays
/// (subscribed solo moderators / teams, quorum, and whether to hide collapsed notices).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BoardModOverlayPrefsV1 {
    #[serde(default)]
    pub subscribed_founders: Vec<String>,
    #[serde(default = "default_overlay_quorum")]
    pub quorum: u8,
    #[serde(default)]
    pub hide_stubs: bool,
}

impl Default for BoardModOverlayPrefsV1 {
    fn default() -> Self {
        Self {
            subscribed_founders: Vec::new(),
            quorum: 1,
            hide_stubs: false,
        }
    }
}

pub static MOD_OVERLAY_PREFS: GlobalSignal<
    std::collections::BTreeMap<String, BoardModOverlayPrefsV1>,
> = Global::new(load_mod_overlay_prefs);

fn load_mod_overlay_prefs() -> std::collections::BTreeMap<String, BoardModOverlayPrefsV1> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-mod-overlay-prefs-v1").ok().flatten())
        {
            if let Ok(map) = freenet_stdlib::prelude::serde_json::from_str::<
                std::collections::BTreeMap<String, BoardModOverlayPrefsV1>,
            >(&raw)
            {
                return map;
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_mod_overlay_prefs_to_local_storage(
    prefs: &std::collections::BTreeMap<String, BoardModOverlayPrefsV1>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(prefs) {
                let _ = storage.set_item("fora-mod-overlay-prefs-v1", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = prefs;
    }
}

fn update_board_overlay_prefs(board_id_b58: &str, f: impl FnOnce(&mut BoardModOverlayPrefsV1)) {
    let updated = {
        let mut map = MOD_OVERLAY_PREFS.write();
        let entry = map.entry(board_id_b58.to_string()).or_default();
        f(entry);
        entry.quorum = entry.quorum.clamp(1, 5);
        map.clone()
    };
    save_mod_overlay_prefs_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_MOD_OVERLAYS);
}

pub fn toggle_subscribe_mod_overlay(board_id_b58: &str, founder_id_b58: String) -> bool {
    let mut now_subscribed = false;
    update_board_overlay_prefs(board_id_b58, |entry| {
        if let Some(pos) = entry
            .subscribed_founders
            .iter()
            .position(|x| x == &founder_id_b58)
        {
            entry.subscribed_founders.remove(pos);
            now_subscribed = false;
        } else {
            entry.subscribed_founders.push(founder_id_b58);
            now_subscribed = true;
        }
    });
    now_subscribed
}

pub fn subscribe_mod_overlay(board_id_b58: &str, founder_id_b58: String) {
    update_board_overlay_prefs(board_id_b58, |entry| {
        if !entry.subscribed_founders.contains(&founder_id_b58) {
            entry.subscribed_founders.push(founder_id_b58);
        }
    });
}

pub fn set_mod_overlay_quorum(board_id_b58: &str, quorum: u8) {
    update_board_overlay_prefs(board_id_b58, |entry| {
        entry.quorum = quorum.clamp(1, 5);
    });
}

pub fn set_mod_overlay_hide_stubs(board_id_b58: &str, hide_stubs: bool) {
    update_board_overlay_prefs(board_id_b58, |entry| {
        entry.hide_stubs = hide_stubs;
    });
}

fn default_max_per_ghostkey() -> u32 {
    3
}
fn default_min_listing_pow() -> u8 {
    fora_directory_core::LISTING_POW_BITS as u8
}
fn default_min_ping_pow() -> u8 {
    fora_directory_core::PING_POW_BITS as u8
}
fn default_pow_signal_filter_on() -> bool {
    true
}

/// Device-local Explore directory filter, ranking, and outgoing ping preferences.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DirectoryFilterPrefsV1 {
    /// Hide forums whose latest activity is older than 30 days (default: false).
    #[serde(default)]
    pub hide_inactive_30d: bool,
    /// Move forums confirmed as `Deboosted` by community PoW Signal into a collapsed section (default: true).
    #[serde(default = "default_pow_signal_filter_on")]
    pub pow_signal_filter: bool,
    /// PoW Signal engine (`Blake3` default; `Argon2id` dormant memory-hard fallback).
    #[serde(default)]
    pub pow_signal_engine: crate::components::app::pow_signal_contract::PowSignalEngine,
    /// Weight Explore ranking by PoW difficulty and GhostKey USD value (default: false).
    #[serde(default)]
    pub weighted_ranking: bool,
    /// Max forums shown per GhostKey fingerprint (default: 3; 0 = unlimited).
    #[serde(default = "default_max_per_ghostkey")]
    pub max_per_ghostkey: u32,
    /// Minimum PoW bits for forum listings (default: 18).
    #[serde(default = "default_min_listing_pow")]
    pub min_listing_pow_bits: u8,
    /// Minimum GhostKey USD value for forum listings (0 = any).
    #[serde(default)]
    pub min_listing_ghostkey_usd: u32,
    /// Require a verified GhostKey on forum listings (hides PoW-only listings).
    #[serde(default)]
    pub listing_require_ghostkey: bool,
    /// Minimum PoW bits for activity pings counted in 7d/30d scores (default: 16).
    #[serde(default = "default_min_ping_pow")]
    pub min_ping_pow_bits: u8,
    /// Minimum GhostKey USD value for activity pings (0 = any).
    #[serde(default)]
    pub min_ping_ghostkey_usd: u32,
    /// Count only activity pings carrying a verified GhostKey.
    #[serde(default)]
    pub ping_require_ghostkey: bool,
    /// Minimum matching activity pings in the last 30 days required to display
    /// a forum (0 = show all including newly listed forums with 0 pings).
    #[serde(default)]
    pub min_matching_pings_30d: u32,
    /// PoW difficulty used when sending this user's own daily activity pings (default: 16).
    #[serde(default = "default_min_ping_pow")]
    pub send_ping_pow_bits: u8,
    /// Legacy global opt-in flag (kept for deserialization compatibility; GhostKey
    /// ping opt-in is now configured per identity and per forum).
    #[serde(default)]
    pub send_ping_attach_ghostkey: bool,
    /// Optional per-forum override for outgoing ping PoW difficulty (base58 board ID -> bits).
    #[serde(default)]
    pub board_ping_pow_overrides: std::collections::BTreeMap<String, u8>,
    /// Optional per-forum override for attaching the posting identity's linked GhostKey
    /// to outgoing activity pings (base58 board ID -> bool).
    #[serde(default)]
    pub board_ping_ghostkey_overrides: std::collections::BTreeMap<String, bool>,
}

impl Default for DirectoryFilterPrefsV1 {
    fn default() -> Self {
        Self {
            hide_inactive_30d: false,
            pow_signal_filter: true,
            pow_signal_engine: crate::components::app::pow_signal_contract::PowSignalEngine::Blake3,
            weighted_ranking: false,
            max_per_ghostkey: default_max_per_ghostkey(),
            min_listing_pow_bits: default_min_listing_pow(),
            min_listing_ghostkey_usd: 0,
            listing_require_ghostkey: false,
            min_ping_pow_bits: default_min_ping_pow(),
            min_ping_ghostkey_usd: 0,
            ping_require_ghostkey: false,
            min_matching_pings_30d: 0,
            send_ping_pow_bits: default_min_ping_pow(),
            send_ping_attach_ghostkey: false,
            board_ping_pow_overrides: std::collections::BTreeMap::new(),
            board_ping_ghostkey_overrides: std::collections::BTreeMap::new(),
        }
    }
}

impl DirectoryFilterPrefsV1 {
    /// True if any Explore viewing/ranking filter differs from its default.
    pub fn has_non_default_view_filters(&self) -> bool {
        let def = Self::default();
        self.hide_inactive_30d != def.hide_inactive_30d
            || self.pow_signal_filter != def.pow_signal_filter
            || self.pow_signal_engine != def.pow_signal_engine
            || self.weighted_ranking != def.weighted_ranking
            || self.max_per_ghostkey != def.max_per_ghostkey
            || self.min_listing_pow_bits != def.min_listing_pow_bits
            || self.min_listing_ghostkey_usd != def.min_listing_ghostkey_usd
            || self.listing_require_ghostkey != def.listing_require_ghostkey
            || self.min_ping_pow_bits != def.min_ping_pow_bits
            || self.min_ping_ghostkey_usd != def.min_ping_ghostkey_usd
            || self.ping_require_ghostkey != def.ping_require_ghostkey
            || self.min_matching_pings_30d != def.min_matching_pings_30d
    }

    /// Reset only Explore viewing/ranking filters while preserving outgoing ping preferences.
    pub fn reset_view_filters(&mut self) {
        let send_pow = self.send_ping_pow_bits;
        let send_gk = self.send_ping_attach_ghostkey;
        let board_pow = std::mem::take(&mut self.board_ping_pow_overrides);
        let board_gk = std::mem::take(&mut self.board_ping_ghostkey_overrides);
        *self = Self::default();
        self.send_ping_pow_bits = send_pow;
        self.send_ping_attach_ghostkey = send_gk;
        self.board_ping_pow_overrides = board_pow;
        self.board_ping_ghostkey_overrides = board_gk;
    }

    pub fn normalized(mut self) -> Self {
        self.min_listing_pow_bits = self.min_listing_pow_bits.clamp(
            fora_directory_core::LISTING_POW_BITS as u8,
            fora_directory_core::MAX_LISTING_POW_BITS as u8,
        );
        self.min_ping_pow_bits = self.min_ping_pow_bits.clamp(
            fora_directory_core::PING_POW_BITS as u8,
            fora_directory_core::MAX_PING_POW_BITS as u8,
        );
        self.send_ping_pow_bits = self
            .send_ping_pow_bits
            .clamp(fora_directory_core::PING_POW_BITS as u8, 22);
        for bits in self.board_ping_pow_overrides.values_mut() {
            *bits = (*bits).clamp(fora_directory_core::PING_POW_BITS as u8, 22);
        }
        self
    }
}

fn load_directory_filter_prefs() -> DirectoryFilterPrefsV1 {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-directory-filters").ok().flatten())
        {
            if let Ok(mut parsed) =
                freenet_stdlib::prelude::serde_json::from_str::<DirectoryFilterPrefsV1>(&raw)
            {
                // `pow_signal_filter` is session-only (always starts enabled on reload).
                parsed.pow_signal_filter = true;
                return parsed.normalized();
            }
        }
    }
    DirectoryFilterPrefsV1::default()
}

fn save_directory_filter_prefs_to_local_storage(prefs: &DirectoryFilterPrefsV1) {
    #[cfg(target_arch = "wasm32")]
    {
        let mut to_save = prefs.clone();
        to_save.pow_signal_filter = true;
        if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(&to_save) {
            if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten())
            {
                let _ = storage.set_item("fora-directory-filters", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = prefs;
    }
}

pub fn set_directory_filter_prefs(prefs: DirectoryFilterPrefsV1) {
    let normalized = prefs.normalized();
    *DIRECTORY_FILTER_PREFS.write() = normalized.clone();
    save_directory_filter_prefs_to_local_storage(&normalized);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_DIRECTORY_FILTERS);
}

pub fn board_ping_pow_override(board_owner: &KeySetId) -> Option<u8> {
    let id = bs58::encode(board_owner.as_bytes()).into_string();
    DIRECTORY_FILTER_PREFS
        .read()
        .board_ping_pow_overrides
        .get(&id)
        .copied()
}

pub fn set_board_ping_pow_override(board_owner: KeySetId, bits: Option<u8>) {
    let id = bs58::encode(board_owner.as_bytes()).into_string();
    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
    match bits {
        Some(v) => {
            next.board_ping_pow_overrides.insert(id, v);
        }
        None => {
            next.board_ping_pow_overrides.remove(&id);
        }
    }
    set_directory_filter_prefs(next);
}

pub fn board_ping_ghostkey_override(board_owner: &KeySetId) -> Option<bool> {
    let id = bs58::encode(board_owner.as_bytes()).into_string();
    DIRECTORY_FILTER_PREFS
        .read()
        .board_ping_ghostkey_overrides
        .get(&id)
        .copied()
}

pub fn set_board_ping_ghostkey_override(board_owner: KeySetId, attach: Option<bool>) {
    let id = bs58::encode(board_owner.as_bytes()).into_string();
    let mut next = DIRECTORY_FILTER_PREFS.peek().clone();
    match attach {
        Some(v) => {
            next.board_ping_ghostkey_overrides.insert(id, v);
        }
        None => {
            next.board_ping_ghostkey_overrides.remove(&id);
        }
    }
    set_directory_filter_prefs(next);
}

/// Desktop board-switcher presentation mode (mobile always uses the compact top dropdown).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BoardSwitcherLayout {
    #[default]
    Dropdown,
    Sidebar,
}

impl BoardSwitcherLayout {
    pub fn storage_value(self) -> &'static str {
        match self {
            Self::Dropdown => "dropdown",
            Self::Sidebar => "sidebar",
        }
    }

    pub fn from_storage_value(val: &str) -> Self {
        match val {
            "sidebar" => Self::Sidebar,
            _ => Self::Dropdown,
        }
    }
}

fn load_board_switcher_layout() -> BoardSwitcherLayout {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-board-switcher-layout").ok().flatten())
        {
            return BoardSwitcherLayout::from_storage_value(&val);
        }
    }
    BoardSwitcherLayout::Dropdown
}

fn save_board_switcher_layout_to_local_storage(layout: BoardSwitcherLayout) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item("fora-board-switcher-layout", layout.storage_value());
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = layout;
    }
}

pub fn set_board_switcher_layout(layout: BoardSwitcherLayout) {
    *BOARD_SWITCHER_LAYOUT.write() = layout;
    save_board_switcher_layout_to_local_storage(layout);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_BOARD_SWITCHER);
}

fn load_board_aliases() -> std::collections::BTreeMap<String, String> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-board-aliases").ok().flatten())
        {
            if let Ok(map) = freenet_stdlib::prelude::serde_json::from_str::<
                std::collections::BTreeMap<String, String>,
            >(&raw)
            {
                return map;
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_board_aliases_to_local_storage(aliases: &std::collections::BTreeMap<String, String>) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(aliases) {
                let _ = storage.set_item("fora-board-aliases", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = aliases;
    }
}

/// Set or clear (when empty) a device-local custom alias for `board_owner`.
pub fn set_board_alias(board_owner: KeySetId, alias: String) {
    let key = board_owner.to_base58();
    let trimmed: String = alias.trim().chars().take(60).collect();
    let mut map = BOARD_ALIASES.write();
    if trimmed.is_empty() {
        map.remove(&key);
    } else {
        map.insert(key, trimmed);
    }
    let snapshot = map.clone();
    drop(map);
    save_board_aliases_to_local_storage(&snapshot);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_BOARD_ALIASES);
}

fn load_share_directory_activity() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Ok(Some(val)) = storage.get_item("fora-share-directory-activity") {
                    return val != "0" && val != "false";
                }
            }
        }
    }
    true
}

fn save_share_directory_activity_to_local_storage(enabled: bool) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                let _ = storage.set_item(
                    "fora-share-directory-activity",
                    if enabled { "1" } else { "0" },
                );
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = enabled;
    }
}

fn load_directory_activity_board_overrides() -> std::collections::BTreeMap<String, bool> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Ok(Some(raw)) = storage.get_item("fora-directory-activity-overrides") {
                    if let Ok(map) = freenet_stdlib::prelude::serde_json::from_str::<
                        std::collections::BTreeMap<String, bool>,
                    >(&raw)
                    {
                        return map;
                    }
                }
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_directory_activity_board_overrides_to_local_storage(
    overrides: &std::collections::BTreeMap<String, bool>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(overrides) {
                    let _ = storage.set_item("fora-directory-activity-overrides", &json);
                }
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = overrides;
    }
}

pub fn set_share_directory_activity(enabled: bool) {
    *SHARE_DIRECTORY_ACTIVITY.write() = enabled;
    save_share_directory_activity_to_local_storage(enabled);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_DIRECTORY_ACTIVITY);
}

fn load_show_section_colors() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Ok(Some(val)) = storage.get_item("fora-show-section-colors") {
                    return val != "0" && val != "false";
                }
            }
        }
    }
    true
}

fn save_show_section_colors_to_local_storage(enabled: bool) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                let _ = storage.set_item(
                    "fora-show-section-colors",
                    if enabled { "1" } else { "0" },
                );
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = enabled;
    }
}

pub fn set_show_section_colors(enabled: bool) {
    *SHOW_SECTION_COLORS.write() = enabled;
    save_show_section_colors_to_local_storage(enabled);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_SHOW_SECTION_COLORS);
}

pub fn share_directory_activity_override(owner: &KeySetId) -> Option<bool> {
    let key = owner.to_base58();
    DIRECTORY_ACTIVITY_BOARD_OVERRIDES.read().get(&key).copied()
}

pub fn share_directory_activity_for_board(owner: &KeySetId) -> bool {
    let key = owner.to_base58();
    if let Some(&override_val) = DIRECTORY_ACTIVITY_BOARD_OVERRIDES.read().get(&key) {
        override_val
    } else {
        *SHARE_DIRECTORY_ACTIVITY.read()
    }
}

#[cfg(not(feature = "no-sync"))]
pub fn share_directory_activity_for_board_peek(owner: &KeySetId) -> bool {
    let key = owner.to_base58();
    if let Some(&override_val) = DIRECTORY_ACTIVITY_BOARD_OVERRIDES.peek().get(&key) {
        override_val
    } else {
        *SHARE_DIRECTORY_ACTIVITY.peek()
    }
}

pub fn set_share_directory_activity_for_board(owner: KeySetId, enabled: bool) {
    let key = owner.to_base58();
    let updated = {
        let mut map = DIRECTORY_ACTIVITY_BOARD_OVERRIDES.write();
        map.insert(key, enabled);
        map.clone()
    };
    save_directory_activity_board_overrides_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_DIRECTORY_BOARD_OVERRIDES);
}

pub fn clear_share_directory_activity_override(owner: KeySetId) {
    let key = owner.to_base58();
    let updated = {
        let mut map = DIRECTORY_ACTIVITY_BOARD_OVERRIDES.write();
        map.remove(&key);
        map.clone()
    };
    save_directory_activity_board_overrides_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_DIRECTORY_BOARD_OVERRIDES);
}

fn load_directory_hidden_boards() -> std::collections::BTreeMap<String, String> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Ok(Some(raw)) = storage.get_item("fora-directory-hidden-boards") {
                    if let Ok(map) = freenet_stdlib::prelude::serde_json::from_str::<
                        std::collections::BTreeMap<String, String>,
                    >(&raw)
                    {
                        return map;
                    }
                }
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_directory_hidden_boards_to_local_storage(
    hidden: &std::collections::BTreeMap<String, String>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(hidden) {
                    let _ = storage.set_item("fora-directory-hidden-boards", &json);
                }
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = hidden;
    }
}

pub fn hide_directory_board(board_id_b58: String, label: String) {
    let updated = {
        let mut map = DIRECTORY_HIDDEN_BOARDS.write();
        map.insert(board_id_b58, label);
        map.clone()
    };
    save_directory_hidden_boards_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_DIRECTORY_HIDDEN_BOARDS);
}

pub fn unhide_directory_board(board_id_b58: &str) {
    let updated = {
        let mut map = DIRECTORY_HIDDEN_BOARDS.write();
        map.remove(board_id_b58);
        map.clone()
    };
    save_directory_hidden_boards_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_DIRECTORY_HIDDEN_BOARDS);
}

fn load_starred_forums() -> std::collections::BTreeMap<String, String> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-starred-forums-v1").ok().flatten())
        {
            if let Ok(map) = freenet_stdlib::prelude::serde_json::from_str::<
                std::collections::BTreeMap<String, String>,
            >(&raw)
            {
                return map;
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_starred_forums_to_local_storage(starred: &std::collections::BTreeMap<String, String>) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Ok(raw) = freenet_stdlib::prelude::serde_json::to_string(starred) {
            if let Some(storage) =
                web_sys::window().and_then(|w| w.local_storage().ok().flatten())
            {
                let _ = storage.set_item("fora-starred-forums-v1", &raw);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = starred;
    }
}

/// Toggle a public forum in the user's device-local Saved / Starred Forums list
/// (purely local metadata — zero background Freenet subscriptions until opened).
/// Returns `true` if the forum is now starred, `false` if removed.
pub fn toggle_starred_forum(board_id_b58: String, label: String) -> bool {
    let clean_label = label.trim().to_string();
    let (now_starred, updated) = {
        let mut map = STARRED_FORUMS.write();
        let now_starred = if map.contains_key(&board_id_b58) {
            map.remove(&board_id_b58);
            false
        } else {
            let stored = if clean_label.is_empty() {
                board_id_b58.chars().take(10).collect()
            } else {
                clean_label
            };
            map.insert(board_id_b58, stored);
            true
        };
        (now_starred, map.clone())
    };
    save_starred_forums_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_STARRED_FORUMS);
    now_starred
}

pub fn remove_starred_forum(board_id_b58: &str) {
    let (removed, updated) = {
        let mut map = STARRED_FORUMS.write();
        let removed = map.remove(board_id_b58).is_some();
        (removed, map.clone())
    };
    if removed {
        save_starred_forums_to_local_storage(&updated);
        mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_STARRED_FORUMS);
    }
}

/// Extract and validate a canonical base58 forum owner key from either a raw
/// base58 forum ID or a URL/hash containing `/forum/<id>`, `/board/<id>`, or `/view/<id>`.
pub fn parse_board_id_for_blacklist(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a forum ID.".to_string());
    }
    let candidate = if let Some(idx) = trimmed.find("/forum/") {
        &trimmed[idx + "/forum/".len()..]
    } else if let Some(idx) = trimmed.find("/board/") {
        &trimmed[idx + "/board/".len()..]
    } else if let Some(idx) = trimmed.find("/view/") {
        &trimmed[idx + "/view/".len()..]
    } else {
        trimmed
    };
    let candidate = candidate
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let bytes = bs58::decode(candidate)
        .into_vec()
        .map_err(|_| "Invalid forum ID (not valid base58).".to_string())?;
    let raw_key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Invalid forum ID (expected 32-byte forum key).".to_string())?;
    Ok(KeySetId::from_bytes(raw_key).to_base58())
}

static UI_PREFS_LOADED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(cfg!(feature = "no-sync"));
pub static UI_PREFS_LOADED_SIGNAL: GlobalSignal<bool> =
    Global::new(|| cfg!(feature = "no-sync"));
static UI_PREFS_DIRTY_MASK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
pub static LAST_SEEN_WEB_VERSION: GlobalSignal<Option<u64>> =
    Global::new(load_last_seen_web_version);

/// Update the device-local set of remembered `Deboosted` PoW targets and persist
/// to `chat_delegate` (`ui_prefs_v1`). Bounded deterministically to `MAX_REMEMBERED_DEBOOSTED`.
pub fn update_remembered_deboosted_target(key: String, should_remember: bool) {
    let mut updated = crate::components::app::pow_signal_contract::REMEMBERED_DEBOOSTED_TARGETS
        .peek()
        .clone();
    let changed = if should_remember {
        if updated.contains(&key) {
            false
        } else {
            while updated.len() >= crate::components::app::pow_signal_contract::MAX_REMEMBERED_DEBOOSTED {
                if let Some(first) = updated.iter().next().cloned() {
                    updated.remove(&first);
                } else {
                    break;
                }
            }
            updated.insert(key)
        }
    } else {
        updated.remove(&key)
    };
    if changed {
        *crate::components::app::pow_signal_contract::REMEMBERED_DEBOOSTED_TARGETS.write() =
            updated;
        mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_REMEMBERED_DEBOOSTED);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PersistedUiPrefs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reading_width: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    topics_per_page: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replies_per_page: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    share_directory_activity: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directory_activity_board_overrides: Option<std::collections::BTreeMap<String, bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directory_hidden_boards: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    viso_site_contract_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    board_aliases: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    board_switcher_layout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    directory_filters: Option<DirectoryFilterPrefsV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dismissed_board_notices: Option<std::collections::BTreeMap<String, u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_banner_dismissed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gateway_banner_dismissed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    published_sites: Option<
        std::collections::BTreeMap<String, crate::util::site_mirror::PublishedSiteRecord>,
    >,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_seen_web_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mod_overlay_prefs: Option<std::collections::BTreeMap<String, BoardModOverlayPrefsV1>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_load_nsfw_boards: Option<std::collections::BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_load_images_boards: Option<std::collections::BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_load_video_max_mb_boards: Option<std::collections::BTreeMap<String, u16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    show_section_colors: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    starred_forums: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remembered_deboosted_targets: Option<std::collections::BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UiPrefsSnapshot {
    theme: AppTheme,
    reading_width: ReadingWidth,
    topics_per_page: usize,
    replies_per_page: usize,
    share_directory_activity: bool,
    directory_activity_board_overrides: std::collections::BTreeMap<String, bool>,
    directory_hidden_boards: std::collections::BTreeMap<String, String>,
    viso_site_contract_id: String,
    board_aliases: std::collections::BTreeMap<String, String>,
    board_switcher_layout: BoardSwitcherLayout,
    language: crate::i18n::LanguagePref,
    directory_filters: DirectoryFilterPrefsV1,
    dismissed_board_notices: std::collections::BTreeMap<String, u64>,
    backup_banner_dismissed: bool,
    gateway_banner_dismissed: bool,
    published_sites:
        std::collections::BTreeMap<String, crate::util::site_mirror::PublishedSiteRecord>,
    last_seen_web_version: Option<u64>,
    mod_overlay_prefs: std::collections::BTreeMap<String, BoardModOverlayPrefsV1>,
    auto_load_nsfw_boards: std::collections::BTreeSet<String>,
    auto_load_images_boards: std::collections::BTreeSet<String>,
    auto_load_video_max_mb_boards: std::collections::BTreeMap<String, u16>,
    show_section_colors: bool,
    starred_forums: std::collections::BTreeMap<String, String>,
    remembered_deboosted_targets: std::collections::BTreeSet<String>,
}

impl UiPrefsSnapshot {
    #[cfg_attr(feature = "no-sync", allow(dead_code))]
    fn is_all_default(&self) -> bool {
        self.theme == AppTheme::D1
            && self.reading_width == ReadingWidth::Auto
            && self.topics_per_page == 20
            && self.replies_per_page == 20
            && self.share_directory_activity
            && self.directory_activity_board_overrides.is_empty()
            && self.directory_hidden_boards.is_empty()
            && self.viso_site_contract_id == crate::util::viso::DEFAULT_VISO_SITE_CONTRACT_ID
            && self.board_aliases.is_empty()
            && self.board_switcher_layout == BoardSwitcherLayout::Dropdown
            && self.language == crate::i18n::LanguagePref::Auto
            && self.directory_filters == DirectoryFilterPrefsV1::default()
            && self.dismissed_board_notices.is_empty()
            && !self.backup_banner_dismissed
            && !self.gateway_banner_dismissed
            && self.published_sites.is_empty()
            && self.last_seen_web_version.is_none()
            && self.mod_overlay_prefs.is_empty()
            && self.auto_load_nsfw_boards.is_empty()
            && self.auto_load_images_boards.is_empty()
            && self.auto_load_video_max_mb_boards.is_empty()
            && self.show_section_colors
            && self.starred_forums.is_empty()
            && self.remembered_deboosted_targets.is_empty()
    }

    fn to_persisted(&self) -> PersistedUiPrefs {
        PersistedUiPrefs {
            theme: Some(self.theme.code().to_string()),
            reading_width: Some(self.reading_width.storage_value()),
            topics_per_page: Some(self.topics_per_page),
            replies_per_page: Some(self.replies_per_page),
            share_directory_activity: Some(self.share_directory_activity),
            directory_activity_board_overrides: Some(
                self.directory_activity_board_overrides.clone(),
            ),
            directory_hidden_boards: Some(self.directory_hidden_boards.clone()),
            viso_site_contract_id: Some(self.viso_site_contract_id.clone()),
            board_aliases: Some(self.board_aliases.clone()),
            board_switcher_layout: Some(self.board_switcher_layout.storage_value().to_string()),
            language: Some(self.language.storage_value().to_string()),
            directory_filters: Some({
                let mut df = self.directory_filters.clone();
                // Keep PoW filter session-only so an earlier toggle never sticks off across reloads.
                df.pow_signal_filter = true;
                df
            }),
            dismissed_board_notices: if self.dismissed_board_notices.is_empty() {
                None
            } else {
                Some(self.dismissed_board_notices.clone())
            },
            backup_banner_dismissed: if self.backup_banner_dismissed {
                Some(true)
            } else {
                None
            },
            gateway_banner_dismissed: if self.gateway_banner_dismissed {
                Some(true)
            } else {
                None
            },
            published_sites: if self.published_sites.is_empty() {
                None
            } else {
                Some(self.published_sites.clone())
            },
            last_seen_web_version: self.last_seen_web_version,
            mod_overlay_prefs: if self.mod_overlay_prefs.is_empty() {
                None
            } else {
                Some(self.mod_overlay_prefs.clone())
            },
            auto_load_nsfw_boards: if self.auto_load_nsfw_boards.is_empty() {
                None
            } else {
                Some(self.auto_load_nsfw_boards.clone())
            },
            auto_load_images_boards: if self.auto_load_images_boards.is_empty() {
                None
            } else {
                Some(self.auto_load_images_boards.clone())
            },
            auto_load_video_max_mb_boards: if self.auto_load_video_max_mb_boards.is_empty() {
                None
            } else {
                Some(self.auto_load_video_max_mb_boards.clone())
            },
            show_section_colors: if self.show_section_colors {
                None
            } else {
                Some(false)
            },
            starred_forums: if self.starred_forums.is_empty() {
                None
            } else {
                Some(self.starred_forums.clone())
            },
            remembered_deboosted_targets: if self.remembered_deboosted_targets.is_empty() {
                None
            } else {
                Some(self.remembered_deboosted_targets.clone())
            },
        }
    }
}

#[cfg_attr(feature = "no-sync", allow(dead_code))]
fn merge_ui_prefs(
    current: UiPrefsSnapshot,
    loaded: Option<PersistedUiPrefs>,
    dirty_mask: u32,
) -> (UiPrefsSnapshot, bool) {
    let mut merged = current;
    let has_loaded = loaded.is_some();
    if let Some(prefs) = loaded {
        if dirty_mask & UI_PREF_DIRTY_THEME == 0 {
            if let Some(code) = prefs.theme.as_deref() {
                merged.theme = AppTheme::from_code(code);
            }
        }
        if dirty_mask & UI_PREF_DIRTY_WIDTH == 0 {
            if let Some(width) = prefs.reading_width.as_deref() {
                merged.reading_width = ReadingWidth::from_storage_value(width);
            }
        }
        if dirty_mask & UI_PREF_DIRTY_TOPICS_PER_PAGE == 0 {
            if let Some(val) = prefs.topics_per_page.and_then(normalize_page_size) {
                merged.topics_per_page = val;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_REPLIES_PER_PAGE == 0 {
            if let Some(val) = prefs.replies_per_page.and_then(normalize_page_size) {
                merged.replies_per_page = val;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_DIRECTORY_ACTIVITY == 0 {
            if let Some(val) = prefs.share_directory_activity {
                merged.share_directory_activity = val;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_DIRECTORY_BOARD_OVERRIDES == 0 {
            if let Some(overrides) = prefs.directory_activity_board_overrides {
                merged.directory_activity_board_overrides = overrides;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_DIRECTORY_HIDDEN_BOARDS == 0 {
            if let Some(hidden) = prefs.directory_hidden_boards {
                merged.directory_hidden_boards = hidden;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_VISO_SITE_ID == 0 {
            if let Some(id) = prefs.viso_site_contract_id {
                let trimmed = id.trim();
                if is_valid_viso_site_contract_id(trimmed) {
                    merged.viso_site_contract_id = trimmed.to_string();
                }
            }
        }
        if dirty_mask & UI_PREF_DIRTY_BOARD_ALIASES == 0 {
            if let Some(aliases) = prefs.board_aliases {
                merged.board_aliases = aliases;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_BOARD_SWITCHER == 0 {
            if let Some(layout) = prefs.board_switcher_layout.as_deref() {
                merged.board_switcher_layout = BoardSwitcherLayout::from_storage_value(layout);
            }
        }
        if dirty_mask & UI_PREF_DIRTY_LANGUAGE == 0 {
            if let Some(lang) = prefs.language.as_deref() {
                merged.language = crate::i18n::LanguagePref::from_storage_value(lang);
            }
        }
        if dirty_mask & UI_PREF_DIRTY_DIRECTORY_FILTERS == 0 {
            if let Some(filters) = prefs.directory_filters {
                let session_pow_filter = merged.directory_filters.pow_signal_filter;
                merged.directory_filters = filters.normalized();
                // Preserve the active session's PoW filter state; never let an old persisted
                // `false` silently turn off the community PoW filter after delegate hydration.
                merged.directory_filters.pow_signal_filter = session_pow_filter;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_DISMISSED_NOTICES == 0 {
            if let Some(dismissed) = prefs.dismissed_board_notices {
                merged.dismissed_board_notices = dismissed;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_BACKUP_BANNER_DISMISSED == 0 {
            if let Some(dismissed) = prefs.backup_banner_dismissed {
                merged.backup_banner_dismissed = dismissed;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_GATEWAY_BANNER_DISMISSED == 0 {
            if let Some(dismissed) = prefs.gateway_banner_dismissed {
                merged.gateway_banner_dismissed = dismissed;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_PUBLISHED_SITES == 0 {
            if let Some(sites) = prefs.published_sites {
                merged.published_sites = sites;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_LAST_SEEN_WEB_VERSION == 0 {
            if let Some(ver) = prefs.last_seen_web_version {
                merged.last_seen_web_version = Some(
                    merged
                        .last_seen_web_version
                        .map_or(ver, |cur| cur.max(ver)),
                );
            }
        }
        if dirty_mask & UI_PREF_DIRTY_MOD_OVERLAYS == 0 {
            if let Some(ov) = prefs.mod_overlay_prefs {
                merged.mod_overlay_prefs = ov;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_AUTO_LOAD_NSFW_BOARDS == 0 {
            if let Some(nsfw_boards) = prefs.auto_load_nsfw_boards {
                merged.auto_load_nsfw_boards = nsfw_boards;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_AUTO_LOAD_IMAGES_BOARDS == 0 {
            if let Some(img_boards) = prefs.auto_load_images_boards {
                merged.auto_load_images_boards = img_boards;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_AUTO_LOAD_VIDEO_BOARDS == 0 {
            if let Some(vid_boards) = prefs.auto_load_video_max_mb_boards {
                merged.auto_load_video_max_mb_boards = vid_boards
                    .into_iter()
                    .filter_map(|(k, v)| {
                        let norm = normalize_video_auto_load_mb(v);
                        (norm > 0).then_some((k, norm))
                    })
                    .collect();
            }
        }
        if dirty_mask & UI_PREF_DIRTY_SHOW_SECTION_COLORS == 0 {
            if let Some(val) = prefs.show_section_colors {
                merged.show_section_colors = val;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_STARRED_FORUMS == 0 {
            if let Some(starred) = prefs.starred_forums {
                merged.starred_forums = starred;
            }
        }
        if dirty_mask & UI_PREF_DIRTY_REMEMBERED_DEBOOSTED == 0 {
            if let Some(mut remembered) = prefs.remembered_deboosted_targets {
                while remembered.len()
                    > crate::components::app::pow_signal_contract::MAX_REMEMBERED_DEBOOSTED
                {
                    if let Some(first) = remembered.iter().next().cloned() {
                        remembered.remove(&first);
                    } else {
                        break;
                    }
                }
                merged.remembered_deboosted_targets = remembered;
            }
        }
    }
    let should_persist = dirty_mask != 0 || (!has_loaded && !merged.is_all_default());
    (merged, should_persist)
}

pub fn is_ui_prefs_loaded() -> bool {
    UI_PREFS_LOADED.load(std::sync::atomic::Ordering::SeqCst)
}

/// Validate a Viso web-container contract ID before embedding it in a URL path:
/// must be non-empty, bounded length, and ASCII alphanumeric only (no `/`, `?`,
/// `#`, `.`, or whitespace that could alter the redirect target).
pub fn is_valid_viso_site_contract_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric())
}

fn load_viso_site_contract_id() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-viso-site-id").ok().flatten())
        {
            let trimmed = val.trim();
            if is_valid_viso_site_contract_id(trimmed) {
                return trimmed.to_string();
            }
        }
    }
    crate::util::viso::DEFAULT_VISO_SITE_CONTRACT_ID.to_string()
}

fn save_viso_site_contract_id_to_local_storage(id: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item("fora-viso-site-id", id);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
    }
}

pub fn set_viso_site_contract_id(id: String) {
    let trimmed = id.trim();
    let effective = if trimmed.is_empty() {
        crate::util::viso::DEFAULT_VISO_SITE_CONTRACT_ID.to_string()
    } else if is_valid_viso_site_contract_id(trimmed) {
        trimmed.to_string()
    } else {
        toasts::show_error(
            "Invalid Viso site contract ID (only alphanumeric base58 characters are allowed).",
        );
        return;
    };
    *VISO_SITE_CONTRACT_ID.write() = effective.clone();
    save_viso_site_contract_id_to_local_storage(&effective);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_VISO_SITE_ID);
}

pub fn set_language_pref(pref: crate::i18n::LanguagePref) {
    *crate::i18n::LANGUAGE_PREF.write() = pref;
    crate::i18n::save_language_pref_to_local_storage(pref);
    crate::i18n::activate_locale(pref.resolve());
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_LANGUAGE);
}

fn current_ui_prefs_snapshot() -> UiPrefsSnapshot {
    UiPrefsSnapshot {
        theme: *APP_THEME.peek(),
        reading_width: *READING_WIDTH.peek(),
        topics_per_page: *TOPICS_PER_PAGE.peek(),
        replies_per_page: *REPLIES_PER_PAGE.peek(),
        share_directory_activity: *SHARE_DIRECTORY_ACTIVITY.peek(),
        directory_activity_board_overrides: DIRECTORY_ACTIVITY_BOARD_OVERRIDES.peek().clone(),
        directory_hidden_boards: DIRECTORY_HIDDEN_BOARDS.peek().clone(),
        viso_site_contract_id: VISO_SITE_CONTRACT_ID.peek().clone(),
        board_aliases: BOARD_ALIASES.peek().clone(),
        board_switcher_layout: *BOARD_SWITCHER_LAYOUT.peek(),
        language: *crate::i18n::LANGUAGE_PREF.peek(),
        directory_filters: DIRECTORY_FILTER_PREFS.peek().clone(),
        dismissed_board_notices: DISMISSED_BOARD_NOTICES.peek().clone(),
        backup_banner_dismissed: *WIP_BANNER_DISMISSED.peek(),
        gateway_banner_dismissed: *GATEWAY_BANNER_DISMISSED.peek(),
        published_sites: PUBLISHED_SITES.peek().clone(),
        last_seen_web_version: *LAST_SEEN_WEB_VERSION.peek(),
        mod_overlay_prefs: MOD_OVERLAY_PREFS.peek().clone(),
        auto_load_nsfw_boards: AUTO_LOAD_NSFW_BOARDS.peek().clone(),
        auto_load_images_boards: AUTO_LOAD_IMAGES_BOARDS.peek().clone(),
        auto_load_video_max_mb_boards: AUTO_LOAD_VIDEO_MAX_MB_BOARDS.peek().clone(),
        show_section_colors: *SHOW_SECTION_COLORS.peek(),
        starred_forums: STARRED_FORUMS.peek().clone(),
        remembered_deboosted_targets:
            crate::components::app::pow_signal_contract::REMEMBERED_DEBOOSTED_TARGETS
                .peek()
                .clone(),
    }
}

fn persist_ui_prefs_snapshot(snapshot: UiPrefsSnapshot, persisted_bits: u32) {
    if let Ok(bytes) = freenet_stdlib::prelude::serde_json::to_vec(&snapshot.to_persisted()) {
        crate::util::safe_spawn_local(async move {
            crate::components::app::chat_delegate::store_auxiliary_key(
                crate::components::app::chat_delegate::UI_PREFS_STORAGE_KEY,
                bytes,
            )
            .await;
            if persisted_bits != 0 {
                UI_PREFS_DIRTY_MASK.fetch_and(!persisted_bits, std::sync::atomic::Ordering::SeqCst);
            }
        });
    }
}

fn mark_ui_pref_dirty_and_persist(bit: u32) {
    UI_PREFS_DIRTY_MASK.fetch_or(bit, std::sync::atomic::Ordering::SeqCst);
    if !is_ui_prefs_loaded() {
        return;
    }
    let persisted_bits = UI_PREFS_DIRTY_MASK.load(std::sync::atomic::Ordering::SeqCst);
    persist_ui_prefs_snapshot(current_ui_prefs_snapshot(), persisted_bits);
}

/// Apply persisted UI preferences restored from the chat delegate (survives
/// reloads inside Freenet's sandboxed iframe where localStorage is unavailable).
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub fn apply_persisted_ui_prefs(raw: Option<Vec<u8>>) {
    let was_loaded = UI_PREFS_LOADED.swap(true, std::sync::atomic::Ordering::SeqCst);
    if was_loaded && raw.is_none() {
        return;
    }
    let loaded = raw.and_then(|bytes| {
        freenet_stdlib::prelude::serde_json::from_slice::<PersistedUiPrefs>(&bytes).ok()
    });
    let dirty_mask = UI_PREFS_DIRTY_MASK.load(std::sync::atomic::Ordering::SeqCst);
    let current = current_ui_prefs_snapshot();
    let (merged, should_persist) = merge_ui_prefs(current.clone(), loaded, dirty_mask);

    if merged.theme != current.theme {
        *APP_THEME.write() = merged.theme;
        apply_theme_to_dom(merged.theme);
        save_app_theme_to_local_storage(merged.theme);
    }
    if merged.reading_width != current.reading_width {
        *READING_WIDTH.write() = merged.reading_width;
        save_reading_width_to_local_storage(merged.reading_width);
    }
    if merged.topics_per_page != current.topics_per_page {
        *TOPICS_PER_PAGE.write() = merged.topics_per_page;
        save_page_size_to_local_storage("fora-topics-per-page", merged.topics_per_page);
    }
    if merged.replies_per_page != current.replies_per_page {
        *REPLIES_PER_PAGE.write() = merged.replies_per_page;
        save_page_size_to_local_storage("fora-replies-per-page", merged.replies_per_page);
    }
    if merged.share_directory_activity != current.share_directory_activity {
        *SHARE_DIRECTORY_ACTIVITY.write() = merged.share_directory_activity;
        save_share_directory_activity_to_local_storage(merged.share_directory_activity);
    }
    if merged.directory_activity_board_overrides != current.directory_activity_board_overrides {
        *DIRECTORY_ACTIVITY_BOARD_OVERRIDES.write() =
            merged.directory_activity_board_overrides.clone();
        save_directory_activity_board_overrides_to_local_storage(
            &merged.directory_activity_board_overrides,
        );
    }
    if merged.directory_hidden_boards != current.directory_hidden_boards {
        *DIRECTORY_HIDDEN_BOARDS.write() = merged.directory_hidden_boards.clone();
        save_directory_hidden_boards_to_local_storage(&merged.directory_hidden_boards);
    }
    if merged.viso_site_contract_id != current.viso_site_contract_id {
        *VISO_SITE_CONTRACT_ID.write() = merged.viso_site_contract_id.clone();
        save_viso_site_contract_id_to_local_storage(&merged.viso_site_contract_id);
    }
    if merged.board_aliases != current.board_aliases {
        *BOARD_ALIASES.write() = merged.board_aliases.clone();
        save_board_aliases_to_local_storage(&merged.board_aliases);
    }
    if merged.board_switcher_layout != current.board_switcher_layout {
        *BOARD_SWITCHER_LAYOUT.write() = merged.board_switcher_layout;
        save_board_switcher_layout_to_local_storage(merged.board_switcher_layout);
    }
    if merged.language != current.language {
        *crate::i18n::LANGUAGE_PREF.write() = merged.language;
        crate::i18n::save_language_pref_to_local_storage(merged.language);
        crate::i18n::activate_locale(merged.language.resolve());
    }
    if merged.directory_filters != current.directory_filters {
        *DIRECTORY_FILTER_PREFS.write() = merged.directory_filters.clone();
        save_directory_filter_prefs_to_local_storage(&merged.directory_filters);
    }
    if merged.dismissed_board_notices != current.dismissed_board_notices {
        *DISMISSED_BOARD_NOTICES.write() = merged.dismissed_board_notices.clone();
        save_dismissed_board_notices_to_local_storage(&merged.dismissed_board_notices);
    }
    if merged.backup_banner_dismissed != current.backup_banner_dismissed {
        *WIP_BANNER_DISMISSED.write() = merged.backup_banner_dismissed;
        save_backup_banner_dismissed_to_local_storage(merged.backup_banner_dismissed);
    }
    if merged.gateway_banner_dismissed != current.gateway_banner_dismissed {
        *GATEWAY_BANNER_DISMISSED.write() = merged.gateway_banner_dismissed;
        save_gateway_banner_dismissed_to_local_storage(merged.gateway_banner_dismissed);
    }
    if merged.published_sites != current.published_sites {
        *PUBLISHED_SITES.write() = merged.published_sites.clone();
        save_published_sites_to_local_storage(&merged.published_sites);
    }
    if merged.last_seen_web_version != current.last_seen_web_version {
        *LAST_SEEN_WEB_VERSION.write() = merged.last_seen_web_version;
        if let Some(ver) = merged.last_seen_web_version {
            save_last_seen_web_version_to_local_storage(ver);
        }
    }
    if merged.mod_overlay_prefs != current.mod_overlay_prefs {
        *MOD_OVERLAY_PREFS.write() = merged.mod_overlay_prefs.clone();
        save_mod_overlay_prefs_to_local_storage(&merged.mod_overlay_prefs);
    }
    if merged.auto_load_nsfw_boards != current.auto_load_nsfw_boards {
        *AUTO_LOAD_NSFW_BOARDS.write() = merged.auto_load_nsfw_boards.clone();
        save_auto_load_nsfw_boards_to_local_storage(&merged.auto_load_nsfw_boards);
    }
    if merged.auto_load_images_boards != current.auto_load_images_boards {
        *AUTO_LOAD_IMAGES_BOARDS.write() = merged.auto_load_images_boards.clone();
        save_auto_load_images_boards_to_local_storage(&merged.auto_load_images_boards);
    }
    if merged.auto_load_video_max_mb_boards != current.auto_load_video_max_mb_boards {
        *AUTO_LOAD_VIDEO_MAX_MB_BOARDS.write() = merged.auto_load_video_max_mb_boards.clone();
        save_auto_load_video_max_mb_boards_to_local_storage(&merged.auto_load_video_max_mb_boards);
    }
    if merged.show_section_colors != current.show_section_colors {
        *SHOW_SECTION_COLORS.write() = merged.show_section_colors;
        save_show_section_colors_to_local_storage(merged.show_section_colors);
    }
    if merged.starred_forums != current.starred_forums {
        *STARRED_FORUMS.write() = merged.starred_forums.clone();
        save_starred_forums_to_local_storage(&merged.starred_forums);
    }
    if merged.remembered_deboosted_targets != current.remembered_deboosted_targets {
        *crate::components::app::pow_signal_contract::REMEMBERED_DEBOOSTED_TARGETS.write() =
            merged.remembered_deboosted_targets.clone();
    }
    if !*UI_PREFS_LOADED_SIGNAL.peek() {
        *UI_PREFS_LOADED_SIGNAL.write() = true;
    }

    if should_persist {
        persist_ui_prefs_snapshot(merged, dirty_mask);
    }
}

fn load_last_seen_web_version() -> Option<u64> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-last-seen-web-version").ok().flatten())
        {
            if let Ok(v) = raw.trim().parse::<u64>() {
                if v > 0 {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn save_last_seen_web_version_to_local_storage(version: u64) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item("fora-last-seen-web-version", &version.to_string());
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = version;
    }
}

pub fn mark_web_version_seen(version: u64) {
    let cur = *LAST_SEEN_WEB_VERSION.peek();
    if cur.is_some_and(|v| v >= version) {
        return;
    }
    *LAST_SEEN_WEB_VERSION.write() = Some(version);
    save_last_seen_web_version_to_local_storage(version);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_LAST_SEEN_WEB_VERSION);
}

fn load_dismissed_board_notices() -> std::collections::BTreeMap<String, u64> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-dismissed-notices").ok().flatten())
        {
            if let Ok(map) =
                freenet_stdlib::prelude::serde_json::from_str::<std::collections::BTreeMap<String, u64>>(&raw)
            {
                return map;
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_dismissed_board_notices_to_local_storage(map: &std::collections::BTreeMap<String, u64>) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(map) {
                let _ = storage.set_item("fora-dismissed-notices", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = map;
    }
}

pub fn is_board_notice_dismissed(board_vk: &KeySetId, version: u64) -> bool {
    let key = bs58::encode(board_vk.as_bytes()).into_string();
    DISMISSED_BOARD_NOTICES
        .read()
        .get(&key)
        .is_some_and(|dismissed_ver| *dismissed_ver >= version)
}

pub fn dismiss_board_notice(board_vk: KeySetId, version: u64) {
    let key = bs58::encode(board_vk.as_bytes()).into_string();
    let updated = {
        let mut map = DISMISSED_BOARD_NOTICES.write();
        map.insert(key, version);
        map.clone()
    };
    save_dismissed_board_notices_to_local_storage(&updated);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_DISMISSED_NOTICES);
}

fn load_backup_banner_dismissed() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-backup-banner-dismissed").ok().flatten())
        {
            if val == "1" || val.eq_ignore_ascii_case("true") {
                return true;
            }
        }
    }
    false
}

fn save_backup_banner_dismissed_to_local_storage(dismissed: bool) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(
                "fora-backup-banner-dismissed",
                if dismissed { "1" } else { "0" },
            );
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = dismissed;
    }
}

pub fn dismiss_backup_banner() {
    *WIP_BANNER_DISMISSED.write() = true;
    save_backup_banner_dismissed_to_local_storage(true);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_BACKUP_BANNER_DISMISSED);
}

fn should_show_backup_banner(
    prefs_loaded: bool,
    hd_loaded: bool,
    dismissed: bool,
    viewing_spectator_board: bool,
    backup_confirmed: bool,
    has_local_identity_or_board: bool,
) -> bool {
    prefs_loaded
        && hd_loaded
        && !dismissed
        && !viewing_spectator_board
        && !backup_confirmed
        && has_local_identity_or_board
}

fn load_gateway_banner_dismissed() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(val) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-gateway-banner-dismissed").ok().flatten())
        {
            return val == "1" || val.eq_ignore_ascii_case("true");
        }
    }
    false
}

fn save_gateway_banner_dismissed_to_local_storage(dismissed: bool) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(
                "fora-gateway-banner-dismissed",
                if dismissed { "1" } else { "0" },
            );
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = dismissed;
    }
}

pub fn dismiss_gateway_banner() {
    *GATEWAY_BANNER_DISMISSED.write() = true;
    save_gateway_banner_dismissed_to_local_storage(true);
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_GATEWAY_BANNER_DISMISSED);
}

fn load_published_sites(
) -> std::collections::BTreeMap<String, crate::util::site_mirror::PublishedSiteRecord> {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item("fora-published-sites").ok().flatten())
        {
            if let Ok(map) = freenet_stdlib::prelude::serde_json::from_str::<
                std::collections::BTreeMap<String, crate::util::site_mirror::PublishedSiteRecord>,
            >(&raw)
            {
                return map;
            }
        }
    }
    std::collections::BTreeMap::new()
}

fn save_published_sites_to_local_storage(
    map: &std::collections::BTreeMap<String, crate::util::site_mirror::PublishedSiteRecord>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(map) {
                let _ = storage.set_item("fora-published-sites", &json);
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = map;
    }
}

pub fn save_published_site_record(
    scope_key: String,
    record: crate::util::site_mirror::PublishedSiteRecord,
) {
    let mut map = PUBLISHED_SITES.peek().clone();
    map.insert(scope_key, record);
    save_published_sites_to_local_storage(&map);
    *PUBLISHED_SITES.write() = map;
    mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_PUBLISHED_SITES);
}

pub fn published_site_for_scope(
    scope_key: &str,
) -> Option<crate::util::site_mirror::PublishedSiteRecord> {
    PUBLISHED_SITES.read().get(scope_key).cloned()
}

/// Remove a saved independent site entry from device preferences (local UI list
/// only; never affects the published Freenet web-container).
pub fn remove_published_site_record(scope_key: &str) {
    let mut map = PUBLISHED_SITES.peek().clone();
    if map.remove(scope_key).is_some() {
        save_published_sites_to_local_storage(&map);
        *PUBLISHED_SITES.write() = map;
        mark_ui_pref_dirty_and_persist(UI_PREF_DIRTY_PUBLISHED_SITES);
    }
}

/// Return `(updatable_site, last_immutable_site)` for a given `MirrorScope`,
/// staying backward-compatible with older records stored under the unsuffixed key.
pub fn published_sites_for_scope(
    scope: &crate::util::site_mirror::MirrorScope,
) -> (
    Option<crate::util::site_mirror::PublishedSiteRecord>,
    Option<crate::util::site_mirror::PublishedSiteRecord>,
) {
    let map = PUBLISHED_SITES.read();
    let up_key = scope.prefs_key_for_mode(crate::util::site_mirror::PublishMode::Updatable);
    let imm_key = scope.prefs_key_for_mode(crate::util::site_mirror::PublishMode::Immutable);
    let base_rec = map.get(&up_key).cloned();
    let imm_rec = map.get(&imm_key).cloned();
    match (base_rec, imm_rec) {
        (Some(b), Some(i)) if b.immutable => (None, Some(i)),
        (Some(b), None) if b.immutable => (None, Some(b)),
        (up, imm) => (up, imm),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentSiteModalContext {
    pub scope: crate::util::site_mirror::MirrorScope,
    pub initial_title: String,
}

pub static PUBLISHED_SITES: GlobalSignal<
    std::collections::BTreeMap<String, crate::util::site_mirror::PublishedSiteRecord>,
> = Global::new(load_published_sites);
pub static CURRENT_SITE_CONFIG: GlobalSignal<Option<crate::util::site_mirror::SiteConfig>> =
    Global::new(|| None);
pub static INDEPENDENT_SITE_MODAL: GlobalSignal<Option<IndependentSiteModalContext>> =
    Global::new(|| None);

pub static APP_THEME: GlobalSignal<AppTheme> = Global::new(load_app_theme);
pub static TOPICS_PER_PAGE: GlobalSignal<usize> =
    Global::new(|| load_page_size("fora-topics-per-page", 20));
pub static REPLIES_PER_PAGE: GlobalSignal<usize> =
    Global::new(|| load_page_size("fora-replies-per-page", 20));
pub static SHARE_DIRECTORY_ACTIVITY: GlobalSignal<bool> =
    Global::new(load_share_directory_activity);
pub static SHOW_SECTION_COLORS: GlobalSignal<bool> = Global::new(load_show_section_colors);
pub static DIRECTORY_ACTIVITY_BOARD_OVERRIDES: GlobalSignal<
    std::collections::BTreeMap<String, bool>,
> = Global::new(load_directory_activity_board_overrides);
pub static DIRECTORY_HIDDEN_BOARDS: GlobalSignal<std::collections::BTreeMap<String, String>> =
    Global::new(load_directory_hidden_boards);
pub static STARRED_FORUMS: GlobalSignal<std::collections::BTreeMap<String, String>> =
    Global::new(load_starred_forums);
pub static DIRECTORY_FILTER_PREFS: GlobalSignal<DirectoryFilterPrefsV1> =
    Global::new(load_directory_filter_prefs);
pub static DISMISSED_BOARD_NOTICES: GlobalSignal<std::collections::BTreeMap<String, u64>> =
    Global::new(load_dismissed_board_notices);
pub static VISO_SITE_CONTRACT_ID: GlobalSignal<String> = Global::new(load_viso_site_contract_id);
pub static BOARD_ALIASES: GlobalSignal<std::collections::BTreeMap<String, String>> =
    Global::new(load_board_aliases);
pub static BOARD_SWITCHER_LAYOUT: GlobalSignal<BoardSwitcherLayout> =
    Global::new(load_board_switcher_layout);
pub static IMPORT_IDENTITY_MODAL: GlobalSignal<bool> = Global::new(|| false);
pub static READING_WIDTH: GlobalSignal<ReadingWidth> = Global::new(load_reading_width);
pub static WIP_BANNER_DISMISSED: GlobalSignal<bool> = Global::new(load_backup_banner_dismissed);
pub static SCROLL_TO_GROUP: GlobalSignal<Option<fora_core::board_state::message::MessageId>> =
    Global::new(|| None);
pub static GATEWAY_BANNER_DISMISSED: GlobalSignal<bool> =
    Global::new(load_gateway_banner_dismissed);
/// Set when the connected Freenet node refuses local delegate secret writes due
/// to `freenet-core` v0.2.172 degraded KEK mode (`SecretStoreError::KekMismatch`).
pub static KEK_DEGRADED_NOTICE: GlobalSignal<Option<String>> = Global::new(|| None);
pub static KEK_DEGRADED_DISMISSED: GlobalSignal<bool> = Global::new(|| false);

/// Inspect a node/delegate error string and surface the persistent KEK-degraded
/// warning banner if it indicates `SecretStoreError::KekMismatch`.
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub fn report_if_kek_degraded(err: &str) -> bool {
    if !crate::util::is_kek_degraded_error(err) {
        return false;
    }
    let msg = err.to_string();
    crate::util::defer(move || {
        *KEK_DEGRADED_NOTICE.write() = Some(msg);
        *KEK_DEGRADED_DISMISSED.write() = false;
    });
    true
}
/// Shared confirmation modal for removing a board from this device (type board name).
pub static REMOVE_BOARD_MODAL: GlobalSignal<Option<(KeySetId, String)>> = Global::new(|| None);
/// Shared modal for exporting the current board's single-board portable identity token.
pub static EXPORT_ID_MODAL: GlobalSignal<bool> = Global::new(|| false);

pub static BOARDS: GlobalSignal<Boards> = Global::new(initial_boards);

/// Set once the boards stored in the delegate have been read (or the delegate
/// answered that it has none). Until then `BOARDS` is empty only because the
/// load has not finished, and persisting it would overwrite real data.
pub static BOARDS_LOADED: GlobalSignal<bool> = Global::new(|| false);

/// True when the delegate we loaded from actually contained boards. Used to
/// refuse writing an empty map over real data if a load ever fails validation.
pub static DELEGATE_HAD_BOARDS: GlobalSignal<bool> = Global::new(|| false);

pub static CURRENT_BOARD: GlobalSignal<CurrentBoard> =
    Global::new(|| CurrentBoard { owner_key: None });

pub static MEMBER_INFO_MODAL: GlobalSignal<MemberInfoModalSignal> =
    Global::new(|| MemberInfoModalSignal { member: None });

/// Invite token caught by the document-level click interceptor. App consumes
/// it and routes in place so the open topic and composer stay alive.
pub static INTERCEPTED_JOIN_TOKEN: GlobalSignal<Option<String>> = Global::new(|| None);

/// Whether the "About Fora" panel is open.
pub static ABOUT_MODAL: GlobalSignal<bool> = Global::new(|| false);
pub static EXPLORE_INFO_MODAL: GlobalSignal<bool> = Global::new(|| false);
pub static EDIT_BOARD_MODAL: GlobalSignal<EditBoardModalSignal> =
    Global::new(|| EditBoardModalSignal { board: None });
pub static CREATE_BOARD_MODAL: GlobalSignal<CreateBoardModalSignal> = Global::new(|| {
    CreateBoardModalSignal {
        show: false,
        prefill_name: None,
        suggested_origin: None,
    }
});
pub static PENDING_INVITES: GlobalSignal<PendingInvites> = Global::new(PendingInvites::new);
pub static SYNC_STATUS: GlobalSignal<SynchronizerStatus> =
    Global::new(|| SynchronizerStatus::Connecting);
pub static SYNCHRONIZER: GlobalSignal<FreenetSynchronizer> = Global::new(FreenetSynchronizer::new);
/// The client API is shared behind an async mutex: its users await their turn
/// instead of blocking the single-threaded UI while another task is sending.
pub type SharedWebApi = Rc<futures::lock::Mutex<WebApi>>;
pub static WEB_API: GlobalSignal<Option<SharedWebApi>> = Global::new(|| None);

/// Send one request through the shared client API.
pub async fn send_client_request(
    request: ClientRequest<'static>,
) -> Result<(), freenet_stdlib::client_api::Error> {
    let put_contract_id = match &request {
        ClientRequest::ContractOp(freenet_stdlib::client_api::ContractRequest::Put {
            contract,
            state,
            ..
        }) => {
            let id = *contract.key().id();
            if !put_guard::try_begin_put(id, state.as_ref()) {
                dioxus::logger::tracing::warn!(
                    "Suppressed duplicate in-flight PUT for contract {id}"
                );
                return Ok(());
            }
            Some(id)
        }
        _ => None,
    };

    let sub_effect = match &request {
        ClientRequest::ContractOp(contract_req) => {
            unsubscribe::outgoing_subscription_effect(contract_req)
        }
        _ => None,
    };

    let Some(api) = WEB_API.read().clone() else {
        if let Some(id) = put_contract_id {
            put_guard::abort_put(&id);
        }
        return Err(freenet_stdlib::client_api::Error::ConnectionClosed);
    };
    let mut api = api.lock().await;
    let res = api.send(request).await;
    if res.is_ok() {
        if let Some(effect) = sub_effect {
            unsubscribe::apply_outgoing_subscription_effect(effect);
        }
    } else if let Some(id) = put_contract_id {
        put_guard::abort_put(&id);
    }
    res
}
pub static AUTH_TOKEN: GlobalSignal<Option<String>> = Global::new(|| None);

// Tracks which boards need to be synced due to USER actions (not network updates)
// This prevents infinite loops where network responses trigger more syncs
pub static NEEDS_SYNC: GlobalSignal<std::collections::HashSet<KeySetId>> =
    Global::new(std::collections::HashSet::new);

/// Bumped by the periodic housekeeping tick so the sync chip can re-evaluate
/// its timeout even when no board state changed.
pub static SYNC_TICK: GlobalSignal<u64> = Global::new(|| 0);

/// Images of one message in the full-screen viewer, and the open index.
#[derive(Clone, PartialEq)]
pub struct LightboxState {
    pub images: Vec<fora_core::board_state::images::ImageRef>,
    pub index: usize,
}

pub static LIGHTBOX: GlobalSignal<Option<LightboxState>> = Global::new(|| None);

/// Current hash route, used to highlight the active top-bar tab.
pub static CURRENT_HASH: GlobalSignal<String> = Global::new(String::new);

/// Navigate to an in-app hash route (e.g. `"/ib"`, `"/ib/<id>"`, `"/explore"`)
/// safely across both direct pages and opaque-origin Freenet sandboxed iframes
/// (where `history.pushState` with a path throws `SecurityError`).
pub fn navigate_hash(route_path: &str) {
    let clean = if route_path.starts_with('/') {
        route_path.to_string()
    } else {
        format!("/{route_path}")
    };
    let target_hash = format!("#{clean}");
    if *CURRENT_HASH.peek() != target_hash {
        *CURRENT_HASH.write() = target_hash;
    }
    if let Some(win) = window() {
        let _ = win.location().set_hash(&clean);
    }
}

/// Synchronize `CURRENT_HASH` with a mounted route without mutating `window.location`.
/// Prevents top-bar desync if a route changes via browser history or router navigation.
pub fn sync_current_hash(route_path: &str) {
    let target_hash = if route_path.starts_with('#') {
        route_path.to_string()
    } else if route_path.starts_with('/') {
        format!("#{route_path}")
    } else {
        format!("#/{route_path}")
    };
    if *CURRENT_HASH.peek() != target_hash {
        *CURRENT_HASH.write() = target_hash;
    }
}

/// One quoted message collected from the topic list or topic view, waiting to
/// be inserted into the next reply.
#[derive(Clone, PartialEq, Debug)]
pub struct QuoteRequest {
    pub target: MessageId,
    pub author: String,
    pub body: String,
}

/// Pending jump-to-last-post request set when clicking a topic's "Last post"
/// block in the topic list; consumed once by `TopicView` after posts load.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TopicJumpTarget {
    pub board_owner: KeySetId,
    pub topic_id: MessageId,
    pub post_id: Option<MessageId>,
}

pub static QUOTE_COLLECTION: GlobalSignal<Vec<QuoteRequest>> = Global::new(Vec::new);
pub static COMPOSE_REQUEST: GlobalSignal<u64> = Global::new(|| 0);
pub static PENDING_TOPIC_JUMP: GlobalSignal<Option<TopicJumpTarget>> = Global::new(|| None);
pub static UPLOAD_PROGRESS: GlobalSignal<std::collections::HashMap<String, (usize, usize)>> =
    Global::new(std::collections::HashMap::new);

/// Mark a board as needing sync, deferred via setTimeout(0).
///
/// IMPORTANT: Writing to NEEDS_SYNC triggers a Dioxus use_effect synchronously,
/// which cascades into ProcessBoards → BOARDS.read() and other signal reads.
/// If called while any signal is borrowed, this causes a RefCell re-entrant
/// borrow panic in WASM (especially on Firefox mobile).
///
/// Uses crate::util::defer() to break out of the WASM call stack entirely,
/// ensuring the write happens in a completely clean execution context.
/// Test-only UI mode: `?view=member` hides owner/admin controls in this tab
/// without touching keys or state. Used to check the normal-member UI on a
/// single-node delegate, which is shared by every origin of that node.
pub static TEST_VIEW_MEMBER: GlobalSignal<bool> = Signal::global(|| false);

pub fn view_as_member() -> bool {
    *TEST_VIEW_MEMBER.read()
}

pub fn mark_needs_sync(board_key: KeySetId) {
    crate::util::defer(move || {
        // Count the change so the sync chip can wait for the node's answer.
        sync_info::SYNC_INFO.with_mut(|info| info.mark_local_change(&board_key));
        NEEDS_SYNC.write().insert(board_key);
        // Persist the change now. The periodic tick can be up to a minute
        // away, and a reload in that window used to lose the action.
        crate::util::safe_spawn_local(async {
            if let Err(error) = chat_delegate::save_boards_and_wait().await {
                dioxus::logger::tracing::warn!("Could not save boards: {error}");
            }
        });
    });
}

static ACTIVITY_SYNC: std::sync::Mutex<Vec<KeySetId>> = std::sync::Mutex::new(Vec::new());
static ACTIVITY_SAVE: std::sync::Mutex<Vec<KeySetId>> = std::sync::Mutex::new(Vec::new());

/// Persist an activity-only board change now, but coalesce its network update.
/// A busy topic can receive many replies in a few seconds; sending one board
/// delta per reply would make the board contract the bottleneck.
pub fn mark_needs_sync_later(board_key: KeySetId, delay: std::time::Duration) {
    crate::util::defer(move || {
        {
            let mut scheduled = ACTIVITY_SAVE.lock().unwrap_or_else(|e| e.into_inner());
            if !scheduled.contains(&board_key) {
                scheduled.push(board_key);
                crate::util::safe_spawn_local(async move {
                    crate::util::sleep(std::time::Duration::from_secs(1)).await;
                    {
                        let mut scheduled = ACTIVITY_SAVE.lock().unwrap_or_else(|e| e.into_inner());
                        scheduled.retain(|key| *key != board_key);
                    }
                    if let Err(error) = chat_delegate::save_boards_and_wait().await {
                        dioxus::logger::tracing::warn!("Could not save boards: {error}");
                    }
                });
            }
        }
        {
            let mut scheduled = ACTIVITY_SYNC.lock().unwrap_or_else(|e| e.into_inner());
            if scheduled.contains(&board_key) {
                return;
            }
            scheduled.push(board_key);
        }
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(delay).await;
            {
                let mut scheduled = ACTIVITY_SYNC.lock().unwrap_or_else(|e| e.into_inner());
                scheduled.retain(|key| *key != board_key);
            }
            mark_needs_sync(board_key);
        });
    });
}

/// Send the queued user changes to the synchronizer and persist the boards.
/// Safe to call when the queue is empty.
pub fn flush_pending_sync() {
    if NEEDS_SYNC.read().is_empty() {
        return;
    }
    let sender = SYNCHRONIZER.read().get_message_sender();
    match sender.unbounded_send(SynchronizerMessage::ProcessBoards) {
        Ok(()) => {
            NEEDS_SYNC.write().clear();
            wasm_bindgen_futures::spawn_local(async {
                if let Err(error) = chat_delegate::save_boards_to_delegate().await {
                    log::error!("Failed to save boards to delegate: {error}");
                }
            });
        }
        Err(error) => {
            log::error!("Failed to send ProcessBoards message: {error}");
        }
    }
}

// Build metadata from build.rs
const BUILD_TIMESTAMP: &str = env!("BUILD_TIMESTAMP_ISO");
const GIT_COMMIT: &str = env!("GIT_COMMIT_HASH");

#[component]
pub fn App() -> Element {
    info!(
        "Fora UI loaded - Built: {} | Commit: {}",
        BUILD_TIMESTAMP, GIT_COMMIT
    );

    // Capture the Dioxus runtime for use in defer()/setTimeout callbacks.
    // Must be called from within a Dioxus component where the runtime is active.
    crate::util::capture_runtime();
    crate::components::app::topic_contract::start_topic_outbox();
    #[cfg(all(feature = "example-data", target_arch = "wasm32"))]
    {
        crate::example_data::seed_example_caches();
        crate::test_hooks::install();
    }

    // Chips are raw HTML inside message bodies, so delegate clicks at the
    // document level. Idempotent; safe on every render.
    crate::components::mention_click_interceptor::install_mention_click_interceptor();
    crate::components::invite_click_interceptor::install_invite_click_interceptor();

    // The app runs in a sandboxed iframe inside the Freenet shell: keep the
    // shell's address bar in sync with the app route so refreshes and copied
    // links point at the same page.
    use_effect(move || {
        crate::util::install_shell_hash_bridge_once();
    });

    // Apply DOM lang/dir and lazily fetch the active locale's JSON catalog on startup.
    use_effect(move || {
        let locale = crate::i18n::LANGUAGE_PREF.read().resolve();
        crate::i18n::activate_locale(locale);
    });

    // Get auth token from window global and start the Freenet synchronizer once on mount.
    use_hook(|| {
        get_auth_token_from_window();
        #[cfg(not(feature = "no-sync"))]
        spawn_local(async {
            debug!("Starting FreenetSynchronizer from App component");
            // Note: The synchronizer will set up the chat delegate after connection is established.
            // `start()` is synchronous (it takes `message_rx` and spawns the message loop), so
            // the `SYNCHRONIZER.write()` guard is never held across an `.await`.
            SYNCHRONIZER.write().start();
        });
    });

    // The DM delegate follows the active profile. The connection may come up
    // while the app is still on the home page, so trigger initialization when
    // a board becomes current.
    use_effect(move || {
        if CURRENT_BOARD.read().owner_key.is_some() {
            dm_delegate::ensure_identity_for_active_board();
        }
    });

    // Automatic background image retirement was removed because topic posts
    // live in separate contracts outside `BoardData`; users can still retire
    // unpublished uploads manually from AuditView.

    // Developer flag for the topic-contract UI: `?topics=1` makes the next
    // boards keep an index instead of the legacy message list.
    use_effect(move || {
        if *BOARDS_LOADED.read() {
            enable_topic_boards_from_query();
        }
    });

    // Restore cached section indexes and persisted full-archive search index
    // before the network GETs finish, so the board list and search show the
    // last known content immediately.
    use_effect(move || {
        if *BOARDS_LOADED.read() {
            crate::util::safe_spawn_local(
                crate::components::app::section_contract::load_persisted_section_boards(),
            );
            crate::util::safe_spawn_local(
                crate::components::app::search_index::load_persisted_search_index(),
            );
            crate::util::safe_spawn_local(
                crate::components::app::outbox::load_persisted_outbox(),
            );
            crate::util::safe_spawn_local(
                crate::components::app::viso_client::maybe_handle_viso_callback(),
            );
        }
    });

    // Section children are needed by the board list, search, notifications and
    // moderation, so load them for every route of a sectioned board.
    // Narrow reactivity via use_memo so unrelated BOARDS mutations (read markers,
    // drafts, incoming posts) do not re-trigger shard/section loads.
    let active_board_shard_plan = use_memo(move || {
        let owner = CURRENT_BOARD.read().owner_key?;
        let boards = BOARDS.read();
        let board = boards.map.get(&owner)?;
        let self_profile_id = board.self_sk.member_id();
        // Only non-owner members live in member shard buckets.
        let self_member_id = (self_profile_id != board.current_owner_id()).then_some(self_profile_id);
        let needs_secrets = board.is_private() || !board.restricted_categories().is_empty();
        let sectioned =
            board.board_state.mode == fora_core::board_state::BoardModeV1::SectionedTopicIndex;
        let section_ids = if sectioned {
            board
                .board_state
                .sections
                .sections
                .iter()
                .filter(|entry| !entry.section.deleted && !entry.section.is_group)
                .filter_map(|entry| entry.section.contract.map(|_| entry.section.id))
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        Some((
            owner,
            self_profile_id,
            self_member_id,
            needs_secrets,
            sectioned,
            section_ids,
        ))
    });

    use_effect(move || {
        let Some((owner, self_profile_id, self_member_id, needs_secrets, sectioned, sections)) =
            active_board_shard_plan()
        else {
            return;
        };
        crate::util::safe_spawn_local(async move {
            if !sectioned {
                // Flat topic-index boards share one board-wide activity feed.
                // Sectioned boards load per-section activity feeds below.
                let _ =
                    crate::components::app::activity_contract::load_activity(owner, None).await;
            }
            let bucket =
                fora_core::board_state::profiles::profile_shard_bucket(&self_profile_id);
            let _ =
                crate::components::app::profile_contract::load_profile_shard(owner, bucket).await;
            if let Some(member_id) = self_member_id {
                let bucket =
                    fora_core::board_state::member_shards::member_shard_bucket(&member_id);
                let _ =
                    crate::components::app::member_contract::load_member_shard(owner, bucket).await;
            }
            if needs_secrets {
                let _ = crate::components::app::secret_contract::load_own_secret_shard(
                    owner,
                    self_profile_id,
                )
                .await;
            }
            let _ = crate::components::app::moderation_contract::load_moderation(owner, None).await;
        });
        for section in sections {
            crate::util::safe_spawn_local(async move {
                let _ = crate::components::app::section_contract::load_section_board(
                    owner, section,
                )
                .await;
                let _ = crate::components::app::activity_contract::load_activity(
                    owner,
                    Some(section),
                )
                .await;
            });
        }
    });

    // Subscribe to the user's personal DM inbox contract(s) so incoming DM
    // invites are accepted automatically without touching the board state.
    use_effect(move || {
        let _owner = CURRENT_BOARD.read().owner_key;
        let _loaded = *BOARDS_LOADED.read();
        let _tick = *SYNC_TICK.read();
        if WEB_API.read().is_none() {
            return;
        }
        crate::util::safe_spawn_local(async {
            crate::components::app::dm_inbox_contract::ensure_own_inbox_loaded().await;
        });
    });

    // If a GET or a restore sets CURRENT_BOARD before the delegate map is
    // loaded, the value may be the current owner or profile key. Once the map
    // arrives, resolve it back to the map key so the board renders.
    use_effect(move || {
        let current = CURRENT_BOARD.read().owner_key;
        let Some(current) = current else {
            return;
        };
        let resolved = {
            let boards = BOARDS.read();
            if boards.map.contains_key(&current) {
                return;
            }
            // Prefer unambiguous board/owner key matches first (deterministic by key bytes),
            // matching `select_board`.
            boards
                .map
                .iter()
                .filter(|(map_key, board)| {
                    **map_key == current
                        || board.owner_sk.as_ref().is_some_and(|sk| sk.key_set_id() == current)
                        || KeySetId::from(board.current_owner_id()) == current
                        || board.owner_vk == current
                })
                .map(|(map_key, _)| *map_key)
                .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
                .or_else(|| {
                    // Fallback when `current` is a shared profile key: prefer the persisted
                    // `current_board_key` if it matches, otherwise choose deterministically by key.
                    boards
                        .current_board_key
                        .filter(|k| {
                            boards
                                .map
                                .get(k)
                                .is_some_and(|b| b.self_sk.key_set_id() == current)
                        })
                        .or_else(|| {
                            boards
                                .map
                                .iter()
                                .filter(|(_, board)| board.self_sk.key_set_id() == current)
                                .map(|(map_key, _)| *map_key)
                                .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
                        })
                })
        };
        if let Some(resolved) = resolved {
            select_board(Some(resolved));
        }
    });

    // Watch CURRENT_BOARD and navigate if URL doesn't match
    // This handles a board chosen from the list (and sync setting the current board):
    // CURRENT_BOARD changes, and the URL follows. The startup restore from the
    // delegate is gone, so opening the root URL keeps CURRENT_BOARD empty and
    // nothing navigates.
    use_effect(move || {
        let current_board = CURRENT_BOARD.read();
        if let Some(owner_key) = current_board.owner_key {
            let board_id = bs58::encode(owner_key.as_bytes()).into_string();

            // Check if URL already shows this board to avoid race conditions with regular navigation
            let url_matches = if let Some(window) = window() {
                if let Ok(hash) = window.location().hash() {
                    // Invite, join, spectator, explore, DM join, and reset routes own
                    // the screen: a board already loaded in the background must not replace them.
                    let guest_route = hash.starts_with("#/join/")
                        || hash.starts_with("#/view/")
                        || hash.starts_with("#/invite/")
                        || hash.starts_with("#/explore")
                        || hash.starts_with("#/feed")
                        || hash.starts_with("#/dm/join/")
                        || (cfg!(any(debug_assertions, feature = "example-data"))
                            && hash.starts_with("#/test-reset"));
                    guest_route || hash.contains(&format!("/forum/{}", board_id))
                } else {
                    false
                }
            } else {
                false
            };

            if !url_matches {
                debug!(
                    "CURRENT_BOARD changed to {} but URL doesn't match, navigating",
                    board_id
                );
                if let Some(window) = window() {
                    let target_hash = format!("#/forum/{}", board_id);
                    // On initial root/empty hash redirect, replace history in-place
                    // so we do not push a conflicting iframe history entry.
                    let is_root_hash = window
                        .location()
                        .hash()
                        .map(|h| h.is_empty() || h == "#" || h == "#/")
                        .unwrap_or(true);
                    let replaced = is_root_hash
                        && window
                            .history()
                            .ok()
                            .and_then(|hist| {
                                hist.replace_state_with_url(
                                    &wasm_bindgen::JsValue::NULL,
                                    "",
                                    Some(&target_hash),
                                )
                                .ok()
                            })
                            .is_some();
                    if replaced {
                        *CURRENT_HASH.write() = target_hash;
                        if let Ok(evt) = web_sys::Event::new("hashchange") {
                            let _ = window.dispatch_event(&evt);
                        }
                    } else if let Err(e) = window.location().set_hash(&target_hash) {
                        error!("Failed to navigate to board: {:?}", e);
                    }
                }
            }
        }
    });

    #[cfg(not(feature = "no-sync"))]
    {
        // The synchronizer is now started in the auth token effect

        // Watch NEEDS_SYNC signal for USER-initiated changes only
        // This prevents infinite loops from network response updates to boards
        use_effect(move || {
            let boards_needing_sync = NEEDS_SYNC.read().clone();

            if !boards_needing_sync.is_empty() {
                info!(
                    "User changes detected for {} forums, triggering synchronization",
                    boards_needing_sync.len()
                );

                // Peek auxiliary signals so unrelated BOARDS / PENDING_INVITES / SYNCHRONIZER
                // updates do not re-trigger this effect.
                let message_sender = SYNCHRONIZER.peek().get_message_sender();
                let has_boards = !BOARDS.peek().map.is_empty();
                let has_invitations = !PENDING_INVITES.peek().map.is_empty();

                if has_boards || has_invitations {
                    info!("Sending ProcessBoards message to synchronizer, has_boards={}, has_invitations={}", has_boards, has_invitations);

                    if let Err(e) =
                        message_sender.unbounded_send(SynchronizerMessage::ProcessBoards)
                    {
                        error!("Failed to send ProcessBoards message: {}", e);
                    } else {
                        info!("ProcessBoards message sent successfully");

                        // Clear the sync queue after successfully sending message
                        if !NEEDS_SYNC.peek().is_empty() {
                            NEEDS_SYNC.write().clear();
                        }
                    }
                    // Note: mark_needs_sync() already schedules save_boards_and_wait()
                    // to persist BOARDS to the delegate, so no duplicate save is needed here.
                } else {
                    debug!("No boards to synchronize");
                    // Clear the queue even if there's nothing to sync
                    if !NEEDS_SYNC.peek().is_empty() {
                        NEEDS_SYNC.write().clear();
                    }
                }
            }
        });

        info!("FreenetSynchronizer setup complete");
    }

    use_effect(move || {
        apply_theme_to_dom(*APP_THEME.read());
    });

    use_effect(move || {
        let intercepted = INTERCEPTED_JOIN_TOKEN.read().clone();
        if let Some(token) = intercepted {
            *INTERCEPTED_JOIN_TOKEN.write() = None;
            if let Some(win) = window() {
                let _ = win.location().set_hash(&format!("/join/{token}"));
            }
        }
    });

    // Load optional `./site-config.json` once on startup (present on dedicated
    // forum sites and custom mirrors published via the 1-click publisher).
    use_effect(move || {
        static SITE_CONFIG_FETCHED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if SITE_CONFIG_FETCHED
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            crate::util::safe_spawn_local(async move {
                if let Some(cfg) = crate::util::site_mirror::fetch_current_site_config().await {
                    *CURRENT_SITE_CONFIG.write() = Some(cfg);
                    document_title::update_document_title();
                }
            });
        }
    });

    // When this container declares a `default_forum_id` in `site-config.json`,
    // land visitors who opened the root URL (`#` / `#/`) directly on that forum
    // (joined view if already a member, spectator view otherwise), once per load.
    use_effect(move || {
        static DEFAULT_FORUM_APPLIED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if DEFAULT_FORUM_APPLIED.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let default_forum_id = CURRENT_SITE_CONFIG
            .read()
            .as_ref()
            .and_then(|c| c.default_forum_id.clone())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let boards_loaded = *BOARDS_LOADED.read();
        let Some(forum_id) = default_forum_id else {
            return;
        };
        if !boards_loaded {
            return;
        }
        DEFAULT_FORUM_APPLIED.store(true, std::sync::atomic::Ordering::SeqCst);

        let is_root = window()
            .and_then(|w| w.location().hash().ok())
            .map(|h| h.is_empty() || h == "#" || h == "#/")
            .unwrap_or(true);
        if !is_root {
            return;
        }
        let Ok(bytes) = bs58::decode(&forum_id).into_vec() else {
            return;
        };
        let Ok(raw_key): Result<[u8; 32], _> = bytes.try_into() else {
            return;
        };
        let owner_key = KeySetId::from_bytes(raw_key);
        let already_joined = BOARDS
            .peek()
            .map
            .get(&owner_key)
            .map(|b| !b.spectator)
            .unwrap_or(false);
        let target_hash = if already_joined {
            format!("#/forum/{forum_id}")
        } else {
            format!("#/view/{forum_id}")
        };
        if let Some(win) = window() {
            let replaced = win
                .history()
                .ok()
                .and_then(|hist| {
                    hist.replace_state_with_url(
                        &wasm_bindgen::JsValue::NULL,
                        "",
                        Some(&target_hash),
                    )
                    .ok()
                })
                .is_some();
            if replaced {
                *CURRENT_HASH.write() = target_hash;
                if let Ok(evt) = web_sys::Event::new("hashchange") {
                    let _ = win.dispatch_event(&evt);
                }
            } else {
                let _ = win.location().set_hash(&target_hash);
            }
        }
    });

    let active_theme = *APP_THEME.read();
    let active_width = *READING_WIDTH.read();
    let active_width_css = active_width.css_max_width();
    let is_sidebar_mode = *BOARD_SWITCHER_LAYOUT.read() == BoardSwitcherLayout::Sidebar;
    let viewing_spectator_board = CURRENT_BOARD.read().owner_key.is_some_and(|key| {
        BOARDS
            .read()
            .map
            .get(&key)
            .is_some_and(|board| board.spectator)
    });

    rsx! {
        // Favicon
        Link { rel: "icon", r#type: "image/svg+xml", href: crate::util::site_asset_url("fora_logo.svg") }
        // Stylesheets
        Stylesheet { href: crate::util::site_asset_url("styles.css") }

        // Main layout with router - app-root fixes iOS Safari viewport issues
        div {
            class: "flex flex-row bg-bg overflow-hidden app-root",
            "data-theme": "{active_theme.code()}",
            style: "--fora-container-max-w: {active_width_css};",
            if is_sidebar_mode {
                crate::components::board_list::BoardSidebar {}
            }
            div { class: "flex-1 min-w-0 min-h-0 flex flex-col overflow-hidden",
                // Top bar with board selector (full width in Dropdown mode; mobile-only in Sidebar mode)
                BoardList {}
                // User profile bar with post input
                TopBar {}
                crate::components::system_notifications::SystemNotificationsBridge {}
                if *TEST_VIEW_MEMBER.read() {
                    div { class: "flex-shrink-0 flex flex-wrap items-center justify-center gap-3 bg-sky-500/15 border-y border-sky-500/40 px-4 py-1 text-center text-xs text-info-fg",
                        span { {t("Member preview: owner and admin controls are hidden in this tab.")} }
                        button {
                            r#type: "button",
                            class: "underline font-medium hover:opacity-80",
                            onclick: move |_| *TEST_VIEW_MEMBER.write() = false,
                            {t("Exit preview")}
                        }
                    }
                }
                // Freenet node degraded KEK warning (freenet-core >= 0.2.172):
                // local delegate secrets are read-only until KEK is restored/reset.
                if KEK_DEGRADED_NOTICE.read().is_some() && !*KEK_DEGRADED_DISMISSED.read() {
                    div {
                        class: "flex-shrink-0 flex items-center justify-center gap-2 bg-error-bg border-y border-red-500/45 px-3 py-1.5 text-center text-xs text-danger-fg",
                        role: "alert",
                        span {
                            {t("Your Freenet node is running in degraded KEK mode: local changes to identities and forums cannot be saved. Run `freenet secrets kek-status` on your node (or restore via your 24-word backup if you run `kek-reset`).")}
                        }
                        button {
                            r#type: "button",
                            class: "px-1.5 text-danger-fg/80 hover:text-danger-fg rounded flex-shrink-0",
                            title: t("Dismiss notice"),
                            aria_label: t("Dismiss notice"),
                            onclick: move |_| *KEK_DEGRADED_DISMISSED.write() = true,
                            "×"
                        }
                    }
                }
                // Public/remote Freenet gateway warning (e.g. web.freenet.org):
                // delegate secrets live on the remote gateway node, not locally.
                if crate::util::is_running_on_remote_gateway()
                    && !*GATEWAY_BANNER_DISMISSED.read()
                {
                    div {
                        class: "flex-shrink-0 flex flex-wrap items-center justify-center gap-2 bg-sky-500/15 border-y border-sky-500/40 px-3 py-1 text-center text-[11px] text-info-fg",
                        role: "status",
                        span {
                            {t("Public gateway: keys live on this server, not your device. Don't paste your local Master Seed here.")}
                        }
                        button {
                            r#type: "button",
                            class: "px-2 py-0.5 rounded bg-sky-500/20 hover:bg-sky-500/30 border border-sky-500/50 text-info-fg font-medium transition-colors flex-shrink-0",
                            onclick: move |_| {
                                crate::components::device_drawer::open(
                                    crate::components::device_drawer::DeviceTab::Identities,
                                );
                            },
                            {t("Export identity")}
                        }
                        button {
                            r#type: "button",
                            class: "px-1.5 text-info-fg/80 hover:text-info-fg rounded flex-shrink-0",
                            title: t("Dismiss notice"),
                            aria_label: t("Dismiss notice"),
                            onclick: move |_| dismiss_gateway_banner(),
                            "×"
                        }
                    }
                }
                // Automatic post-upgrade contract carry-forward indicator (visible only
                // while legacy contracts are actively being imported in the background).
                {
                    let cm_prog = *crate::components::app::contract_migration::CONTRACT_MIGRATION_PROGRESS.read();
                    let ib_dir_mig = usize::from(*crate::components::app::imageboard_contract::IB_DIRECTORY_MIGRATING.read());
                    let ib_other_mig = *crate::components::app::imageboard_contract::IB_ACTIVE_MIGRATIONS.read();
                    let total_mig = cm_prog
                        .total_active
                        .saturating_add(ib_dir_mig)
                        .saturating_add(ib_other_mig);
                    if total_mig > 0 {
                        rsx! {
                            div {
                                class: "flex-shrink-0 flex items-center justify-center gap-2 bg-sky-500/15 border-y border-sky-500/40 px-3 py-1.5 text-center text-xs text-info-fg",
                                role: "status",
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdRefreshCw,
                                    size: 13,
                                    class: "animate-spin flex-shrink-0",
                                }
                                span {
                                    {tf(
                                        "Upgrading contracts — automatically importing existing forums and imageboards ({count} in progress). No need to refresh.",
                                        &[("count", &total_mig.to_string())],
                                    )}
                                }
                            }
                        }
                    } else {
                        rsx! {}
                    }
                }
                // 24-word recovery phrase reminder: shown only once delegate state
                // has loaded, the user has created an identity/forum on this device,
                // backup has not yet been confirmed, not in read-only spectator
                // preview, and not dismissed.
                if {
                    let hd_guard = crate::util::hd_wallet::HD_STORE.read();
                    let backup_confirmed = hd_guard
                        .as_ref()
                        .is_some_and(|s| s.backup_confirmed_at.is_some());
                    let has_local_identity_or_board = hd_guard.is_some()
                        || BOARDS.read().map.values().any(|b| !b.spectator);
                    drop(hd_guard);
                    should_show_backup_banner(
                        *UI_PREFS_LOADED_SIGNAL.read(),
                        *crate::util::hd_wallet::HD_STORE_LOADED.read(),
                        *WIP_BANNER_DISMISSED.read(),
                        viewing_spectator_board,
                        backup_confirmed,
                        has_local_identity_or_board,
                    )
                } {
                    div { class: "flex-shrink-0 flex items-center justify-between gap-2 bg-warning-bg border-y border-amber-500/45 px-2.5 sm:px-3 py-1 text-[11px] text-warn-fg",
                        p { class: "flex-1 min-w-0 text-center leading-snug",
                            {t("Save your 24-word recovery phrase so you never lose access to your identities.")}
                            " "
                            button {
                                r#type: "button",
                                class: "inline-flex items-center align-middle px-2 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/50 text-warn-fg font-medium transition-colors whitespace-nowrap",
                                onclick: move |_| {
                                    crate::components::device_drawer::open(
                                        crate::components::device_drawer::DeviceTab::Identities,
                                    );
                                },
                                {t("Identities ›")}
                            }
                        }
                        button {
                            r#type: "button",
                            class: "px-1.5 text-warn-fg/80 hover:text-warn-fg rounded flex-shrink-0",
                            title: t("Dismiss notice"),
                            aria_label: t("Dismiss notice"),
                            onclick: move |_| dismiss_backup_banner(),
                            "×"
                        }
                    }
                }
                web_update::WebUpdateModal {}
                crate::components::board_news::BoardNewsBar {}
                // Main content area
                div { class: "flex-1 min-h-0 overflow-hidden flex flex-col",
                    Router::<Route> {}
                }
                toasts::ToastContainer {}
                crate::components::lightbox::Lightbox {}
                crate::components::imageboard_view::IbLightbox {}
                crate::components::media_view::StandaloneShareModal {}
                crate::components::imageboard_view::PowSignalInfoModal {}
                EditBoardModal {}
                MemberInfoModal {}
                CreateBoardModal {}
                AboutModal {}
                crate::components::identity_guide_modal::IdentityGuideModal {}
                crate::components::whats_new_modal::WhatsNewModal {}
                crate::components::independent_site_modal::IndependentSiteModal {}
                crate::components::fork_modal::ForkForumModal {}
                crate::components::bookmarks_modal::BookmarksModal {}
                crate::components::proof_verifier_modal::ProofVerifierModal {}
                crate::components::attestation_modal::AttestationModal {}
                crate::components::mod_overlay_modal::ModOverlayModal {}
                crate::components::mod_overlay_modal::IbModOverlayModal {}
                crate::components::mod_overlay_modal::PostRedactionModal {}
                crate::components::members::GlobalExportIdentityModal {}
                crate::components::device_drawer::DeviceDrawer {}
                crate::components::confirm_modal::ConfirmModal {}
                crate::components::open_join_modal::OpenJoinModal {}
                crate::components::backup_nudge::BackupNudgeModal {}
                DocumentTitleUpdater {}
            }
        }
    }
}

/// Compact classic-forum footer placed at the bottom of scrollable views:
/// `[logo] Fora – [● Connected] – About – [Theme ▾] – [Language ▾]`.
#[component]
pub fn AppFooter() -> Element {
    let mut open = use_signal(|| false);
    let mut lang_open = use_signal(|| false);
    let mut width_open = use_signal(|| false);
    let mut custom_width_input = use_signal(|| match *READING_WIDTH.peek() {
        ReadingWidth::Custom(px) => px.to_string(),
        _ => "1200".to_string(),
    });
    let current = *APP_THEME.read();
    let current_width = *READING_WIDTH.read();
    let is_dark = current.is_dark();
    let current_lang_pref = *crate::i18n::LANGUAGE_PREF.read();
    let resolved_locale = current_lang_pref.resolve();
    let sync_status = SYNC_STATUS.read().clone();
    let footer_version = {
        let wc = env!("WEB_CONTAINER_VERSION");
        if !wc.is_empty() {
            format!("v{wc}")
        } else {
            format!("v{}", env!("CARGO_PKG_VERSION"))
        }
    };

    rsx! {
        footer { class: "mt-auto flex-shrink-0 w-full border-t border-border/60 bg-bg/60 px-2 sm:px-4 py-3 text-xs text-text-muted",
            div { class: "flex flex-wrap items-center justify-center gap-1.5 sm:gap-2",
                button {
                    r#type: "button",
                    class: "inline-flex items-center gap-1 sm:gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-border bg-panel hover:bg-surface hover:border-accent/50 text-text font-medium transition-colors cursor-pointer",
                    title: t("About"),
                    aria_label: t("About"),
                    onclick: move |_| *ABOUT_MODAL.write() = true,
                    img {
                        src: crate::util::site_asset_url("fora_logo.svg"),
                        class: "w-3.5 h-3.5 flex-shrink-0",
                        alt: "",
                    }
                    span { class: "inline-flex items-baseline gap-1 leading-none",
                        span { "Fora" }
                        span { class: "text-text-muted tabular-nums text-[11px]", "· {footer_version}" }
                    }
                }
                span { class: "hidden sm:inline text-border", "–" }
                a {
                    href: "{crate::util::links::fora_project_chat_href()}",
                    target: "_blank",
                    rel: "noopener noreferrer",
                    class: "inline-flex items-center gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-border bg-panel hover:bg-surface hover:border-accent/50 text-text font-medium transition-colors",
                    title: t("Fora Chat (River)"),
                    aria_label: t("Fora Chat"),
                    crate::components::icons::Ld {
                        icon: dioxus_free_icons::icons::ld_icons::LdMessagesSquare,
                        size: 13,
                        class: "text-accent flex-shrink-0",
                    }
                    span { class: "hidden sm:inline", {t("Fora Chat")} }
                }
                span { class: "hidden sm:inline text-border", "–" }
                match sync_status {
                    SynchronizerStatus::Connected => rsx! {
                        span {
                            class: "inline-flex items-center gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-icon-success/35 bg-icon-success/10 text-icon-success font-medium",
                            role: "status",
                            aria_live: "polite",
                            title: t("Connected to Freenet node"),
                            aria_label: t("Connected"),
                            span {
                                class: "w-2 h-2 rounded-full bg-icon-success flex-shrink-0",
                                style: if is_dark {
                                    "box-shadow: 0 0 6px var(--theme-icon-success);"
                                } else {
                                    ""
                                },
                            }
                            span { class: "sm:hidden inline-flex items-center",
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdWifi,
                                    size: 13,
                                }
                            }
                            span { class: "hidden sm:inline", {t("Connected")} }
                        }
                    },
                    SynchronizerStatus::Connecting => rsx! {
                        span {
                            class: "inline-flex items-center gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-icon-warn/35 bg-icon-warn/10 text-icon-warn font-medium",
                            role: "status",
                            aria_live: "polite",
                            title: t("Connecting to Freenet node…"),
                            aria_label: t("Connecting…"),
                            span {
                                class: "w-2 h-2 rounded-full bg-icon-warn animate-pulse flex-shrink-0",
                                style: if is_dark {
                                    "box-shadow: 0 0 6px var(--theme-icon-warn);"
                                } else {
                                    ""
                                },
                            }
                            span { class: "sm:hidden inline-flex items-center",
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdWifi,
                                    size: 13,
                                }
                            }
                            span { class: "hidden sm:inline", {t("Connecting…")} }
                        }
                    },
                    SynchronizerStatus::Disconnected => rsx! {
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-icon-danger/35 bg-icon-danger/10 hover:bg-icon-danger/20 text-icon-danger font-medium transition-colors cursor-pointer",
                            role: "status",
                            aria_live: "polite",
                            title: t("Disconnected from Freenet node. Click to reconnect."),
                            aria_label: t("Disconnected"),
                            onclick: move |_| {
                                let _ = SYNCHRONIZER
                                    .peek()
                                    .get_message_sender()
                                    .unbounded_send(SynchronizerMessage::Connect);
                            },
                            span { class: "w-2 h-2 rounded-full bg-icon-danger flex-shrink-0" }
                            span { class: "sm:hidden inline-flex items-center",
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdWifiOff,
                                    size: 13,
                                }
                            }
                            span { class: "hidden sm:inline", {t("Disconnected")} }
                        }
                    },
                    SynchronizerStatus::Error(err) => rsx! {
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-icon-danger/35 bg-icon-danger/10 hover:bg-icon-danger/20 text-icon-danger font-medium transition-colors cursor-pointer",
                            role: "status",
                            aria_live: "polite",
                            title: tf(
                                "Freenet node connection error: {error}. Click to retry.",
                                &[("error", &err)],
                            ),
                            aria_label: t("Connection error"),
                            onclick: move |_| {
                                let _ = SYNCHRONIZER
                                    .peek()
                                    .get_message_sender()
                                    .unbounded_send(SynchronizerMessage::Connect);
                            },
                            span { class: "w-2 h-2 rounded-full bg-icon-danger flex-shrink-0" }
                            span { class: "sm:hidden inline-flex items-center",
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdWifiOff,
                                    size: 13,
                                }
                            }
                            span { class: "hidden sm:inline", {t("Connection error")} }
                        }
                    },
                }
                span { class: "hidden sm:inline text-border", "–" }
                div { class: "relative inline-block",
                    if *open.read() {
                        div {
                            class: "fixed inset-0 z-40",
                            onclick: move |_| open.set(false),
                        }
                        div {
                            class: "fixed left-1/2 -translate-x-1/2 bottom-12 z-50 w-60 max-w-[calc(100vw-1.5rem)] max-h-[min(24rem,calc(100dvh-4.5rem))] overflow-y-auto rounded-xl border border-border bg-panel shadow-2xl p-2.5 space-y-2 text-xs text-start",
                            onclick: move |evt| evt.stop_propagation(),
                            div { class: "space-y-1",
                                div { class: "px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-text-muted",
                                    {t("Dark Hacker")}
                                }
                                for theme in AppTheme::DARK {
                                    {
                                        let (bg_sw, ac_sw) = theme.swatches();
                                        let selected = theme == current;
                                        rsx! {
                                            button {
                                                key: "{theme.code()}",
                                                r#type: "button",
                                                class: if selected {
                                                    "w-full flex items-center gap-2 px-2 py-1.5 rounded-lg bg-accent-soft border border-accent text-text font-semibold text-start"
                                                } else {
                                                    "w-full flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-surface text-text text-start transition-colors"
                                                },
                                                onclick: move |_| {
                                                    set_app_theme(theme);
                                                    open.set(false);
                                                },
                                                span { class: "inline-flex items-center gap-0.5 flex-shrink-0",
                                                    span {
                                                        class: "w-3 h-3 rounded-sm border border-border",
                                                        style: "background-color: {bg_sw};",
                                                    }
                                                    span {
                                                        class: "w-3 h-3 rounded-sm border border-border",
                                                        style: "background-color: {ac_sw};",
                                                    }
                                                }
                                                span { class: "truncate", "{theme.label()}" }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "border-t border-border pt-2 space-y-1",
                                div { class: "px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-text-muted",
                                    {t("Light Themes")}
                                }
                                for theme in AppTheme::LIGHT {
                                    {
                                        let (bg_sw, ac_sw) = theme.swatches();
                                        let selected = theme == current;
                                        rsx! {
                                            button {
                                                key: "{theme.code()}",
                                                r#type: "button",
                                                class: if selected {
                                                    "w-full flex items-center gap-2 px-2 py-1.5 rounded-lg bg-accent-soft border border-accent text-text font-semibold text-start"
                                                } else {
                                                    "w-full flex items-center gap-2 px-2 py-1.5 rounded-lg hover:bg-surface text-text text-start transition-colors"
                                                },
                                                onclick: move |_| {
                                                    set_app_theme(theme);
                                                    open.set(false);
                                                },
                                                span { class: "inline-flex items-center gap-0.5 flex-shrink-0",
                                                    span {
                                                        class: "w-3 h-3 rounded-sm border border-border",
                                                        style: "background-color: {bg_sw};",
                                                    }
                                                    span {
                                                        class: "w-3 h-3 rounded-sm border border-border",
                                                        style: "background-color: {ac_sw};",
                                                    }
                                                }
                                                span { class: "truncate", "{theme.label()}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    {
                        let (cur_bg_sw, cur_ac_sw) = current.swatches();
                        let theme_label = format!("{} ({})", t("Choose theme"), current.short_label());
                        rsx! {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-border bg-panel hover:bg-surface text-text font-medium transition-colors",
                                title: "{theme_label}",
                                aria_label: "{theme_label}",
                                onclick: move |_| {
                                    let next = !*open.peek();
                                    open.set(next);
                                    if next {
                                        lang_open.set(false);
                                        width_open.set(false);
                                    }
                                },
                                // Mobile: show only the two theme color swatches (bg + accent).
                                span { class: "inline-flex sm:hidden items-center gap-0.5 flex-shrink-0",
                                    span {
                                        class: "w-3 h-3 rounded-sm border border-border",
                                        style: "background-color: {cur_bg_sw};",
                                    }
                                    span {
                                        class: "w-3 h-3 rounded-sm border border-border",
                                        style: "background-color: {cur_ac_sw};",
                                    }
                                }
                                // Desktop: keep mode icon + short theme label.
                                span { class: "hidden sm:inline-flex items-center gap-1.5",
                                    if current.is_dark() {
                                        crate::components::icons::Ld {
                                            icon: dioxus_free_icons::icons::ld_icons::LdMoon,
                                            size: 13,
                                            class: "text-accent",
                                        }
                                    } else {
                                        crate::components::icons::Ld {
                                            icon: dioxus_free_icons::icons::ld_icons::LdSun,
                                            size: 13,
                                            class: "text-accent",
                                        }
                                    }
                                    span { "{current.short_label()}" }
                                }
                            }
                        }
                    }
                }
                span { class: "hidden sm:inline text-border", "–" }
                div { class: "relative inline-block",
                    if *lang_open.read() {
                        div {
                            class: "fixed inset-0 z-40",
                            onclick: move |_| lang_open.set(false),
                        }
                        div {
                            class: "fixed left-1/2 -translate-x-1/2 bottom-12 z-50 w-56 max-w-[calc(100vw-1.5rem)] max-h-[min(20rem,calc(100dvh-4.5rem))] overflow-y-auto rounded-xl border border-border bg-panel shadow-2xl p-2 space-y-1 text-xs text-start",
                            onclick: move |evt| evt.stop_propagation(),
                            div { class: "px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-text-muted",
                                {t("Language")}
                            }
                            button {
                                r#type: "button",
                                class: if current_lang_pref == crate::i18n::LanguagePref::Auto {
                                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg bg-accent-soft border border-accent text-text font-semibold text-start"
                                } else {
                                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg hover:bg-surface text-text text-start transition-colors"
                                },
                                onclick: move |_| {
                                    set_language_pref(crate::i18n::LanguagePref::Auto);
                                    lang_open.set(false);
                                },
                                span { class: "truncate", {t("Auto (Browser)")} }
                                span { class: "text-[10px] text-text-muted font-mono flex-shrink-0",
                                    "{crate::i18n::detect_browser_locale().code()}"
                                }
                            }
                            div { class: "border-t border-border my-1" }
                            for loc in crate::i18n::Locale::ALL {
                                {
                                    let selected = current_lang_pref == crate::i18n::LanguagePref::Explicit(loc);
                                    rsx! {
                                        button {
                                            key: "{loc.code()}",
                                            r#type: "button",
                                            class: if selected {
                                                "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg bg-accent-soft border border-accent text-text font-semibold text-start"
                                            } else {
                                                "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg hover:bg-surface text-text text-start transition-colors"
                                            },
                                            onclick: move |_| {
                                                set_language_pref(crate::i18n::LanguagePref::Explicit(loc));
                                                lang_open.set(false);
                                            },
                                            span { class: "truncate", "{loc.native_name()}" }
                                            span { class: "text-[10px] text-text-muted font-mono flex-shrink-0", "{loc.code()}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1 sm:gap-1.5 h-6 px-2 sm:px-2.5 rounded-full border border-border bg-panel hover:bg-surface text-text font-medium transition-colors",
                        title: format!("{} ({})", t("Choose language"), resolved_locale.native_name()),
                        aria_label: t("Choose language"),
                        onclick: move |_| {
                            let next = !*lang_open.peek();
                            lang_open.set(next);
                            if next {
                                open.set(false);
                                width_open.set(false);
                            }
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdGlobe,
                            size: 13,
                            class: "text-accent",
                        }
                        span { "{resolved_locale.code()}" }
                    }
                }
                // Desktop-only reading width selector (hidden on mobile; also available in This Device drawer).
                span { class: "hidden md:inline text-border", "–" }
                div { class: "hidden md:inline-block relative",
                    if *width_open.read() {
                        div {
                            class: "fixed inset-0 z-40",
                            onclick: move |_| width_open.set(false),
                        }
                        div {
                            class: "fixed left-1/2 -translate-x-1/2 bottom-12 z-50 w-64 max-w-[calc(100vw-1.5rem)] rounded-xl border border-border bg-panel shadow-2xl p-2.5 space-y-2 text-xs text-start",
                            onclick: move |evt| evt.stop_propagation(),
                            div { class: "px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-text-muted",
                                {t("Reading width")}
                            }
                            div { class: "space-y-1",
                                for preset in ReadingWidth::PRESETS {
                                    {
                                        let selected = preset == current_width;
                                        rsx! {
                                            button {
                                                key: "{preset.storage_value()}",
                                                r#type: "button",
                                                class: if selected {
                                                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg bg-accent-soft border border-accent text-text font-semibold text-start"
                                                } else {
                                                    "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg hover:bg-surface text-text text-start transition-colors"
                                                },
                                                onclick: move |_| {
                                                    set_reading_width(preset);
                                                    width_open.set(false);
                                                },
                                                span { class: "truncate", "{preset.preset_label()}" }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "border-t border-border pt-2 space-y-1.5",
                                label {
                                    class: "block px-1 text-[11px] font-medium text-text-muted",
                                    r#for: "footer-custom-width-input",
                                    {t("Custom width (px)")}
                                }
                                div { class: "flex items-center gap-1.5",
                                    input {
                                        id: "footer-custom-width-input",
                                        name: "custom-width-px",
                                        r#type: "number",
                                        min: "{ReadingWidth::MIN_CUSTOM_PX}",
                                        max: "{ReadingWidth::MAX_CUSTOM_PX}",
                                        step: "20",
                                        class: "flex-1 min-w-0 px-2 py-1 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                                        placeholder: "1200",
                                        value: "{custom_width_input}",
                                        oninput: move |evt| custom_width_input.set(evt.value()),
                                        onkeydown: move |evt| {
                                            if evt.key() == Key::Enter {
                                                let raw = custom_width_input.peek().clone();
                                                if let Some(px) = ReadingWidth::parse_custom_px(&raw) {
                                                    custom_width_input.set(px.to_string());
                                                    set_reading_width(ReadingWidth::custom(px));
                                                    width_open.set(false);
                                                }
                                            }
                                        },
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-2.5 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors flex-shrink-0",
                                        onclick: move |_| {
                                            let raw = custom_width_input.peek().clone();
                                            if let Some(px) = ReadingWidth::parse_custom_px(&raw) {
                                                custom_width_input.set(px.to_string());
                                                set_reading_width(ReadingWidth::custom(px));
                                                width_open.set(false);
                                            }
                                        },
                                        {t("Apply")}
                                    }
                                }
                                p { class: "px-1 text-[10px] text-text-muted",
                                    {tf("Range: {min}–{max} px", &[
                                        ("min", &ReadingWidth::MIN_CUSTOM_PX.to_string()),
                                        ("max", &ReadingWidth::MAX_CUSTOM_PX.to_string()),
                                    ])}
                                }
                            }
                        }
                    }
                    {
                        let width_title = format!("{} ({})", t("Reading width"), current_width.short_label());
                        rsx! {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 h-6 px-2.5 rounded-full border border-border bg-panel hover:bg-surface text-text font-medium transition-colors",
                                title: "{width_title}",
                                aria_label: "{width_title}",
                                onclick: move |_| {
                                    let next = !*width_open.peek();
                                    if next {
                                        if let ReadingWidth::Custom(px) = *READING_WIDTH.peek() {
                                            custom_width_input.set(px.to_string());
                                        }
                                        open.set(false);
                                        lang_open.set(false);
                                    }
                                    width_open.set(next);
                                },
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdColumns2,
                                    size: 13,
                                    class: "text-accent",
                                }
                                span { "{current_width.short_label()}" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Route component when no specific board is selected: Explore is the default homepage.
#[component]
fn Home() -> Element {
    rsx! {
        crate::components::explore_view::ExploreView {}
    }
}

#[component]
fn Explore() -> Element {
    rsx! {
        crate::components::explore_view::ExploreView {}
    }
}

#[component]
fn ImageboardsBeta() -> Element {
    rsx! {
        crate::components::imageboard_view::ImageboardsBetaView {}
    }
}

#[component]
fn ImageboardBoard(board_id: String) -> Element {
    rsx! {
        crate::components::imageboard_view::ImageboardBoardView { board_id }
    }
}

#[component]
fn ImageboardThread(board_id: String, thread_id: String) -> Element {
    rsx! {
        crate::components::imageboard_view::ImageboardThreadView { board_id, thread_id }
    }
}

#[component]
fn Media() -> Element {
    rsx! {
        crate::components::media_view::MediaView {}
    }
}

#[component]
fn MediaSave(payload: String) -> Element {
    let mut handled = use_signal(|| false);
    use_effect(move || {
        if *handled.peek() {
            return;
        }
        handled.set(true);
        match crate::util::media_share::decode_save_media_payload(&payload) {
            Ok(rec) => {
                crate::util::media_share::record_media_share(rec);
                crate::components::app::toasts::show(t("Saved to your Media list."));
            }
            Err(err) => {
                crate::components::app::toasts::show_error(err);
            }
        }
        navigate_hash("/media");
    });
    rsx! {
        div { class: "flex-1 min-h-0 flex items-center justify-center p-6 text-xs text-text-muted",
            {t("Saving to your Media list…")}
        }
    }
}

#[component]
fn Feed() -> Element {
    rsx! {
        crate::components::feed_view::FeedView {}
    }
}

/// Hidden developer route: enable the topic-contract layout for boards created
/// from this session. The shell bridges the hash into the app iframe, so this
/// works without changing the web container.
/// Test-only entry point: disables legacy delegate migration for this device
/// and offers the same reset as the board-not-found page.
#[component]
fn TestReset() -> Element {
    #[cfg(not(any(debug_assertions, feature = "example-data")))]
    {
        let nav = navigator();
        use_effect(move || {
            nav.replace(Route::Home);
        });
        return rsx! {};
    }
    #[cfg(any(debug_assertions, feature = "example-data"))]
    rsx! {
        div { class: "min-h-screen flex items-center justify-center p-6",
            button {
                r#type: "button",
                class: "px-4 py-2 border border-red-500/50 text-red-400 hover:bg-red-500/10 rounded-lg",
                onclick: move |_| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if let Some(window) = web_sys::window() {
                            if let Ok(Some(storage)) = window.local_storage() {
                                let _ = storage.set_item("fora-skip-legacy", "1");
                            }
                        }
                    }
                    crate::util::reset::confirm_and_reset(true);
                },
                "Reset local data"
            }
        }
    }
}

/// Test-only: drop the cached extra section pages so the next reload loads
/// them from the node on demand.
#[component]
fn TestClearSectionPages() -> Element {
    #[cfg(not(any(debug_assertions, feature = "example-data")))]
    {
        let nav = navigator();
        use_effect(move || {
            nav.replace(Route::Home);
        });
        return rsx! {};
    }
    #[cfg(any(debug_assertions, feature = "example-data"))]
    {
        let mut done = use_signal(|| false);
        use_effect(move || {
            if *done.read() {
                return;
            }
            done.set(true);
            spawn(async move {
                crate::components::app::section_contract::clear_extra_pages().await;
                #[cfg(target_arch = "wasm32")]
                if let Some(root) = web_sys::window()
                    .and_then(|window| window.document())
                    .and_then(|document| document.document_element())
                {
                    let _ = root.set_attribute("data-section-pages-cleared", "1");
                }
            });
        });
        rsx! {
            div { class: "min-h-screen flex items-center justify-center p-6 text-text-muted",
                "Cleared cached section pages."
            }
        }
    }
}

#[component]
fn EnableSections() -> Element {
    let navigator = navigator();
    let mut done = use_signal(|| false);
    use_effect(move || {
        if *done.read() || !*BOARDS_LOADED.read() {
            return;
        }
        done.set(true);
        BOARDS.with_mut(|boards| {
            boards.client_features.topic_boards = true;
        });
        info!("Section-sharded topic boards enabled from the developer route");
        navigator.push(Route::Home);
    });
    rsx! {
        div { class: "min-h-screen flex items-center justify-center p-6 text-text-muted",
            "Enabling section forums…"
        }
    }
}

#[component]
fn EnableSectionsPage(page_size: u32) -> Element {
    #[cfg(not(any(debug_assertions, feature = "example-data")))]
    {
        let _ = page_size;
        let nav = navigator();
        use_effect(move || {
            nav.replace(Route::Home);
        });
        return rsx! {};
    }
    #[cfg(any(debug_assertions, feature = "example-data"))]
    {
        let navigator = navigator();
        let mut done = use_signal(|| false);
        use_effect(move || {
            if *done.read() || !*BOARDS_LOADED.read() {
                return;
            }
            done.set(true);
            BOARDS.with_mut(|boards| {
                boards.client_features.topic_boards = true;
            });
            let size = page_size.max(1);
            crate::components::app::section_contract::TOPIC_PAGE_SIZE
                .with_mut(|value| *value = size as usize);
            // Test hook: the shell does not forward the outer query to the app
            // iframe, so tests confirm the route ran through this attribute.
            #[cfg(target_arch = "wasm32")]
            if let Some(root) = web_sys::window()
                .and_then(|window| window.document())
                .and_then(|document| document.document_element())
            {
                let _ = root.set_attribute("data-topic-page-size", &size.to_string());
            }
            info!("Section-sharded topic boards enabled with page size {size}");
            navigator.push(Route::Home);
        });
        rsx! {
            div { class: "min-h-screen flex items-center justify-center p-6 text-text-muted",
                "Enabling section forums."
            }
        }
    }
}

#[component]
fn EnableTopics() -> Element {
    let navigator = navigator();
    let mut done = use_signal(|| false);
    use_effect(move || {
        if *done.read() || !*BOARDS_LOADED.read() {
            return;
        }
        done.set(true);
        BOARDS.with_mut(|boards| {
            boards.client_features.topic_boards = true;
        });
        info!("Topic-contract boards enabled from the developer route");
        navigator.push(Route::Home);
    });
    rsx! {
        div { class: "min-h-screen flex items-center justify-center p-6 text-text-muted",
            "Enabling topic forums…"
        }
    }
}

/// Reusable invite link screen.
#[component]
pub fn JoinBoard(token: String) -> Element {
    rsx! {
        crate::components::join_screen::JoinScreen { token }
    }
}

/// DM join link: register the conversation, verify the invite token and add
/// the local identity as a member.
#[component]
fn DmJoin(
    contract_id: ReadSignal<String>,
    token: ReadSignal<String>,
    key_version: ReadSignal<String>,
    key_b58: ReadSignal<String>,
) -> Element {
    let nav = navigator();
    let mut started_key = use_signal(|| None::<String>);
    let mut join_error = use_signal(|| None::<String>);

    use_effect(move || {
        let current_key = format!(
            "{}/{}/{}/{}",
            contract_id.read(),
            token.read(),
            key_version.read(),
            key_b58.read()
        );
        if started_key.peek().as_deref() == Some(current_key.as_str()) {
            return;
        }
        started_key.set(Some(current_key.clone()));
        join_error.set(None);
        let href = web_sys::window()
            .and_then(|window| window.location().href().ok())
            .unwrap_or_default();
        match dm_contract::parse_join_link(&href) {
            Ok(parsed) => {
                let expected_key = current_key;
                spawn(async move {
                    match dm_contract::join_from_link(
                        parsed.contract_id,
                        parsed.token,
                        parsed.key_version,
                        parsed.key,
                    )
                    .await
                    {
                        Ok(_) => {
                            if started_key.peek().as_deref() != Some(expected_key.as_str()) {
                                return;
                            }
                            let _ = dm_contract::subscribe_conversation(parsed.contract_id).await;
                            *DM_SELECTED.write() = Some(parsed.contract_id);
                            if CURRENT_BOARD.peek().owner_key.is_none() {
                                let fallback_board = {
                                    let boards = BOARDS.peek();
                                    boards
                                        .current_board_key
                                        .filter(|k| boards.map.contains_key(k))
                                        .or_else(|| {
                                            boards
                                                .map
                                                .keys()
                                                .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
                                                .copied()
                                        })
                                };
                                if let Some(board_key) = fallback_board {
                                    select_board(Some(board_key));
                                }
                            }
                            if CURRENT_BOARD.peek().owner_key.is_some() {
                                dm_inbox_contract::navigate_to_messages_page();
                            } else {
                                nav.replace(Route::Home);
                            }
                        }
                        Err(err) => {
                            if started_key.peek().as_deref() != Some(expected_key.as_str()) {
                                return;
                            }
                            toasts::show_error(tf(
                                "Could not open direct message: {err}",
                                &[("err", &err)],
                            ));
                            join_error.set(Some(err));
                        }
                    }
                });
            }
            Err(err) => {
                toasts::show_error(tf("Invalid direct message link: {err}", &[("err", &err)]));
                join_error.set(Some(err));
            }
        }
    });

    let err_msg = join_error.read().clone();
    rsx! {
        div { class: "flex-1 flex flex-col items-center justify-center px-6 py-10 text-text-muted gap-4 text-center",
            if let Some(error) = err_msg {
                p { class: "text-sm text-red-400 max-w-md",
                    {tf("Could not open direct message: {error}", &[("error", &error)])}
                }
                button {
                    r#type: "button",
                    class: "px-4 py-2 rounded-lg bg-surface hover:bg-surface-hover text-text text-sm transition-colors",
                    onclick: move |_| {
                        nav.replace(Route::Home);
                    },
                    {t("Back")}
                }
            } else {
                p { class: "text-sm", {t("Opening Messages…")} }
            }
        }
    }
}

/// Route component: open a public board in read-only mode, without joining.
#[component]
fn ViewOnly(board_id: ReadSignal<String>) -> Element {
    let mut problem = use_signal(|| None::<String>);
    let mut last_board_id = use_signal(|| None::<String>);
    let mut opened = use_signal(|| false);

    use_effect(move || {
        let current_id = board_id.read().clone();
        if last_board_id.peek().as_deref() == Some(current_id.as_str()) {
            return;
        }
        last_board_id.set(Some(current_id.clone()));
        problem.set(None);
        opened.set(false);
        let Ok(bytes) = bs58::decode(&current_id).into_vec() else {
            problem.set(Some(t("This forum link is not valid.")));
            return;
        };
        let Ok(raw) = <[u8; 32]>::try_from(bytes.as_slice()) else {
            problem.set(Some(t("This forum link is not valid.")));
            return;
        };
        let owner_key = KeySetId::from_bytes(raw);
        match crate::util::spectator::open_spectator_board(owner_key) {
            // Stay on the /view route. Changing the hash made the app effect
            // race the route and fall back to Home before the board rendered.
            Ok(()) => opened.set(true),
            Err(error) => problem.set(Some(error)),
        }
    });

    let current_board_id = board_id.read().clone();
    rsx! {
        if let Some(error) = problem.read().as_ref() {
            div { class: "flex items-center justify-center min-h-screen p-6",
                p { class: "text-red-300", "{error}" }
            }
        } else if *opened.read() {
            BoardGate { board_id: current_board_id.clone(), BoardPosts { board_id: current_board_id } }
        } else {
            div { class: "flex items-center justify-center min-h-screen p-6",
                p { class: "text-text-muted", {t("Opening the forum in read-only mode...")} }
            }
        }
    }
}

/// Route component: open a specific public discussion directly in read-only
/// preview mode (`/view/:board_id/topic/:topic_id`).
#[component]
fn ViewOnlyTopic(board_id: ReadSignal<String>, topic_id: String) -> Element {
    let mut problem = use_signal(|| None::<String>);
    let mut last_board_id = use_signal(|| None::<String>);
    let mut opened = use_signal(|| false);

    use_effect(move || {
        let current_id = board_id.read().clone();
        if last_board_id.peek().as_deref() == Some(current_id.as_str()) {
            return;
        }
        last_board_id.set(Some(current_id.clone()));
        problem.set(None);
        opened.set(false);
        let Ok(bytes) = bs58::decode(&current_id).into_vec() else {
            problem.set(Some(t("This forum link is not valid.")));
            return;
        };
        let Ok(raw) = <[u8; 32]>::try_from(bytes.as_slice()) else {
            problem.set(Some(t("This forum link is not valid.")));
            return;
        };
        let owner_key = KeySetId::from_bytes(raw);
        match crate::util::spectator::open_spectator_board(owner_key) {
            Ok(()) => opened.set(true),
            Err(error) => problem.set(Some(error)),
        }
    });

    let current_board_id = board_id.read().clone();
    rsx! {
        if let Some(error) = problem.read().as_ref() {
            div { class: "flex items-center justify-center min-h-screen p-6",
                p { class: "text-red-300", "{error}" }
            }
        } else if *opened.read() {
            BoardGate {
                board_id: current_board_id.clone(),
                Topic { board_id: current_board_id, topic_id }
            }
        } else {
            div { class: "flex items-center justify-center min-h-screen p-6",
                p { class: "text-text-muted", {t("Opening discussion in read-only mode...")} }
            }
        }
    }
}

/// Route component for handling invitations
#[component]
fn Invite(invite_code: ReadSignal<String>) -> Element {
    let invitation = use_memo(move || Invitation::from_encoded_string(&invite_code.read()).ok());

    match invitation() {
        Some(inv) => rsx! {
            ReceiveInvitationModal { invitation: inv }
        },
        None => rsx! {
            div { class: "flex-1 flex flex-col items-center justify-center p-8 text-center",
                h1 { class: "text-2xl font-bold text-text mb-4", {t("Invalid Invitation")} }
                p { class: "text-text-muted mb-6", {t("The invitation link appears to be invalid or corrupted.")} }
                button {
                    r#type: "button",
                    class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white rounded-lg transition-colors inline-block",
                    onclick: move |_| {
                        if let Some(win) = web_sys::window() {
                            let _ = win.location().set_hash("/");
                        }
                    },
                    {t("Go to Home")}
                }
            }
        },
    }
}

/// Guard for board routes - returns Some(Element) if board not found, None if OK
#[component]
fn BoardGate(board_id: ReadSignal<String>, children: Element) -> Element {
    // Resolve the route id (which may be the current owner or the visible
    // profile) to the BOARDS map key after render.
    use_effect(move || {
        // Subscribe to the map explicitly: the route may be resolved before
        // the delegate load finishes, and the effect must run again once the
        // board data arrives.
        let _ = BOARDS.read().map.len();
        let id = board_id.read().clone();
        if let Some(key) = parse_board_key(&id) {
            select_board(Some(key));
        }
    });

    // The route may name the founding board key, the current owner key or the
    // visible profile key. Check the route against the map directly as well as
    // CURRENT_BOARD so a selection made before the delegate load finishes does
    // not leave the gate on "Loading board…".
    let exists = use_memo(move || {
        let id = board_id.read().clone();
        let Some(route_key) = parse_board_key(&id) else {
            return false;
        };
        let boards = BOARDS.read();
        if CURRENT_BOARD.read().owner_key == Some(route_key) && boards.map.contains_key(&route_key)
        {
            return true;
        }
        boards.map.iter().any(|(map_key, board)| {
            *map_key == route_key
                || board.owner_vk == route_key
                || KeySetId::from(board.current_owner_id()) == route_key
        })
    });
    let boards_loaded = *crate::components::app::BOARDS_LOADED.read();
    // A private board can be in the map with no usable key after a reload if
    // the active profile has no recipient blob. Showing the board would render
    // sealed content as empty; offer a way to switch profile instead.
    let key_missing = use_memo(move || {
        let Some(key) = CURRENT_BOARD.read().owner_key else {
            return false;
        };
        BOARDS.read()
            .map
            .get(&key)
            .is_some_and(|board| board.is_private() && board.get_secret().is_none())
    });

    if exists() {
        if key_missing() {
            return rsx! {
                div { class: "flex-1 flex flex-col items-center justify-center p-8 text-center",
                    p { class: "text-xl text-text-muted mb-2", {t("Forum key missing")} }
                    p { class: "text-text-muted mb-6 text-sm max-w-md",
                        {t("This private forum is stored on this device, but the active profile cannot open it. Switch to a profile that joined this forum, or ask a key holder to share the key.")}
                    }
                    div { class: "flex gap-2",
                        button {
                            r#type: "button",
                            class: "px-4 py-2 bg-accent hover:bg-accent/80 text-white rounded-lg",
                            onclick: move |_| {
                                crate::components::device_drawer::open(
                                    crate::components::device_drawer::DeviceTab::Identities,
                                );
                            },
                            {t("Open identities")}
                        }
                        button {
                            r#type: "button",
                            class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg",
                            onclick: move |_| {
                                if let Some(window) = window() {
                                    let _ = window.location().set_hash("/");
                                }
                            },
                            {t("Go to Home")}
                        }
                    }
                }
            };
        }
        return children;
    }

    rsx! {
        div { class: "flex-1 flex flex-col items-center justify-center p-8 text-center",
            if boards_loaded {
                p { class: "text-xl text-text-muted mb-2", {t("Forum not found")} }
                p { class: "text-text-muted mb-6 text-sm",
                    {t("This forum is not stored on this device. If you were invited, open the invitation link again.")}
                }
            } else {
                p { class: "text-xl text-text-muted mb-2", {t("Loading forum…")} }
                p { class: "text-text-muted mb-6 text-sm",
                    {t("Waiting for the forum state. It appears in the list above as soon as it is loaded.")}
                }

            }
            button {
                r#type: "button",
                class: "px-4 py-2 bg-accent hover:bg-accent/80 text-white rounded-lg transition-colors inline-block",
                onclick: move |_| {
                    crate::util::reload_app(None);
                },
                {t("Reload")}
            }
            button {
                r#type: "button",
                class: "mt-2 px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors inline-block",
                onclick: move |_| {
                    if let Some(win) = web_sys::window() {
                        let _ = win.location().set_hash("/");
                    }
                },
                {t("Go to Home")}
            }
            button {
                r#type: "button",
                class: "mt-2 px-4 py-2 border border-red-500/50 text-red-400 hover:bg-red-500/10 rounded-lg transition-colors text-sm",
                onclick: move |_| crate::util::reset::confirm_and_reset(true),
                {t("Reset local data")}
            }
            p { class: "text-xs text-text-muted mt-3 max-w-md",
                {t("Clears the forums and image data stored on this device. The forums stay online; you need their identity token to come back.")}
            }
        }
    }
}

fn parse_board_key(board_id: &str) -> Option<KeySetId> {
    KeySetId::from_base58(board_id).ok()
}
/// Route component for the board home
#[component]
fn Posts(board_id: String) -> Element {
    rsx! { BoardGate { board_id: board_id.clone(), BoardPosts { board_id } } }
}

/// Route component for a single post or topic.
#[component]
fn Post(board_id: String, post_id: String) -> Element {
    rsx! {
        BoardGate {
            board_id: board_id.clone(),
            BoardPost { board_id, post_id }
        }
    }
}

#[component]
fn Topic(board_id: String, topic_id: String) -> Element {
    rsx! {
        BoardGate {
            board_id: board_id.clone(),
            crate::components::topic_view::TopicView { board_id, topic_id }
        }
    }
}

#[component]
fn EphemeralTopic(board_id: String, topic_id: String) -> Element {
    rsx! {
        BoardGate {
            board_id: board_id.clone(),
            crate::components::ephemeral_topic_view::EphemeralTopicView { board_id, topic_id }
        }
    }
}

/// The board home always uses the section-sharded topic index view.
#[component]
fn BoardPosts(board_id: String, #[props(default)] initial_section_id: Option<String>) -> Element {
    rsx! {
        crate::components::topic_index_view::TopicIndexView {
            board_id,
            initial_section_id,
        }
    }
}

#[component]
fn BoardPost(board_id: String, post_id: String) -> Element {
    rsx! {
        crate::components::topic_view::TopicView {
            board_id,
            topic_id: post_id
        }
    }
}

/// Category/section route: opens the topic index filtered directly to `category_id`.
#[component]
fn PostsInCategory(board_id: String, category_id: String) -> Element {
    rsx! {
        BoardGate {
            board_id: board_id.clone(),
            BoardPosts {
                board_id,
                initial_section_id: Some(category_id),
            }
        }
    }
}

/// Route component for local search
#[component]
fn Search(board_id: String) -> Element {
    rsx! { BoardGate { board_id: board_id.clone(), SearchView {} } }
}

/// Route component for local notifications
#[component]
fn Notifications(board_id: String) -> Element {
    rsx! { BoardGate { board_id: board_id.clone(), NotificationsView {} } }
}

/// Route component for a member profile
#[component]
fn Profile(board_id: String, member_key: String) -> Element {
    rsx! {
        BoardGate {
            board_id: board_id.clone(),
            ProfileView { member_key: member_key.clone() }
        }
    }
}

/// Route component for conversation view
#[component]
fn ConversationView(board_id: String) -> Element {
    rsx! { BoardGate { board_id: board_id.clone(), BoardPosts { board_id } } }
}

/// Route component for admin management view
#[component]
fn Admin(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "admins".to_string() } }
    }
}

/// Admin view, banned users tab
#[component]
fn AdminBanned(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "bans".to_string() } }
    }
}

/// Admin view, moderation queue tab
#[component]
fn AdminModeration(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "moderation".to_string() } }
    }
}

/// Admin view, structure tab
#[component]
fn AdminStructure(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "structure".to_string() } }
    }
}

/// Admin view, audit tab
#[component]
fn AdminAudit(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "audit".to_string() } }
    }
}

/// Legacy purge route: opens the moderation queue.
#[component]
fn AdminPurge(board_id: String, post_id: String) -> Element {
    let _ = post_id;
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "moderation".to_string() } }
    }
}

/// Admin view, roles tab
#[component]
fn AdminRoles(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "roles".to_string() } }
    }
}

/// Admin view, invite links tab
#[component]
fn AdminLinks(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "links".to_string() } }
    }
}

/// Admin view, ownership tab
#[component]
fn AdminOwnership(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "ownership".to_string() } }
    }
}

/// Admin view, board settings tab
#[component]
fn AdminSettings(board_id: String) -> Element {
    rsx! {
        BoardGate { board_id: board_id.clone(), AdminView { tab: "settings".to_string() } }
    }
}

/// Route component for members view
#[component]
fn Members(board_id: String) -> Element {
    rsx! { BoardGate { board_id: board_id.clone(), MembersView {} } }
}

/// Route component for integrated Messages (DM) view
#[component]
fn Messages(board_id: String) -> Element {
    rsx! { BoardGate { board_id: board_id.clone(), MessagesView {} } }
}

/// Route component for 404 not found
#[component]
fn NotFound(route: Vec<String>) -> Element {
    let path = format!("/{}", route.join("/"));
    rsx! {
        div { class: "flex-1 flex flex-col items-center justify-center p-8 text-center",
            h1 { class: "text-6xl font-bold text-text-muted mb-4", "404" }
            p { class: "text-xl text-text mb-2", {t("Page not found")} }
            p { class: "text-text-muted mb-6", {tf("The path \"{path}\" does not exist.", &[("path", &path)])} }
            button {
                r#type: "button",
                class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white rounded-lg transition-colors inline-block",
                onclick: move |_| {
                    if let Some(win) = web_sys::window() {
                        let _ = win.location().set_hash("/");
                    }
                },
                {t("Go to Home")}
            }
        }
    }
}

/// Select a board by any known key and always store the BOARDS map key.
/// The URL, notifications, joins and the owner chain may name the founding
/// board key, the current owner key or the visible profile key; the map is
/// keyed by `BoardData.owner_vk` (the founding board key).
pub fn select_board(board_id: Option<KeySetId>) {
    let Some(vk) = board_id else {
        *CURRENT_BOARD.write() = CurrentBoard { owner_key: None };
        return;
    };
    // Resolve only identities that unambiguously name a board. A profile key
    // can be shared by several boards and resolving it arbitrarily caused
    // selection loops; the founding/current owner keys are unique.
    let resolved = BOARDS
        .read()
        .map
        .iter()
        .filter(|(map_key, board)| {
            **map_key == vk
                || board.owner_sk.as_ref().is_some_and(|sk| sk.key_set_id() == vk)
                || KeySetId::from(board.current_owner_id()) == vk
                || board.owner_vk == vk
        })
        .map(|(map_key, _)| *map_key)
        .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
        .unwrap_or(vk);
    if CURRENT_BOARD.read().owner_key != Some(resolved) {
        *CURRENT_BOARD.write() = CurrentBoard {
            owner_key: Some(resolved),
        };
        let was_archived = BOARDS.with_mut(|boards| {
            boards.current_board_key = Some(resolved);
            boards.is_archived(resolved)
        });
        // Archived boards stay dormant while closed; wake the synchronizer on
        // demand when the user explicitly opens one.
        if was_archived {
            let _ = SYNCHRONIZER
                .peek()
                .get_message_sender()
                .unbounded_send(SynchronizerMessage::ProcessBoards);
        }
    }
    dm_delegate::ensure_identity_for_active_board();
}

/// `?topics=1` turns on the index-board path for boards created in this
/// session. The default stays the legacy message list until the topic UI has
/// full parity.
fn enable_topic_boards_from_query() {
    #[cfg(target_arch = "wasm32")]
    {
        let Some(window) = web_sys::window() else {
            return;
        };
        let Ok(search) = window.location().search() else {
            return;
        };
        if (search.contains("topics=1") || search.contains("sections=1"))
            && !BOARDS.read().client_features.topic_boards
        {
            BOARDS.with_mut(|boards| boards.client_features.topic_boards = true);
            info!("Section-sharded topic boards enabled for new boards");
        }
        // Test and developer hook: keep the page window small so a real-node
        // test can create a second page without thousands of topics.
        for part in search.trim_start_matches('?').split('&') {
            if let Some(value) = part.strip_prefix("pageSize=") {
                if let Ok(size) = value.parse::<usize>() {
                    if size > 0 {
                        crate::components::app::section_contract::TOPIC_PAGE_SIZE
                            .with_mut(|value| *value = size);
                        info!("Topic page size set to {size}");
                    }
                }
            }
        }
    }
}

#[cfg(not(feature = "example-data"))]
fn initial_boards() -> Boards {
    Boards {
        map: std::collections::HashMap::new(),
        current_board_key: None,
        profiles: Vec::new(),
        forgotten_profiles: std::collections::BTreeMap::new(),
        forgotten_hd_profiles: std::collections::BTreeMap::new(),
        archived_hd_profile_names: std::collections::BTreeMap::new(),
        removed: Vec::new(),
        removed_at: std::collections::HashMap::new(),
        joined_at: std::collections::HashMap::new(),
        board_order: Vec::new(),
        archived: Vec::new(),
        client_features: crate::board_data::ClientFeatures::default(),
        migrated_boards: Vec::new(),
        blocked_image_hashes: Vec::new(),
        auto_renew_images: false,
        last_auto_renew_at: 0,
        owned_images: Vec::new(),
    }
}

#[cfg(feature = "example-data")]
fn initial_boards() -> Boards {
    crate::example_data::create_example_boards()
}

pub struct EditBoardModalSignal {
    pub board: Option<KeySetId>,
}

pub struct CreateBoardModalSignal {
    pub show: bool,
    pub prefill_name: Option<String>,
    pub suggested_origin: Option<String>,
}

pub struct MemberInfoModalSignal {
    pub member: Option<MemberId>,
}

/// Gets the authorization token from the window global variable.
/// The Freenet HTTP gateway injects this token into the HTML as:
/// <script>window.__FREENET_AUTH_TOKEN__ = "token_value";</script>
fn get_auth_token_from_window() {
    if let Some(win) = window() {
        match js_sys::Reflect::get(&win, &"__FREENET_AUTH_TOKEN__".into()) {
            Ok(token_value) => {
                if let Some(token) = token_value.as_string() {
                    info!("Found auth token from window global");
                    *AUTH_TOKEN.write() = Some(token);
                } else if token_value.is_undefined() || token_value.is_null() {
                    debug!("Auth token not injected by gateway (running locally?)");
                } else {
                    debug!("Auth token has unexpected type");
                }
            }
            Err(err) => {
                error!("Failed to read auth token from window: {:?}", err);
            }
        }
    }
}

#[cfg(test)]
mod ui_prefs_tests {
    use super::*;

    fn defaults() -> UiPrefsSnapshot {
        UiPrefsSnapshot {
            theme: AppTheme::D1,
            reading_width: ReadingWidth::Auto,
            topics_per_page: 20,
            replies_per_page: 20,
            share_directory_activity: true,
            directory_activity_board_overrides: std::collections::BTreeMap::new(),
            directory_hidden_boards: std::collections::BTreeMap::new(),
            viso_site_contract_id: crate::util::viso::DEFAULT_VISO_SITE_CONTRACT_ID.to_string(),
            board_aliases: std::collections::BTreeMap::new(),
            board_switcher_layout: BoardSwitcherLayout::Dropdown,
            language: crate::i18n::LanguagePref::Auto,
            directory_filters: DirectoryFilterPrefsV1::default(),
            dismissed_board_notices: std::collections::BTreeMap::new(),
            backup_banner_dismissed: false,
            gateway_banner_dismissed: false,
            published_sites: std::collections::BTreeMap::new(),
            last_seen_web_version: None,
            mod_overlay_prefs: std::collections::BTreeMap::new(),
            auto_load_nsfw_boards: std::collections::BTreeSet::new(),
            auto_load_images_boards: std::collections::BTreeSet::new(),
            auto_load_video_max_mb_boards: std::collections::BTreeMap::new(),
            show_section_colors: true,
            starred_forums: std::collections::BTreeMap::new(),
            remembered_deboosted_targets: std::collections::BTreeSet::new(),
        }
    }

    #[test]
    fn persisted_ui_prefs_json_roundtrips() {
        let mut overrides = std::collections::BTreeMap::new();
        overrides.insert("boardA".to_string(), false);
        overrides.insert("boardB".to_string(), true);
        let mut hidden = std::collections::BTreeMap::new();
        hidden.insert("spamBoardId".to_string(), "Spam Forum".to_string());
        let mut aliases = std::collections::BTreeMap::new();
        aliases.insert("boardA".to_string(), "Bitcoin — Friends".to_string());
        let mut ping_pow_overrides = std::collections::BTreeMap::new();
        ping_pow_overrides.insert("boardA".to_string(), 22);
        let mut ping_gk_overrides = std::collections::BTreeMap::new();
        ping_gk_overrides.insert("boardA".to_string(), true);
        ping_gk_overrides.insert("boardB".to_string(), false);
        let mut dismissed_notices = std::collections::BTreeMap::new();
        dismissed_notices.insert("boardA".to_string(), 3);
        let dir_filters = DirectoryFilterPrefsV1 {
            hide_inactive_30d: true,
            pow_signal_filter: true,
            pow_signal_engine: crate::components::app::pow_signal_contract::PowSignalEngine::Blake3,
            weighted_ranking: true,
            max_per_ghostkey: 5,
            min_listing_pow_bits: 22,
            min_listing_ghostkey_usd: 5,
            listing_require_ghostkey: false,
            min_ping_pow_bits: 18,
            min_ping_ghostkey_usd: 1,
            ping_require_ghostkey: false,
            min_matching_pings_30d: 3,
            send_ping_pow_bits: 20,
            send_ping_attach_ghostkey: true,
            board_ping_pow_overrides: ping_pow_overrides,
            board_ping_ghostkey_overrides: ping_gk_overrides,
        };
        let mut published_sites = std::collections::BTreeMap::new();
        published_sites.insert(
            "generic".to_string(),
            crate::util::site_mirror::PublishedSiteRecord {
                contract_id: "SiteMirror123".to_string(),
                container_version: 2,
                source_ui_version: "883".to_string(),
                immutable: false,
                derived_from_seed: true,
                site_title: "My Mirror".to_string(),
                default_forum_id: None,
                updated_at_ms: 1700000000000,
            },
        );
        let snap = UiPrefsSnapshot {
            theme: AppTheme::L2,
            reading_width: ReadingWidth::Compact,
            topics_per_page: 30,
            replies_per_page: 50,
            share_directory_activity: false,
            directory_activity_board_overrides: overrides,
            directory_hidden_boards: hidden,
            viso_site_contract_id: "CustomVisoId123".to_string(),
            board_aliases: aliases,
            board_switcher_layout: BoardSwitcherLayout::Sidebar,
            language: crate::i18n::LanguagePref::Explicit(crate::i18n::Locale::It),
            directory_filters: dir_filters,
            dismissed_board_notices: dismissed_notices,
            backup_banner_dismissed: true,
            gateway_banner_dismissed: true,
            published_sites,
            last_seen_web_version: Some(893),
            mod_overlay_prefs: std::collections::BTreeMap::new(),
            auto_load_nsfw_boards: std::collections::BTreeSet::new(),
            auto_load_images_boards: std::collections::BTreeSet::new(),
            auto_load_video_max_mb_boards: std::collections::BTreeMap::from([(
                "boardA".to_string(),
                2,
            )]),
            show_section_colors: false,
            starred_forums: std::collections::BTreeMap::from([(
                "starredBoardId".to_string(),
                "Saved Forum".to_string(),
            )]),
            remembered_deboosted_targets: std::collections::BTreeSet::from([
                "ib:blake3:TestTarget123".to_string(),
            ]),
        };
        let bytes = freenet_stdlib::prelude::serde_json::to_vec(&snap.to_persisted()).unwrap();
        let decoded: PersistedUiPrefs =
            freenet_stdlib::prelude::serde_json::from_slice(&bytes).unwrap();
        let (restored, should_persist) = merge_ui_prefs(defaults(), Some(decoded), 0);
        assert_eq!(restored, snap);
        assert!(!should_persist);
    }

    #[test]
    fn merge_ui_prefs_preserves_pre_load_user_changes_and_requests_persist() {
        let current = UiPrefsSnapshot {
            theme: AppTheme::L1,
            reading_width: ReadingWidth::Auto,
            topics_per_page: 20,
            replies_per_page: 20,
            share_directory_activity: true,
            directory_activity_board_overrides: std::collections::BTreeMap::new(),
            directory_hidden_boards: std::collections::BTreeMap::new(),
            viso_site_contract_id: crate::util::viso::DEFAULT_VISO_SITE_CONTRACT_ID.to_string(),
            board_aliases: std::collections::BTreeMap::new(),
            board_switcher_layout: BoardSwitcherLayout::Dropdown,
            language: crate::i18n::LanguagePref::Auto,
            directory_filters: DirectoryFilterPrefsV1::default(),
            dismissed_board_notices: std::collections::BTreeMap::new(),
            backup_banner_dismissed: false,
            gateway_banner_dismissed: false,
            published_sites: std::collections::BTreeMap::new(),
            last_seen_web_version: None,
            mod_overlay_prefs: std::collections::BTreeMap::new(),
            auto_load_nsfw_boards: std::collections::BTreeSet::new(),
            auto_load_images_boards: std::collections::BTreeSet::new(),
            auto_load_video_max_mb_boards: std::collections::BTreeMap::new(),
            show_section_colors: true,
            starred_forums: std::collections::BTreeMap::new(),
            remembered_deboosted_targets: std::collections::BTreeSet::new(),
        };
        let loaded = PersistedUiPrefs {
            theme: Some("d2".to_string()),
            reading_width: Some("wide".to_string()),
            topics_per_page: Some(50),
            replies_per_page: Some(10),
            share_directory_activity: Some(false),
            directory_activity_board_overrides: None,
            directory_hidden_boards: None,
            viso_site_contract_id: None,
            board_aliases: None,
            board_switcher_layout: None,
            language: None,
            directory_filters: None,
            dismissed_board_notices: None,
            backup_banner_dismissed: None,
            gateway_banner_dismissed: None,
            published_sites: None,
            last_seen_web_version: None,
            mod_overlay_prefs: None,
            auto_load_nsfw_boards: None,
            auto_load_images_boards: None,
            auto_load_video_max_mb_boards: None,
            show_section_colors: Some(false),
            starred_forums: None,
            remembered_deboosted_targets: None,
        };
        let (merged, should_persist) =
            merge_ui_prefs(current, Some(loaded), UI_PREF_DIRTY_THEME);
        assert_eq!(merged.theme, AppTheme::L1);
        assert_eq!(merged.reading_width, ReadingWidth::Wide);
        assert_eq!(merged.topics_per_page, 50);
        assert_eq!(merged.replies_per_page, 10);
        assert!(!merged.share_directory_activity);
        assert!(!merged.show_section_colors);
        assert!(should_persist);
    }

    #[test]
    fn merge_ui_prefs_ignores_invalid_page_sizes_and_migrates_non_default_local_state() {
        let loaded = PersistedUiPrefs {
            theme: Some("d3".to_string()),
            reading_width: Some("compact".to_string()),
            topics_per_page: Some(999),
            replies_per_page: Some(0),
            share_directory_activity: None,
            directory_activity_board_overrides: None,
            directory_hidden_boards: None,
            viso_site_contract_id: None,
            board_aliases: None,
            board_switcher_layout: None,
            language: None,
            directory_filters: None,
            dismissed_board_notices: None,
            backup_banner_dismissed: None,
            gateway_banner_dismissed: None,
            published_sites: None,
            last_seen_web_version: None,
            mod_overlay_prefs: None,
            auto_load_nsfw_boards: None,
            auto_load_images_boards: None,
            auto_load_video_max_mb_boards: None,
            show_section_colors: None,
            starred_forums: None,
            remembered_deboosted_targets: None,
        };
        let (merged, should_persist) = merge_ui_prefs(defaults(), Some(loaded), 0);
        assert_eq!(merged.theme, AppTheme::D3);
        assert_eq!(merged.reading_width, ReadingWidth::Compact);
        assert_eq!(merged.topics_per_page, 20);
        assert_eq!(merged.replies_per_page, 20);
        assert!(merged.share_directory_activity);
        assert!(merged.show_section_colors);
        assert!(merged.directory_activity_board_overrides.is_empty());
        assert!(merged.directory_hidden_boards.is_empty());
        assert!(!should_persist);

        // When the delegate has no stored blob yet but local state has non-default
        // settings (e.g. loaded from localStorage), persist them to the delegate.
        let local = UiPrefsSnapshot {
            theme: AppTheme::L3,
            reading_width: ReadingWidth::Wide,
            topics_per_page: 20,
            replies_per_page: 20,
            share_directory_activity: true,
            directory_activity_board_overrides: std::collections::BTreeMap::new(),
            directory_hidden_boards: std::collections::BTreeMap::new(),
            viso_site_contract_id: crate::util::viso::DEFAULT_VISO_SITE_CONTRACT_ID.to_string(),
            board_aliases: std::collections::BTreeMap::new(),
            board_switcher_layout: BoardSwitcherLayout::Dropdown,
            language: crate::i18n::LanguagePref::Auto,
            directory_filters: DirectoryFilterPrefsV1::default(),
            dismissed_board_notices: std::collections::BTreeMap::new(),
            backup_banner_dismissed: false,
            gateway_banner_dismissed: false,
            published_sites: std::collections::BTreeMap::new(),
            last_seen_web_version: None,
            mod_overlay_prefs: std::collections::BTreeMap::new(),
            auto_load_nsfw_boards: std::collections::BTreeSet::new(),
            auto_load_images_boards: std::collections::BTreeSet::new(),
            auto_load_video_max_mb_boards: std::collections::BTreeMap::new(),
            show_section_colors: true,
            starred_forums: std::collections::BTreeMap::new(),
            remembered_deboosted_targets: std::collections::BTreeSet::new(),
        };
        let (migrated, should_persist) = merge_ui_prefs(local.clone(), None, 0);
        assert_eq!(migrated, local);
        assert!(should_persist);

        // Pure defaults with no delegate value should not trigger an unnecessary write.
        let (unchanged, should_persist) = merge_ui_prefs(defaults(), None, 0);
        assert_eq!(unchanged, defaults());
        assert!(!should_persist);
    }

    #[test]
    fn backup_banner_stays_hidden_until_loaded_or_when_confirmed_or_dismissed() {
        // Hidden while delegate state is still loading (prevents sandbox iframe flash).
        assert!(!should_show_backup_banner(false, true, false, false, false, true));
        assert!(!should_show_backup_banner(true, false, false, false, false, true));
        // Hidden once 24-word backup is confirmed (`Backed up ✓`), even if ui_prefs_v1 was reset.
        assert!(!should_show_backup_banner(true, true, false, false, true, true));
        // Hidden if manually dismissed or browsing in spectator preview or brand-new device.
        assert!(!should_show_backup_banner(true, true, true, false, false, true));
        assert!(!should_show_backup_banner(true, true, false, true, false, true));
        assert!(!should_show_backup_banner(true, true, false, false, false, false));
        // Visible only when loaded, has local identity/board, unconfirmed, not dismissed, not spectator.
        assert!(should_show_backup_banner(true, true, false, false, false, true));
    }

    #[test]
    fn reading_width_storage_roundtrip_and_clamping() {
        assert_eq!(ReadingWidth::from_storage_value("auto"), ReadingWidth::Auto);
        assert_eq!(ReadingWidth::from_storage_value("full"), ReadingWidth::Auto);
        assert_eq!(ReadingWidth::from_storage_value("100%"), ReadingWidth::Full);
        assert_eq!(ReadingWidth::from_storage_value("compact"), ReadingWidth::Compact);
        assert_eq!(ReadingWidth::from_storage_value("medium"), ReadingWidth::Medium);
        assert_eq!(ReadingWidth::from_storage_value("wide"), ReadingWidth::Wide);
        assert_eq!(ReadingWidth::from_storage_value("px:1120"), ReadingWidth::Custom(1120));
        assert_eq!(
            ReadingWidth::from_storage_value("px:200"),
            ReadingWidth::Custom(ReadingWidth::MIN_CUSTOM_PX)
        );
        assert_eq!(
            ReadingWidth::from_storage_value("px:9999"),
            ReadingWidth::Custom(ReadingWidth::MAX_CUSTOM_PX)
        );
        for w in [
            ReadingWidth::Auto,
            ReadingWidth::Compact,
            ReadingWidth::Medium,
            ReadingWidth::Wide,
            ReadingWidth::Full,
            ReadingWidth::custom(1120),
        ] {
            assert_eq!(ReadingWidth::from_storage_value(&w.storage_value()), w);
        }
    }

    #[test]
    fn parse_board_id_for_blacklist_accepts_raw_and_urls() {
        let sk = fora_core::crypto::ForaSigningKey::from_bytes(&[42u8; 32]);
        let b58 = sk.key_set_id().to_base58();

        assert_eq!(parse_board_id_for_blacklist(&b58).unwrap(), b58);
        assert_eq!(
            parse_board_id_for_blacklist(&format!("https://example.org/#/forum/{b58}/category/xyz"))
                .unwrap(),
            b58
        );
        assert_eq!(
            parse_board_id_for_blacklist(&format!("/view/{b58}?foo=1")).unwrap(),
            b58
        );
        assert!(parse_board_id_for_blacklist("").is_err());
        assert!(parse_board_id_for_blacklist("not-a-valid-key").is_err());
    }

    #[test]
    fn pow_signal_filter_is_session_only_and_never_disabled_by_persisted_prefs() {
        let mut session = defaults();
        assert!(session.directory_filters.pow_signal_filter);

        // Even if an older chat_delegate payload saved `pow_signal_filter: false`,
        // merging persisted prefs must keep the session's active filter enabled.
        let mut persisted = PersistedUiPrefs::default();
        let mut loaded_filters = DirectoryFilterPrefsV1::default();
        loaded_filters.pow_signal_filter = false;
        loaded_filters.hide_inactive_30d = true;
        persisted.directory_filters = Some(loaded_filters);

        let (merged, _) = merge_ui_prefs(session.clone(), Some(persisted), 0);
        assert!(merged.directory_filters.pow_signal_filter);
        assert!(merged.directory_filters.hide_inactive_30d);

        // Persisting a session where the user temporarily turned the filter off
        // must still serialize `pow_signal_filter: true` for future reloads.
        session.directory_filters.pow_signal_filter = false;
        let wire = session.to_persisted();
        assert!(wire.directory_filters.unwrap().pow_signal_filter);
    }
}



