use fora_core::sort::CompactSort;
pub(crate) mod board_features_field;
pub(crate) mod board_links_field;
pub(crate) mod board_name_field;
pub(crate) mod board_sidebar;
pub(crate) mod contact_mail_field;
pub(crate) mod create_board_modal;
pub(crate) mod edit_board_modal;
pub(crate) mod image_limits_field;
pub(crate) mod read_only_field;
pub(crate) mod receive_invitation_modal;

pub use board_sidebar::BoardSidebar;

use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::document_title::mark_current_board_as_read;
use crate::components::app::sync_info::{retry_board_sync, BoardSyncStatus, SYNC_INFO};
use crate::components::board_sync_chip::BoardSyncChip;
use crate::components::app::{
    set_board_alias, set_board_switcher_layout, BoardSwitcherLayout, ABOUT_MODAL, BOARDS,
    BOARDS_LOADED, BOARD_ALIASES, BOARD_SWITCHER_LAYOUT, CREATE_BOARD_MODAL, CURRENT_BOARD,
    CURRENT_HASH, EDIT_BOARD_MODAL, EXPLORE_INFO_MODAL, IMPORT_IDENTITY_MODAL,
    REMOVE_BOARD_MODAL, SYNC_TICK,
};
use crate::components::device_drawer::{open as open_device, DeviceTab};
use crate::components::icons::Ld;
use crate::components::members::ImportIdentityModal;
use crate::i18n::{t, tf};
use crate::util::avatar::member_avatar_url;
use crate::util::ecies::unseal_bytes_with_secrets;
use dioxus::logger::tracing::error;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArchive, LdArchiveRestore, LdBell, LdBookOpen, LdBookmark, LdCheck, LdChevronDown, LdCopy,
    LdCrown, LdDownload, LdEllipsisVertical, LdFilm, LdGitFork, LdGlobe, LdGripVertical, LdHome,
    LdImage, LdInfo, LdKeyRound, LdLink, LdLock, LdMessageSquare, LdMessagesSquare, LdPanelLeft,
    LdPencil, LdPlus, LdSearch, LdSettings, LdShield, LdShieldCheck, LdSlidersHorizontal, LdStar,
    LdTrash2, LdTriangleAlert, LdUsers, LdX,
};
use fora_core::board_state::member::MemberId;
use fora_core::crypto::KeySetId;
use web_sys::window;

/// Resolve the centered header label for an Imageboards route (`/ib` or `/ib/<id>`).
pub(crate) fn active_ib_header_title(active_hash: &str) -> String {
    let board_b58 = active_hash
        .strip_prefix("/ib/")
        .and_then(|rest| rest.split('/').next())
        .filter(|s| !s.is_empty());
    if let Some(bid) = board_b58 {
        let parsed_id: Option<[u8; 32]> = bs58::decode(bid)
            .into_vec()
            .ok()
            .and_then(|v| v.try_into().ok());
        let cur_id = parsed_id
            .map(crate::components::app::imageboard_contract::resolve_current_board_instance);
        let prefs = crate::components::app::imageboard_contract::IB_PREFS.read();
        let boards = crate::components::app::imageboard_contract::IB_BOARDS.read();
        let dir = crate::components::app::imageboard_contract::IB_DIRECTORY.read();
        let alias = prefs.aliases.get(bid).cloned();
        let slug_title = cur_id.or(parsed_id).and_then(|id| {
            if let Some(st) = boards.get(&id).or_else(|| parsed_id.and_then(|p| boards.get(&p))) {
                return Some((st.config.slug.clone(), st.config.title.clone()));
            }
            dir.entries
                .get(&id)
                .or_else(|| parsed_id.and_then(|p| dir.entries.get(&p)))
                .map(|e| (e.slug.clone(), e.title.clone()))
        });
        match (slug_title, alias) {
            (Some((slug, _title)), Some(al)) if !al.trim().is_empty() => {
                format!("/{slug}/ · {}", al.trim())
            }
            (Some((slug, title)), _) => format!("/{slug}/ · {title}"),
            (None, Some(al)) if !al.trim().is_empty() => al.trim().to_string(),
            _ => crate::components::app::imageboard_contract::resolve_ib_board_display_label(
                &prefs, &boards, &dir, bid,
            )
            .unwrap_or_else(|| t("Imageboards")),
        }
    } else {
        t("Imageboards")
    }
}

/// Side-by-side `Forums | Imageboards | Media` navigation buttons rendered on
/// desktop (`sm:inline-flex`), collapsed into a single active-icon dropdown
/// with a chevron indicator on mobile (`sm:hidden`) so the top bar stays roomy.
#[component]
pub(crate) fn ForumsImageboardsToggle(
    on_explore: bool,
    on_imageboards: bool,
    #[props(default = false)] on_media: bool,
    #[props(default = "hidden sm:inline")] desktop_label_class: &'static str,
) -> Element {
    let mut mobile_menu_open = use_signal(|| false);
    let global_unread = use_memo(move || {
        let boards = BOARDS.read();
        let mut total = crate::util::notifications::UnreadCounts::default();
        for (owner, board_data) in &boards.map {
            if board_data.spectator
                || boards.is_archived(*owner)
                || board_data.notification_mode == crate::board_data::NotificationMode::Muted
            {
                continue;
            }
            total.add_assign(crate::util::notifications::count_unread_live(board_data));
        }
        total
    });
    let unread_counts = global_unread();
    let unread_tooltip = if unread_counts.messages > 0 {
        format!(
            "{} · {}",
            t("Forums"),
            crate::util::notifications::format_unread_summary(unread_counts)
        )
    } else {
        t("Forums")
    };
    let ib_notif = use_memo(
        crate::components::app::imageboard_contract::compute_global_ib_notifications,
    );
    let ib_summary = ib_notif();
    let ib_total = ib_summary.total_badge();
    let ib_tooltip =
        crate::components::app::imageboard_contract::format_ib_notification_tooltip(ib_summary);
    let on_forums_section = on_explore || (!on_imageboards && !on_media);
    let active_label = if on_imageboards {
        t("Imageboards")
    } else if on_media {
        t("Media")
    } else {
        t("Forums")
    };
    let combined_mobile_total = unread_counts.messages.saturating_add(ib_total);
    let combined_mobile_tooltip = match (unread_counts.messages > 0, ib_total > 0) {
        (true, true) => format!("{unread_tooltip}\n{ib_tooltip}"),
        (true, false) => unread_tooltip.clone(),
        (false, true) => ib_tooltip.clone(),
        (false, false) => active_label.clone(),
    };

    rsx! {
        // Mobile: single active-section icon + chevron dropdown
        div { class: "relative inline-flex sm:hidden flex-shrink-0 justify-self-start",
            button {
                r#type: "button",
                class: "relative inline-flex items-center justify-center gap-1 h-8 px-2 rounded-xl bg-surface hover:bg-surface-hover border border-border text-accent transition-colors",
                title: "{combined_mobile_tooltip}",
                aria_label: "{active_label}",
                aria_haspopup: "menu",
                aria_expanded: if *mobile_menu_open.read() { "true" } else { "false" },
                onclick: move |evt| {
                    evt.stop_propagation();
                    let next = !*mobile_menu_open.peek();
                    mobile_menu_open.set(next);
                },
                if on_imageboards {
                    Ld { icon: LdImage, size: 15, class: "text-accent flex-shrink-0" }
                } else if on_media {
                    Ld { icon: LdFilm, size: 15, class: "text-accent flex-shrink-0" }
                } else {
                    svg {
                        xmlns: "http://www.w3.org/2000/svg",
                        view_box: "0 0 64 64",
                        class: "w-4 h-4 flex-shrink-0",
                        "aria-hidden": "true",
                        g {
                            fill: "none",
                            stroke: "#007FFF",
                            stroke_width: "4",
                            stroke_linecap: "round",
                            stroke_linejoin: "round",
                            path { d: "M12 48V34a6 6 0 0 1 12 0v14" }
                            path { d: "M24 48V34a6 6 0 0 1 12 0v14" }
                            path { d: "M36 48V34a6 6 0 0 1 12 0v14" }
                            path { d: "M8 48h48" }
                            path { d: "M8 16h48" }
                            path { d: "M14 16v12M50 16v12" }
                        }
                    }
                }
                if combined_mobile_total > 0 {
                    span {
                        class: if ib_summary.has_urgent() {
                            "px-1 min-w-4 h-4 rounded-full bg-red-500 text-white text-[10px] leading-4 text-center font-semibold flex-shrink-0"
                        } else {
                            "px-1 min-w-4 h-4 rounded-full bg-accent text-white text-[10px] leading-4 text-center font-semibold flex-shrink-0"
                        },
                        title: "{combined_mobile_tooltip}",
                        "{combined_mobile_total}"
                    }
                }
                Ld {
                    icon: LdChevronDown,
                    size: 12,
                    class: if *mobile_menu_open.read() {
                        "text-text-muted transition-transform rotate-180 flex-shrink-0"
                    } else {
                        "text-text-muted transition-transform flex-shrink-0"
                    },
                }
            }
            if *mobile_menu_open.read() {
                div {
                    class: "fixed inset-0 z-40",
                    onclick: move |_| mobile_menu_open.set(false),
                }
                div {
                    class: "absolute start-0 top-full mt-1.5 w-44 max-w-[calc(100vw-1rem)] bg-panel border border-border rounded-xl shadow-xl z-50 overflow-hidden py-1",
                    role: "menu",
                    onclick: move |evt| evt.stop_propagation(),
                    button {
                        r#type: "button",
                        role: "menuitem",
                        class: if on_forums_section {
                            "w-full flex items-center justify-between gap-2 px-3 py-2 text-sm font-semibold text-accent bg-accent/10 transition-colors text-left"
                        } else {
                            "w-full flex items-center justify-between gap-2 px-3 py-2 text-sm text-text hover:bg-surface transition-colors text-left"
                        },
                        onclick: move |_| {
                            mobile_menu_open.set(false);
                            crate::components::device_drawer::close();
                            crate::components::app::navigate_hash("/explore");
                        },
                        div { class: "flex items-center gap-2.5 min-w-0",
                            svg {
                                xmlns: "http://www.w3.org/2000/svg",
                                view_box: "0 0 64 64",
                                class: "w-4 h-4 flex-shrink-0",
                                "aria-hidden": "true",
                                g {
                                    fill: "none",
                                    stroke: "#007FFF",
                                    stroke_width: "4",
                                    stroke_linecap: "round",
                                    stroke_linejoin: "round",
                                    path { d: "M12 48V34a6 6 0 0 1 12 0v14" }
                                    path { d: "M24 48V34a6 6 0 0 1 12 0v14" }
                                    path { d: "M36 48V34a6 6 0 0 1 12 0v14" }
                                    path { d: "M8 48h48" }
                                    path { d: "M8 16h48" }
                                    path { d: "M14 16v12M50 16v12" }
                                }
                            }
                            span { class: "truncate", {t("Forums")} }
                        }
                        div { class: "flex items-center gap-1.5 flex-shrink-0",
                            if unread_counts.messages > 0 {
                                span {
                                    class: "px-1.5 py-0.5 rounded-full bg-accent text-white text-[10px] font-semibold",
                                    "{unread_counts.messages}"
                                }
                            }
                            if on_forums_section {
                                Ld { icon: LdCheck, size: 14, class: "text-accent flex-shrink-0" }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        role: "menuitem",
                        class: if on_imageboards {
                            "w-full flex items-center justify-between gap-2 px-3 py-2 text-sm font-semibold text-accent bg-accent/10 transition-colors text-left"
                        } else {
                            "w-full flex items-center justify-between gap-2 px-3 py-2 text-sm text-text hover:bg-surface transition-colors text-left"
                        },
                        onclick: move |_| {
                            mobile_menu_open.set(false);
                            crate::components::device_drawer::close();
                            crate::components::app::navigate_hash("/ib");
                        },
                        div { class: "flex items-center gap-2.5 min-w-0",
                            Ld { icon: LdImage, size: 15, class: "text-accent flex-shrink-0" }
                            span { class: "truncate", {t("Imageboards")} }
                        }
                        div { class: "flex items-center gap-1.5 flex-shrink-0",
                            if ib_total > 0 {
                                span {
                                    class: if ib_summary.has_urgent() {
                                        "px-1.5 py-0.5 rounded-full bg-red-500 text-white text-[10px] font-semibold"
                                    } else {
                                        "px-1.5 py-0.5 rounded-full bg-accent text-white text-[10px] font-semibold"
                                    },
                                    title: "{ib_tooltip}",
                                    "{ib_total}"
                                }
                            }
                            if on_imageboards {
                                Ld { icon: LdCheck, size: 14, class: "text-accent flex-shrink-0" }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        role: "menuitem",
                        class: if on_media {
                            "w-full flex items-center justify-between gap-2 px-3 py-2 text-sm font-semibold text-accent bg-accent/10 transition-colors text-left"
                        } else {
                            "w-full flex items-center justify-between gap-2 px-3 py-2 text-sm text-text hover:bg-surface transition-colors text-left"
                        },
                        onclick: move |_| {
                            mobile_menu_open.set(false);
                            crate::components::device_drawer::close();
                            crate::components::app::navigate_hash("/media");
                        },
                        div { class: "flex items-center gap-2.5 min-w-0",
                            Ld { icon: LdFilm, size: 15, class: "text-accent flex-shrink-0" }
                            span { class: "truncate", {t("Media")} }
                        }
                        if on_media {
                            Ld { icon: LdCheck, size: 14, class: "text-accent flex-shrink-0" }
                        }
                    }
                }
            }
        }

        // Desktop: side-by-side 3-tab switcher
        div {
            class: "hidden sm:inline-flex items-center p-0.5 rounded-xl bg-surface border border-border gap-0.5 flex-shrink-0 justify-self-start",
            role: "tablist",
            button {
                r#type: "button",
                role: "tab",
                aria_selected: if on_forums_section { "true" } else { "false" },
                title: "{unread_tooltip}",
                aria_label: t("Forums"),
                class: if on_forums_section {
                    "inline-flex items-center justify-center gap-1.5 h-7 sm:h-8 px-2 sm:px-2.5 rounded-lg bg-accent text-white text-xs sm:text-sm font-semibold shadow-sm transition-colors"
                } else {
                    "inline-flex items-center justify-center gap-1.5 h-7 sm:h-8 px-2 sm:px-2.5 rounded-lg text-text-muted hover:text-text hover:bg-panel text-xs sm:text-sm font-medium transition-colors"
                },
                onclick: move |_| {
                    crate::components::device_drawer::close();
                    crate::components::app::navigate_hash("/explore");
                },
                svg {
                    xmlns: "http://www.w3.org/2000/svg",
                    view_box: "0 0 64 64",
                    class: "w-4 h-4 flex-shrink-0",
                    "aria-hidden": "true",
                    g {
                        fill: "none",
                        stroke: if on_forums_section { "currentColor" } else { "#007FFF" },
                        stroke_width: "4",
                        stroke_linecap: "round",
                        stroke_linejoin: "round",
                        path { d: "M12 48V34a6 6 0 0 1 12 0v14" }
                        path { d: "M24 48V34a6 6 0 0 1 12 0v14" }
                        path { d: "M36 48V34a6 6 0 0 1 12 0v14" }
                        path { d: "M8 48h48" }
                        path { d: "M8 16h48" }
                        path { d: "M14 16v12M50 16v12" }
                    }
                }
                span { class: "{desktop_label_class}", {t("Forums")} }
                if unread_counts.messages > 0 {
                    span {
                        class: if on_forums_section {
                            "px-1.5 min-w-4 h-4 rounded-full bg-white text-accent text-[10px] leading-4 text-center font-bold flex-shrink-0"
                        } else {
                            "px-1.5 min-w-4 h-4 rounded-full bg-accent text-white text-[10px] leading-4 text-center font-bold flex-shrink-0"
                        },
                        "{unread_counts.messages}"
                    }
                }
            }
            button {
                r#type: "button",
                role: "tab",
                aria_selected: if on_imageboards { "true" } else { "false" },
                title: "{ib_tooltip}",
                aria_label: t("Imageboards"),
                class: if on_imageboards {
                    "inline-flex items-center justify-center gap-1.5 h-7 sm:h-8 px-2 sm:px-2.5 rounded-lg bg-accent text-white text-xs sm:text-sm font-semibold shadow-sm transition-colors"
                } else {
                    "inline-flex items-center justify-center gap-1.5 h-7 sm:h-8 px-2 sm:px-2.5 rounded-lg text-text-muted hover:text-text hover:bg-panel text-xs sm:text-sm font-medium transition-colors"
                },
                onclick: move |_| {
                    crate::components::device_drawer::close();
                    crate::components::app::navigate_hash("/ib");
                },
                Ld {
                    icon: LdImage,
                    size: 15,
                    class: if on_imageboards { "flex-shrink-0" } else { "text-accent flex-shrink-0" },
                }
                span { class: "{desktop_label_class}", {t("Imageboards")} }
                if ib_total > 0 {
                    span {
                        class: if ib_summary.has_urgent() {
                            "px-1.5 min-w-4 h-4 rounded-full bg-red-500 text-white text-[10px] leading-4 text-center font-bold flex-shrink-0"
                        } else if on_imageboards {
                            "px-1.5 min-w-4 h-4 rounded-full bg-white text-accent text-[10px] leading-4 text-center font-bold flex-shrink-0"
                        } else {
                            "px-1.5 min-w-4 h-4 rounded-full bg-accent text-white text-[10px] leading-4 text-center font-bold flex-shrink-0"
                        },
                        "{ib_total}"
                    }
                }
            }
            button {
                r#type: "button",
                role: "tab",
                aria_selected: if on_media { "true" } else { "false" },
                title: t("Media"),
                aria_label: t("Media"),
                class: if on_media {
                    "inline-flex items-center justify-center gap-1.5 h-7 sm:h-8 px-2 sm:px-2.5 rounded-lg bg-accent text-white text-xs sm:text-sm font-semibold shadow-sm transition-colors"
                } else {
                    "inline-flex items-center justify-center gap-1.5 h-7 sm:h-8 px-2 sm:px-2.5 rounded-lg text-text-muted hover:text-text hover:bg-panel text-xs sm:text-sm font-medium transition-colors"
                },
                onclick: move |_| {
                    crate::components::device_drawer::close();
                    crate::components::app::navigate_hash("/media");
                },
                Ld {
                    icon: LdFilm,
                    size: 15,
                    class: if on_media { "flex-shrink-0" } else { "text-accent flex-shrink-0" },
                }
                span { class: "{desktop_label_class}", {t("Media")} }
            }
        }
    }
}

/// Collect the user's saved/starred public forums (board_id_b58, display label)
/// that are not already joined as active member boards, for quick 1-click read-only
/// preview access inside the top switcher dropdown and desktop sidebar.
pub(super) fn collect_starred_forums() -> Vec<(String, String)> {
    let starred = crate::components::app::STARRED_FORUMS.read();
    if starred.is_empty() {
        return Vec::new();
    }
    let boards = BOARDS.read();
    let aliases = BOARD_ALIASES.read();
    let dir = crate::components::app::directory_contract::DIRECTORY_STATE.read();
    let mut items: Vec<(String, String)> = starred
        .iter()
        .filter_map(|(b58, cached_name)| {
            let bytes: [u8; 32] = bs58::decode(b58).into_vec().ok()?.try_into().ok()?;
            let key = KeySetId::from_bytes(bytes);
            if boards.map.get(&key).is_some_and(|b| !b.spectator) {
                return None;
            }
            let label = aliases
                .get(b58)
                .filter(|a| !a.trim().is_empty())
                .cloned()
                .or_else(|| {
                    boards
                        .map
                        .get(&key)
                        .map(|b| b.display_name())
                        .filter(|n| !n.trim().is_empty())
                })
                .or_else(|| {
                    dir.entries
                        .iter()
                        .find(|e| e.listing.board_owner == bytes)
                        .map(|e| e.listing.name.clone())
                        .filter(|n| !n.trim().is_empty())
                })
                .unwrap_or_else(|| cached_name.clone());
            Some((b58.clone(), label))
        })
        .collect();
    items.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
    items
}

/// Collect the user's favorite Imageboards (board_id_b58, compact display label)
/// for quick 1-click chips inside the top switcher dropdown and desktop sidebar.
pub(super) fn collect_favorite_imageboards() -> Vec<(String, String)> {
    let prefs = crate::components::app::imageboard_contract::IB_PREFS.read();
    if prefs.favorites.is_empty() {
        return Vec::new();
    }
    let boards = crate::components::app::imageboard_contract::IB_BOARDS.read();
    let dir = crate::components::app::imageboard_contract::IB_DIRECTORY.read();
    let mut items: Vec<(String, String)> = prefs
        .favorites
        .iter()
        .map(|fav_id| {
            let label = crate::components::app::imageboard_contract::resolve_ib_board_display_label(
                &prefs, &boards, &dir, fav_id,
            )
            .unwrap_or_else(|| {
                if fav_id.len() > 8 {
                    format!("#{}…", &fav_id[..6])
                } else {
                    fav_id.clone()
                }
            });
            (fav_id.clone(), label)
        })
        .collect();
    items.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
    items
}

/// Deterministic palette for per-board monogram badges so even identically
/// named boards are visually distinct at a glance without visual glare.
const BOARD_BADGE_PALETTE: &[&str] = &[
    "bg-emerald-500/10 text-emerald-400/90 border-emerald-500/25",
    "bg-sky-500/10 text-sky-400/90 border-sky-500/25",
    "bg-amber-500/10 text-amber-400/90 border-amber-500/25",
    "bg-violet-500/10 text-violet-400/90 border-violet-500/25",
    "bg-rose-500/10 text-rose-400/90 border-rose-500/25",
    "bg-cyan-500/10 text-cyan-400/90 border-cyan-500/25",
    "bg-orange-500/10 text-orange-400/90 border-orange-500/25",
    "bg-indigo-500/10 text-indigo-400/90 border-indigo-500/25",
    "bg-teal-500/10 text-teal-400/90 border-teal-500/25",
    "bg-pink-500/10 text-pink-400/90 border-pink-500/25",
    "bg-lime-500/10 text-lime-400/90 border-lime-500/25",
    "bg-blue-500/10 text-blue-400/90 border-blue-500/25",
];

#[derive(Clone, PartialEq)]
pub(super) struct BoardListEntry {
    pub board_key: KeySetId,
    pub board_id: String,
    pub short_id: String,
    pub original_name: String,
    pub local_alias: Option<String>,
    pub display_name: String,
    pub initials: String,
    pub badge_style: &'static str,
    pub is_current: bool,
    pub awaiting_sync: bool,
    pub archived: bool,
    pub is_private: bool,
    pub is_owner: bool,
    pub is_spectator: bool,
    pub unread_count: usize,
    pub unread_topics: usize,
}

pub(crate) fn board_badge_style(board_key: &KeySetId) -> &'static str {
    let bytes = board_key.as_bytes();
    let hash = (bytes[0] as usize)
        .wrapping_mul(31)
        .wrapping_add(bytes[1] as usize)
        .wrapping_mul(17)
        .wrapping_add(bytes[31] as usize);
    BOARD_BADGE_PALETTE[hash % BOARD_BADGE_PALETTE.len()]
}

pub(crate) fn board_initials(name: &str) -> String {
    let words: Vec<&str> = name.split_whitespace().filter(|w| !w.is_empty()).collect();
    if words.len() >= 2 {
        let a = words[0].chars().find(|c| c.is_alphanumeric());
        let b = words[1].chars().find(|c| c.is_alphanumeric());
        if let (Some(ca), Some(cb)) = (a, b) {
            return format!("{}{}", ca.to_uppercase(), cb.to_uppercase());
        }
    }
    let chars: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .flat_map(|c| c.to_uppercase())
        .collect();
    if chars.is_empty() {
        "F".to_string()
    } else {
        chars
    }
}

pub(crate) fn short_board_id(board_id: &str) -> String {
    if board_id.len() <= 10 {
        board_id.to_string()
    } else {
        format!("{}…{}", &board_id[..4], &board_id[board_id.len() - 4..])
    }
}

pub(super) fn collect_board_entries() -> Vec<BoardListEntry> {
    let boards = BOARDS.read();
    let current_board_key = CURRENT_BOARD.read().owner_key;
    let aliases = BOARD_ALIASES.read();
    let as_member = crate::components::app::view_as_member();

    let mut out: Vec<BoardListEntry> = boards
        .ordered_keys()
        .into_iter()
        .filter_map(|board_key| {
            let board_data = boards.map.get(&board_key)?;
            let board_id = bs58::encode(board_key.as_bytes()).into_string();
            let short_id = short_board_id(&board_id);
            let raw_awaiting_sync = board_data.is_awaiting_initial_sync();
            let spectator_unavailable = board_data.spectator
                && raw_awaiting_sync
                && crate::util::spectator::is_spectator_unavailable(&board_key);
            let awaiting_sync = raw_awaiting_sync && !spectator_unavailable;
            let sealed_name = &board_data
                .board_state
                .configuration
                .configuration
                .display
                .name;
            let original_name = if spectator_unavailable {
                t("Read-only forum — unavailable")
            } else if board_data.spectator && awaiting_sync {
                t("Read-only forum — loading…")
            } else {
                match unseal_bytes_with_secrets(sealed_name, &board_data.secrets) {
                    Ok(bytes) => {
                        let decoded = String::from_utf8_lossy(&bytes).to_string();
                        if decoded == "Default Board Name"
                            && board_data
                                .board_state
                                .configuration
                                .configuration
                                .owner_member_id
                                != MemberId::from(&board_key)
                            && board_data.board_state.sections.sections.is_empty()
                            && board_data.board_state.topics.entries.is_empty()
                        {
                            t("Syncing forum…")
                        } else {
                            decoded
                        }
                    }
                    Err(_) => tf("Private forum — key missing ({id}…)", &[("id", &board_id[..6])]),
                }
            };
            let local_alias = aliases
                .get(&board_id)
                .filter(|s| !s.trim().is_empty())
                .cloned();
            let display_name = local_alias
                .clone()
                .unwrap_or_else(|| original_name.clone());
            let initials = board_initials(&display_name);
            let badge_style = board_badge_style(&board_key);
            let is_current = current_board_key == Some(board_key);
            let archived = boards.is_archived(board_key);
            let is_private = board_data.is_private();
            let is_owner = !as_member && !board_data.spectator && board_data.is_active_owner();
            let is_spectator = board_data.spectator;
            let unread = if board_data.spectator || awaiting_sync {
                crate::util::notifications::UnreadCounts::default()
            } else {
                crate::util::notifications::count_unread_live(board_data)
            };
            Some(BoardListEntry {
                board_key,
                board_id,
                short_id,
                original_name,
                local_alias,
                display_name,
                initials,
                badge_style,
                is_current,
                awaiting_sync,
                archived,
                is_private,
                is_owner,
                is_spectator,
                unread_count: unread.messages,
                unread_topics: unread.topics,
            })
        })
        .collect();
    out.compact_sort_by_key(|e| e.archived);
    out
}

/// Minimum active forum count before showing the inline filter input in both
/// the top dropdown and the desktop sidebar.
pub(super) const BOARD_FILTER_THRESHOLD: usize = 4;

pub(super) struct FilteredBoardEntries {
    pub active_all: Vec<BoardListEntry>,
    pub active_items: Vec<BoardListEntry>,
    pub archived_items: Vec<BoardListEntry>,
    pub active_count: usize,
    pub archived_count: usize,
    pub other_unread_total: usize,
    pub other_unread_topics: usize,
    pub total_unread_messages: usize,
    pub total_unread_topics: usize,
}

pub(super) fn filter_board_entries(items: &[BoardListEntry], query: &str) -> FilteredBoardEntries {
    let active_all: Vec<_> = items.iter().filter(|e| !e.archived).cloned().collect();
    let archived_all: Vec<_> = items.iter().filter(|e| e.archived).cloned().collect();
    let active_count = active_all.len();
    let archived_count = archived_all.len();
    let other_unread_total: usize = active_all
        .iter()
        .filter(|e| !e.is_current)
        .map(|e| e.unread_count)
        .sum();
    let other_unread_topics: usize = active_all
        .iter()
        .filter(|e| !e.is_current)
        .map(|e| e.unread_topics)
        .sum();
    let total_unread_messages: usize = active_all.iter().map(|e| e.unread_count).sum();
    let total_unread_topics: usize = active_all.iter().map(|e| e.unread_topics).sum();
    let active_items: Vec<_> = active_all
        .iter()
        .filter(|e| matches_board_query(e, query))
        .cloned()
        .collect();
    let archived_items: Vec<_> = archived_all
        .iter()
        .filter(|e| matches_board_query(e, query))
        .cloned()
        .collect();
    FilteredBoardEntries {
        active_all,
        active_items,
        archived_items,
        active_count,
        archived_count,
        other_unread_total,
        other_unread_topics,
        total_unread_messages,
        total_unread_topics,
    }
}

pub(super) fn set_board_archived(board_key: KeySetId, archived: bool) {
    BOARDS.with_mut(|boards| boards.set_archived(board_key, archived));
    spawn(async move {
        let _ = save_boards_to_delegate().await;
    });
}

#[component]
pub(super) fn BoardRowMeta(entry: BoardListEntry, compact: bool) -> Element {
    let text_class = if compact {
        "flex items-center gap-1 text-[10px] text-text-muted truncate"
    } else {
        "flex items-center gap-1.5 text-[11px] text-text-muted truncate mt-0.5"
    };
    rsx! {
        div { class: "{text_class}",
            span { class: "font-mono flex-shrink-0", "{entry.short_id}" }
            span { "·" }
            span { class: "flex-shrink-0",
                {if entry.is_private { t("Private") } else { t("Public") }}
            }
            if entry.is_owner {
                span { class: "text-icon-warn flex-shrink-0", {t("· Owner")} }
            } else if entry.is_spectator {
                span { class: "text-accent flex-shrink-0", {t("· Preview")} }
            }
            if entry.local_alias.is_some() {
                span { class: "truncate italic", "· {entry.original_name}" }
            }
        }
    }
}

#[component]
pub(super) fn BoardAliasEditor(
    board_key: KeySetId,
    mut alias_draft: Signal<String>,
    mut editing_alias_board: Signal<Option<KeySetId>>,
    compact: bool,
) -> Element {
    let wrapper_class = if compact {
        "px-2.5 py-2 bg-surface/70 border-y border-border/60 flex items-center gap-1.5"
    } else {
        "px-4 py-2 bg-surface/70 border-t border-border/60 flex items-center gap-2"
    };
    let input_class = if compact {
        "flex-1 min-w-0 px-2 py-1 rounded bg-panel border border-border text-xs text-text placeholder:text-text-muted focus:outline-none focus:border-accent"
    } else {
        "flex-1 min-w-0 px-2.5 py-1 rounded-lg bg-panel border border-border text-xs sm:text-sm text-text placeholder:text-text-muted focus:outline-none focus:border-accent"
    };
    let placeholder = if compact {
        t("Local label (empty resets)…")
    } else {
        t("Local label (leave empty to reset)…")
    };
    rsx! {
        div {
            class: "{wrapper_class}",
            onclick: move |evt| evt.stop_propagation(),
            input {
                r#type: "text",
                class: "{input_class}",
                placeholder: "{placeholder}",
                value: "{alias_draft}",
                oninput: move |evt| alias_draft.set(evt.value()),
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Enter {
                        evt.prevent_default();
                        let val = alias_draft.peek().clone();
                        set_board_alias(board_key, val);
                        editing_alias_board.set(None);
                    } else if evt.key() == Key::Escape {
                        editing_alias_board.set(None);
                    }
                },
            }
            if compact {
                button {
                    r#type: "button",
                    class: "p-1 rounded bg-accent hover:bg-accent-hover text-white",
                    title: t("Save local label"),
                    onclick: move |_| {
                        let val = alias_draft.peek().clone();
                        set_board_alias(board_key, val);
                        editing_alias_board.set(None);
                    },
                    Ld { icon: LdCheck, size: 13 }
                }
                button {
                    r#type: "button",
                    class: "p-1 rounded bg-panel border border-border text-text-muted hover:text-text",
                    title: t("Cancel"),
                    aria_label: t("Cancel"),
                    onclick: move |_| editing_alias_board.set(None),
                    Ld { icon: LdX, size: 13 }
                }
            } else {
                button {
                    r#type: "button",
                    class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium",
                    onclick: move |_| {
                        let val = alias_draft.peek().clone();
                        set_board_alias(board_key, val);
                        editing_alias_board.set(None);
                    },
                    Ld { icon: LdCheck, size: 13 }
                    span { {t("Save")} }
                }
                button {
                    r#type: "button",
                    class: "px-2 py-1 rounded-lg bg-panel border border-border text-xs text-text-muted hover:text-text",
                    onclick: move |_| editing_alias_board.set(None),
                    {t("Cancel")}
                }
            }
        }
    }
}

#[component]
pub(super) fn BoardSearchInput(
    mut search_query: Signal<String>,
    placeholder: String,
    compact: bool,
) -> Element {
    let wrap_class = if compact {
        "px-2.5 py-2 border-b border-border/70 flex-shrink-0"
    } else {
        "px-3 sm:px-4 py-2 border-b border-border/70 bg-panel"
    };
    let input_class = if compact {
        "w-full pl-8 pr-7 py-1.5 rounded-lg bg-surface border border-border text-xs text-text placeholder:text-text-muted focus:outline-none focus:border-accent"
    } else {
        "w-full pl-8 pr-7 py-1.5 rounded-lg bg-surface border border-border text-xs sm:text-sm text-text placeholder:text-text-muted focus:outline-none focus:border-accent"
    };
    rsx! {
        div { class: "{wrap_class}",
            div { class: "relative",
                span { class: "absolute left-2.5 top-1/2 -translate-y-1/2 text-text-muted pointer-events-none",
                    Ld { icon: LdSearch, size: 13 }
                }
                input {
                    r#type: "text",
                    class: "{input_class}",
                    placeholder: "{placeholder}",
                    value: "{search_query}",
                    oninput: move |evt| search_query.set(evt.value()),
                }
                if !search_query.read().is_empty() {
                    button {
                        r#type: "button",
                        class: "absolute right-1.5 top-1/2 -translate-y-1/2 p-0.5 text-text-muted hover:text-text",
                        aria_label: t("Clear forum filter"),
                        onclick: move |_| search_query.set(String::new()),
                        Ld { icon: LdX, size: 12 }
                    }
                }
            }
        }
    }
}

pub(super) fn matches_board_query(entry: &BoardListEntry, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    entry.display_name.to_lowercase().contains(&q)
        || entry.original_name.to_lowercase().contains(&q)
        || entry.board_id.to_lowercase().contains(&q)
}

pub(super) fn navigate_to_board(board_key: KeySetId) {
    crate::components::device_drawer::close();
    let board_id = bs58::encode(board_key.as_bytes()).into_string();
    if let Some(win) = window() {
        let _ = win.location().set_hash(&format!("/forum/{}", board_id));
    }
    mark_current_board_as_read();
    spawn(async move {
        if let Err(e) = save_boards_to_delegate().await {
            error!("Failed to save current board selection: {}", e);
            crate::components::app::toasts::show_error(tf(
                "The forum selection was not saved: {error}",
                &[("error", &e.to_string())],
            ));
        }
    });
}

#[component]
pub(crate) fn BoardMonogram(
    initials: String,
    badge_style: &'static str,
    compact: bool,
) -> Element {
    let size_class = if compact {
        "w-7 h-7 text-[11px] rounded-lg"
    } else {
        "w-8 h-8 text-xs rounded-lg"
    };
    rsx! {
        span {
            class: "inline-flex items-center justify-center font-bold tracking-tight border flex-shrink-0 select-none {size_class} {badge_style}",
            "{initials}"
        }
    }
}

/// Drop the local copy of a board and its tombstones. The board itself, the
/// membership and the contract state are untouched.
pub(crate) fn remove_board_from_device(board_key: KeySetId) {
    let removed_now = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );
    BOARDS.with_mut(|boards| {
        boards.mark_board_removed(board_key, removed_now);
    });
    crate::components::app::topic_contract::discard_pending_deltas_for_board(board_key);
    crate::util::spectator::reset_spectator_fetch(&board_key);
    crate::components::app::unsubscribe::unsubscribe_all_for_board(board_key);
    crate::components::app::vault_contract::schedule_vault_publish();
    let was_current = CURRENT_BOARD.read().owner_key == Some(board_key);
    if was_current {
        crate::components::app::select_board(None);
    }
    crate::components::app::toasts::show(t("Forum removed from this device."));
    wasm_bindgen_futures::spawn_local(async {
        if let Err(error) = save_boards_to_delegate().await {
            error!("Failed to save boards after removing one: {error}");
            crate::components::app::toasts::show_error(tf(
                "The removal was not saved: {error}",
                &[("error", &error.to_string())],
            ));
        }
    });
    if was_current {
        if let Some(window) = window() {
            let _ = window.location().set_hash("/");
        }
    }
}

/// Compute the target active-board index for a pointer Y coordinate by checking
/// the live bounding boxes of all active `[data-board-drag-idx]` rows.
#[cfg(target_arch = "wasm32")]
pub(super) fn board_drop_index_from_y(client_y: f64, active_count: usize) -> Option<usize> {
    use wasm_bindgen::JsCast;
    if active_count == 0 {
        return None;
    }
    let document = web_sys::window()?.document()?;
    let nodes = document.query_selector_all("[data-board-drag-idx]").ok()?;
    let mut best_idx = active_count.saturating_sub(1);
    for i in 0..nodes.length() {
        let Some(node) = nodes.item(i) else {
            continue;
        };
        let Ok(el) = node.dyn_into::<web_sys::Element>() else {
            continue;
        };
        let rect = el.get_bounding_client_rect();
        if rect.height() <= 0.0 || rect.width() <= 0.0 {
            continue;
        }
        let mid_y = rect.top() + rect.height() / 2.0;
        if let Some(idx) = el
            .get_attribute("data-board-drag-idx")
            .and_then(|v| v.parse::<usize>().ok())
        {
            if client_y < mid_y {
                best_idx = idx;
                return Some(best_idx);
            }
            best_idx = idx;
        }
    }
    Some(best_idx)
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn board_drop_index_from_y(_client_y: f64, _active_count: usize) -> Option<usize> {
    None
}

pub(super) fn bump_signal_u64(mut sig: Signal<u64>) -> u64 {
    let next = sig.peek().wrapping_add(1);
    sig.set(next);
    next
}

pub(super) fn finish_board_drag(
    hold_seq: Signal<u64>,
    mut dragging_key: Signal<Option<KeySetId>>,
    mut drag_over_index: Signal<Option<usize>>,
    mut drag_origin_index: Signal<Option<usize>>,
    mut suppress_next_click: Signal<bool>,
) {
    bump_signal_u64(hold_seq);
    let dragged = *dragging_key.peek();
    let target = *drag_over_index.peek();
    let origin = *drag_origin_index.peek();
    dragging_key.set(None);
    drag_over_index.set(None);
    drag_origin_index.set(None);
    // Defer clearing `suppress_next_click` until after the browser dispatches
    // any trailing click event from this pointerup, so drags released outside
    // the originating button never leave the flag stuck on `true`.
    // Using Dioxus `spawn` stays inside the owning component's ScopeId and
    // auto-cancels on unmount (avoiding cross-scope `copy_value_hoisted` warnings).
    if *suppress_next_click.peek() {
        spawn(async move {
            crate::util::sleep(std::time::Duration::from_millis(0)).await;
            suppress_next_click.set(false);
        });
    }
    if let (Some(key), Some(target_idx)) = (dragged, target) {
        if origin != Some(target_idx) {
            BOARDS.with_mut(|boards| boards.reorder_board(key, target_idx));
            spawn(async move {
                let _ = save_boards_to_delegate().await;
            });
        }
    }
}

/// Lucide gear icon (15x15) for board settings.
#[component]
pub(super) fn SettingsGearIcon() -> Element {
    rsx! { Ld { icon: LdSettings, size: 15, class: "text-accent" } }
}

/// Lucide restore-from-archive icon (15x15).
#[component]
pub(super) fn RestoreBoxIcon() -> Element {
    rsx! { Ld { icon: LdArchiveRestore, size: 15, class: "text-accent" } }
}

/// Lucide archive-box icon (15x15).
#[component]
pub(super) fn ArchiveBoxIcon() -> Element {
    rsx! { Ld { icon: LdArchive, size: 15, class: "text-text-muted" } }
}

/// Lucide trash-can icon (15x15) for removing a board from this device.
#[component]
pub(super) fn TrashIcon() -> Element {
    rsx! { Ld { icon: LdTrash2, size: 15, class: "text-icon-danger" } }
}

/// Mobile top-right avatar/sync trigger button. Subscribes to `SYNC_INFO` and
/// only subscribes to `SYNC_TICK` while the board is actively syncing so
/// `BoardList` does not re-render and re-decrypt all boards every 10 seconds.
#[component]
fn MobileAvatarSyncTrigger(
    owner_vk: KeySetId,
    avatar: String,
    active_unread: usize,
    unread_dms: usize,
    on_toggle: EventHandler<MouseEvent>,
) -> Element {
    let (sync_status, is_syncing) = {
        let info = SYNC_INFO.read();
        (info.sync_status_of(&owner_vk), info.is_syncing(&owner_vk))
    };
    if is_syncing {
        let _tick = SYNC_TICK.read();
    }
    let sync_err = matches!(sync_status, Some(BoardSyncStatus::Error(_)));
    let has_any_alert = sync_err || active_unread > 0 || unread_dms > 0;
    rsx! {
        button {
            r#type: "button",
            class: "relative flex items-center justify-center w-9 h-9 rounded-full hover:bg-surface transition-colors",
            title: if is_syncing { t("Syncing… (open menu)") } else { t("Account & forum menu") },
            aria_label: t("Account and forum menu"),
            onclick: move |event| on_toggle.call(event),
            if is_syncing {
                span {
                    class: "w-5 h-5 rounded-full border-2 border-accent border-t-transparent animate-spin",
                    title: t("Syncing…"),
                }
            } else {
                img {
                    src: "{avatar}",
                    alt: t("Your avatar"),
                    class: "w-8 h-8 rounded-full border border-border",
                }
            }
            if has_any_alert {
                span {
                    class: "absolute -top-0.5 -right-0.5 w-3 h-3 rounded-full bg-red-500 border-2 border-panel",
                    title: if sync_err {
                        t("Sync failed")
                    } else {
                        t("Unread notifications or messages")
                    },
                }
            }
        }
    }
}

/// Sync status banner inside the mobile identity menu. Only subscribes to
/// `SYNC_TICK` while the active board is actively syncing.
#[component]
fn MobileSyncStatusRow(owner_vk: KeySetId) -> Element {
    let (sync_status, is_syncing) = {
        let info = SYNC_INFO.read();
        (info.sync_status_of(&owner_vk), info.is_syncing(&owner_vk))
    };
    if is_syncing {
        let _tick = SYNC_TICK.read();
    }
    let sync_err_msg = match sync_status {
        Some(BoardSyncStatus::Error(msg)) => Some(msg),
        _ => None,
    };
    if let Some(ref err_msg) = sync_err_msg {
        rsx! {
            div { class: "flex items-center justify-between gap-2 px-4 py-2 bg-red-500/10 border-b border-red-500/20 text-xs text-icon-danger min-w-0",
                span { class: "min-w-0 flex-1 truncate", title: "{err_msg}", {tf("Sync failed: {error}", &[("error", err_msg.as_str())])} }
                button {
                    r#type: "button",
                    class: "px-2 py-0.5 rounded bg-red-500/20 hover:bg-red-500/30 text-icon-danger font-medium flex-shrink-0",
                    onclick: move |_| retry_board_sync(owner_vk),
                    {t("Retry")}
                }
            }
        }
    } else if is_syncing {
        rsx! {
            div { class: "flex items-center gap-2 px-4 py-2 bg-surface/40 border-b border-border text-xs text-text-muted",
                span { class: "h-3.5 w-3.5 flex-shrink-0 animate-spin rounded-full border-2 border-accent border-t-transparent" }
                span { {t("Syncing…")} }
            }
        }
    } else {
        rsx! {}
    }
}

#[component]
pub fn BoardList() -> Element {
    let mut is_open = use_signal(|| false);
    let mut user_menu_open = use_signal(|| false);
    let mut show_archived = use_signal(|| false);
    let mut search_query = use_signal(String::new);
    let mut menu_board = use_signal(|| None::<KeySetId>);
    let mut editing_alias_board = use_signal(|| None::<KeySetId>);
    let mut alias_draft = use_signal(String::new);
    let mut remove_confirm_input = use_signal(String::new);
    let mut delist_on_remove = use_signal(|| false);
    let mut dragging_key = use_signal(|| None::<KeySetId>);
    let mut drag_over_index = use_signal(|| None::<usize>);
    let mut drag_origin_index = use_signal(|| None::<usize>);
    let mut suppress_next_click = use_signal(|| false);
    let hold_seq = use_signal(|| 0u64);
    let mut hold_start_y = use_signal(|| 0.0f64);
    let mut tracked_remove_target =
        use_signal(|| REMOVE_BOARD_MODAL.peek().as_ref().map(|(k, _)| *k));
    use_effect(move || {
        let current_target = REMOVE_BOARD_MODAL.read().as_ref().map(|(k, _)| *k);
        if *tracked_remove_target.peek() != current_target {
            tracked_remove_target.set(current_target);
            remove_confirm_input.set(String::new());
            delist_on_remove.set(false);
        }
    });

    let items_memo = use_memo(collect_board_entries);
    let items = items_memo.read();
    let current_entry = items.iter().find(|e| e.is_current).cloned();
    let current_board_name = current_entry
        .as_ref()
        .map(|e| e.display_name.clone())
        .unwrap_or_else(|| t("Select or Create Forum"));
    let query = search_query.read().trim().to_string();
    let FilteredBoardEntries {
        active_items,
        archived_items,
        active_count,
        archived_count,
        other_unread_total,
        other_unread_topics,
        total_unread_messages,
        total_unread_topics,
        ..
    } = filter_board_entries(&items, &query);
    let can_drag = active_count > 1 && query.is_empty();
    let sidebar_mode_on_desktop =
        *BOARD_SWITCHER_LAYOUT.read() == BoardSwitcherLayout::Sidebar;
    let active_hash = CURRENT_HASH.read().trim_start_matches('#').to_string();
    let on_explore =
        active_hash.is_empty() || active_hash == "/" || active_hash.starts_with("/explore");
    let on_imageboards = active_hash == "/ib" || active_hash.starts_with("/ib/");
    let on_media = active_hash == "/media" || active_hash.starts_with("/media/");
    let on_forum_view = !on_explore && !on_imageboards && !on_media && current_entry.is_some();
    let active_ib_header = if on_imageboards {
        active_ib_header_title(&active_hash)
    } else {
        String::new()
    };
    let ib_meta = if on_imageboards {
        crate::components::imageboard_view::active_ib_board_header_meta(&active_hash)
    } else {
        None
    };
    let ib_info_open = *crate::components::imageboard_view::IB_BOARD_INFO_OPEN.read();
    let header_title = if on_explore {
        t("Select or Create Forum")
    } else if on_imageboards {
        active_ib_header
    } else if on_media {
        t("Media")
    } else {
        current_board_name.clone()
    };

    // Active identity info for the mobile top-right avatar/syncing menu.
    let current_unread = current_entry.as_ref().map(|e| e.unread_count).unwrap_or(0);
    let active_identity = CURRENT_BOARD.read().owner_key.and_then(|owner_vk| {
        let boards = BOARDS.read();
        let board = boards.map.get(&owner_vk)?;
        let self_member_id = MemberId::from(&board.self_sk.verifying_key());
        let as_member = crate::components::app::view_as_member();
        let is_owner = !as_member && !board.spectator && board.is_active_owner();
        let is_admin = !as_member && !board.spectator && board.is_active_admin();
        let can_open_manage = is_owner || is_admin;
        let nickname = if board.spectator {
            t("Spectator")
        } else {
            board
                .display_nickname(self_member_id)
                .unwrap_or_else(|| t("You"))
        };
        let avatar = member_avatar_url(board, self_member_id);
        let unread_count = current_unread;
        let board_id = bs58::encode(owner_vk.as_bytes()).into_string();
        let chat_href = board
            .board_chat_url()
            .and_then(|url| crate::util::links::resolve_board_link_href(&url));
        Some((
            owner_vk,
            board_id,
            nickname,
            avatar,
            is_owner,
            is_admin,
            can_open_manage,
            unread_count,
            chat_href,
            board.spectator,
        ))
    });

    rsx! {
        div {
            class: if sidebar_mode_on_desktop {
                "relative w-full border-b border-border bg-panel md:hidden"
            } else {
                "relative w-full border-b border-border bg-panel"
            },
            // Slim unified full-width top bar:
            // - Mobile: [switcher] [right trigger]
            // - Desktop (3-column full-bleed grid):
            //   - Inside forum: [avatar + nick] | [centered forum switcher] | [sync + 6 icon-only nav tabs]
            //   - Home / Explore: [spacer]      | [centered switcher (+ i)] | [This device]
            div { class: "w-full px-2 sm:px-4 lg:px-6 flex items-center justify-between md:grid md:grid-cols-[1fr_auto_1fr] md:items-center gap-2 py-1.5 min-w-0",
                // Left slot:
                // - Inside a forum: Forums | Imageboards | Media switcher (compact icon+badge on md..xl, full labels on xl+) + desktop avatar & nickname
                // - Explore / Imageboards / Media: Forums | Imageboards | Media buttons across all viewports
                if on_forum_view {
                    div { class: "flex items-center gap-1.5 sm:gap-2 min-w-0 max-w-full justify-self-start flex-shrink-0 md:flex-shrink",
                        ForumsImageboardsToggle {
                            on_explore: false,
                            on_imageboards: false,
                            on_media: false,
                            desktop_label_class: "hidden xl:inline",
                        }
                        if let Some((_, _, ref active_nickname, ref active_avatar, active_is_owner, active_is_admin, _, _, _, _)) = active_identity {
                            div { class: "hidden md:block h-5 w-px bg-border/80 flex-shrink-0" }
                            button {
                                r#type: "button",
                                class: "hidden md:inline-flex items-center gap-2 px-2 py-1 rounded-lg cursor-pointer hover:bg-surface/60 transition-colors text-left min-w-0 max-w-full",
                                title: t("Identities and backup"),
                                aria_label: t("Open identities"),
                                onclick: move |_| {
                                    is_open.set(false);
                                    open_device(DeviceTab::Identities);
                                },
                                img {
                                    src: "{active_avatar}",
                                    alt: t("Your avatar"),
                                    class: "w-8 h-8 rounded-full flex-shrink-0",
                                }
                                span { class: "text-sm lg:text-base font-medium text-text truncate", title: "{active_nickname}",
                                    "{active_nickname}"
                                }
                                if active_is_owner {
                                    span { class: "flex-shrink-0 inline-flex items-center", title: t("Forum Owner"),
                                        Ld { icon: LdCrown, size: 15, class: "text-icon-warn" }
                                    }
                                } else if active_is_admin {
                                    span { class: "flex-shrink-0 inline-flex items-center", title: t("Admin"),
                                        Ld { icon: LdCrown, size: 15, class: "text-accent" }
                                    }
                                }
                                span { class: "text-text-muted text-sm ml-0.5 flex-shrink-0", "›" }
                            }
                        }
                    }
                } else {
                    ForumsImageboardsToggle { on_explore, on_imageboards, on_media }
                }

                // Center slot: forum / Explore / Imageboard / Media switcher (+ desktop board meta when on /ib/:id)
                div {
                    class: if ib_meta.is_some() {
                        "flex-1 md:flex-initial md:max-w-[460px] lg:max-w-[600px] xl:max-w-[740px] min-w-0 flex items-center gap-1 md:justify-self-center"
                    } else {
                        "flex-1 md:flex-initial md:max-w-[380px] lg:max-w-[520px] xl:max-w-[640px] min-w-0 flex items-center gap-1 md:justify-self-center"
                    },
                    div {
                        class: "flex-1 md:flex-initial min-w-0 overflow-hidden flex items-center gap-1.5 sm:gap-2 px-2 py-1 rounded-lg text-text hover:bg-surface transition-colors cursor-pointer",
                        role: "button",
                        tabindex: "0",
                        onclick: move |_| {
                            user_menu_open.set(false);
                            let next = !is_open();
                            is_open.set(next);
                            if !next {
                                search_query.set(String::new());
                                editing_alias_board.set(None);
                                menu_board.set(None);
                            }
                        },
                        onkeydown: move |evt: KeyboardEvent| {
                            let key = evt.key();
                            if key == Key::Enter || key == Key::Character(" ".to_string()) {
                                evt.prevent_default();
                                user_menu_open.set(false);
                                let next = !is_open();
                                is_open.set(next);
                                if !next {
                                    search_query.set(String::new());
                                    editing_alias_board.set(None);
                                    menu_board.set(None);
                                }
                            } else if key == Key::Escape && is_open() {
                                evt.prevent_default();
                                is_open.set(false);
                                search_query.set(String::new());
                                editing_alias_board.set(None);
                                menu_board.set(None);
                            }
                        },
                        if on_forum_view {
                            if let Some(ref cur) = current_entry {
                                BoardMonogram {
                                    initials: cur.initials.clone(),
                                    badge_style: cur.badge_style,
                                    compact: true,
                                }
                            }
                        }
                        span {
                            class: if ib_meta.is_some() {
                                "flex-1 md:flex-initial md:max-w-[180px] lg:max-w-[240px] xl:max-w-[320px] min-w-0 block text-start text-sm sm:text-lg font-semibold leading-tight -translate-y-px truncate"
                            } else {
                                "flex-1 md:flex-initial min-w-0 block text-start text-sm sm:text-xl font-semibold leading-tight -translate-y-px truncate"
                            },
                            dir: "auto",
                            title: "{header_title}",
                            "{header_title}"
                        }
                        if on_forum_view && other_unread_total > 0 {
                            span {
                                class: "px-1.5 py-0.5 rounded-full bg-accent text-text-inverse text-[10px] font-semibold flex-shrink-0",
                                title: tf(
                                    "{messages} unread message(s) in {topics} topic(s) in other forums",
                                    &[
                                        ("messages", &other_unread_total.to_string()),
                                        ("topics", &other_unread_topics.to_string()),
                                    ],
                                ),
                                "{other_unread_total}"
                            }
                        } else if on_explore && total_unread_messages > 0 {
                            span {
                                class: "px-1.5 py-0.5 rounded-full bg-accent text-text-inverse text-[10px] font-semibold flex-shrink-0",
                                title: crate::util::notifications::format_unread_summary(
                                    crate::util::notifications::UnreadCounts {
                                        topics: total_unread_topics,
                                        messages: total_unread_messages,
                                    },
                                ),
                                "{total_unread_messages}"
                            }
                        }
                        // Mobile-only compact status icon (Contested / Deboosted) between board title and dropdown chevron
                        if let Some(ref meta) = ib_meta {
                            if meta.is_listed && meta.pow_eval.status == fora_pow_signal_core::PowSignalStatus::Contested {
                                span {
                                    class: "md:hidden inline-flex items-center justify-center text-amber-500 flex-shrink-0",
                                    title: crate::components::imageboard_view::pow_signal_tooltip(&meta.pow_eval),
                                    aria_label: t("Contested"),
                                    Ld { icon: LdTriangleAlert, size: 14 }
                                }
                            } else if meta.is_listed && meta.pow_eval.status == fora_pow_signal_core::PowSignalStatus::Deboosted {
                                span {
                                    class: "md:hidden inline-flex items-center justify-center text-red-400 flex-shrink-0",
                                    title: crate::components::imageboard_view::pow_signal_tooltip(&meta.pow_eval),
                                    aria_label: t("Deboosted"),
                                    Ld { icon: LdTriangleAlert, size: 14 }
                                }
                            }
                        }
                        Ld {
                            size: 16,
                            icon: LdChevronDown,
                            class: format!("text-accent transition-transform flex-shrink-0 {}", if is_open() { "rotate-180" } else { "" })
                        }
                    }
                    // Desktop-only board metadata right beside the board title (all centered as one block)
                    if let Some(ref meta) = ib_meta {
                        {
                            let meta_inst = meta.board_inst;
                            let copy_id_b58 = meta.board_id_b58.clone();
                            let short_id = meta.short_id.clone();
                            let pow_status = meta.pow_eval.status;
                            let pow_tip = crate::components::imageboard_view::pow_signal_tooltip(&meta.pow_eval);
                            rsx! {
                                div { class: "hidden md:inline-flex items-center gap-1 flex-shrink-0",
                                    if meta.is_listed && pow_status == fora_pow_signal_core::PowSignalStatus::Contested {
                                        span {
                                            class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/40 text-amber-500 text-[10px] font-semibold flex-shrink-0",
                                            title: "{pow_tip}",
                                            Ld { icon: LdTriangleAlert, size: 10 }
                                            span { {t("Contested")} }
                                        }
                                    } else if meta.is_listed && pow_status == fora_pow_signal_core::PowSignalStatus::Deboosted {
                                        span {
                                            class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-red-500/15 border border-red-500/35 text-red-400 text-[10px] font-semibold flex-shrink-0",
                                            title: "{pow_tip}",
                                            Ld { icon: LdTriangleAlert, size: 10 }
                                            span { {t("Deboosted")} }
                                        }
                                    }
                                    if meta.raid_active {
                                        span {
                                            class: "px-1.5 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-500 text-[10px] font-semibold flex-shrink-0",
                                            title: t("Elevated PoW is currently active on this board"),
                                            {t("Raid Mode")}
                                        }
                                    }
                                    if meta.has_rules {
                                        button {
                                            r#type: "button",
                                            class: "h-7 inline-flex items-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-[11px] font-medium text-text flex-shrink-0 transition-colors cursor-pointer",
                                            title: t("Board rules"),
                                            aria_label: t("Board rules"),
                                            onclick: move |_| {
                                                *crate::components::imageboard_view::IB_HEADER_CMD.write() = Some((
                                                    meta_inst,
                                                    crate::components::imageboard_view::IbHeaderCmd::ToggleRules,
                                                ));
                                            },
                                            Ld { icon: LdBookOpen, size: 12, class: "text-accent flex-shrink-0" }
                                            span { class: "hidden xl:inline", {t("Rules")} }
                                        }
                                    }
                                    if !meta.is_listed {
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
                                            crate::util::copy_to_clipboard(&copy_id_b58);
                                            crate::components::app::toasts::show(t("Board ID copied."));
                                        },
                                        Ld { icon: LdCopy, size: 11, class: "flex-shrink-0" }
                                        span { "{short_id}" }
                                    }
                                    button {
                                        r#type: "button",
                                        class: if ib_info_open {
                                            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-accent/15 border border-accent/50 text-accent flex-shrink-0 cursor-pointer"
                                        } else {
                                            "h-7 w-7 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text flex-shrink-0 cursor-pointer"
                                        },
                                        title: t("Board details, retention & presidio info"),
                                        aria_label: t("Board details, retention & presidio info"),
                                        onclick: move |_| {
                                            let cur = *crate::components::imageboard_view::IB_BOARD_INFO_OPEN.peek();
                                            *crate::components::imageboard_view::IB_BOARD_INFO_OPEN.write() = !cur;
                                        },
                                        Ld { icon: LdInfo, size: 13 }
                                    }
                                }
                            }
                        }
                    }
                    if on_explore {
                        button {
                            r#type: "button",
                            class: "p-1.5 rounded-lg text-accent hover:bg-surface transition-colors inline-flex items-center justify-center flex-shrink-0",
                            title: t("How Explore works"),
                            aria_label: t("How Explore works"),
                            onclick: move |_| *EXPLORE_INFO_MODAL.write() = true,
                            Ld { icon: LdInfo, size: 16, class: "text-accent" }
                        }
                    }
                }
                // Right-hand slot:
                // - Outside a forum (Home, /explore, /ib): desktop imageboard actions (when on /ib/:id) + "|" + "This device"
                // - Inside a forum: mobile avatar/menu trigger (`md:hidden`) + desktop sync chip & 6 icon-only nav tabs (`hidden md:flex`)
                if !on_forum_view {
                    div { class: "md:justify-self-end flex items-center gap-1.5 flex-shrink-0",
                        if let Some(ref meta) = ib_meta {
                            {
                                let meta_inst = meta.board_inst;
                                let fav_id = meta.board_id_b58.clone();
                                let save_id = meta.board_id_b58.clone();
                                let link_id = meta.board_id_b58.clone();
                                let is_listed = meta.is_listed;
                                let is_fav = meta.is_fav;
                                let is_saved = meta.is_saved;
                                let is_owner = meta.is_owner;
                                let can_presidio = meta.can_presidio;
                                let active_report_count = meta.active_report_count;
                                let active_mod_filter_count = meta.active_mod_filter_count;
                                rsx! {
                                    div { class: "hidden md:flex items-center gap-1 flex-shrink-0",
                                        button {
                                            r#type: "button",
                                            class: if active_mod_filter_count > 0 {
                                                "h-8 inline-flex items-center justify-center gap-1 px-2 rounded-lg bg-accent/15 hover:bg-accent/20 border border-accent/40 text-xs text-accent font-medium transition-colors cursor-pointer"
                                            } else {
                                                "h-8 inline-flex items-center justify-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors cursor-pointer"
                                            },
                                            title: t("Mod Filters — optional user-chosen moderators & teams"),
                                            aria_label: t("Mod Filters"),
                                            aria_pressed: if active_mod_filter_count > 0 { "true" } else { "false" },
                                            onclick: move |_| crate::components::mod_overlay_modal::open_ib_mod_overlay_modal(meta_inst),
                                            if active_mod_filter_count > 0 {
                                                Ld { icon: LdShieldCheck, size: 14, class: "text-accent flex-shrink-0" }
                                            } else {
                                                Ld { icon: LdShield, size: 14, class: "flex-shrink-0" }
                                            }
                                            span { class: "hidden 2xl:inline", {t("Mod Filters")} }
                                            if active_mod_filter_count > 0 {
                                                span { class: "px-1.5 py-0.5 rounded-full text-[10px] leading-none font-semibold bg-accent/20 text-accent",
                                                    "{active_mod_filter_count}"
                                                }
                                            }
                                        }
                                        if !is_listed && !is_owner {
                                            button {
                                                r#type: "button",
                                                class: if is_saved {
                                                    "h-8 inline-flex items-center justify-center gap-1 px-2 rounded-lg bg-accent/15 hover:bg-accent/20 border border-accent/40 text-xs text-accent font-medium transition-colors cursor-pointer"
                                                } else {
                                                    "h-8 inline-flex items-center justify-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text hover:text-accent transition-colors cursor-pointer"
                                                },
                                                title: if is_saved { t("Saved to Private boards — click to remove") } else { t("Save board to Private boards") },
                                                aria_label: if is_saved { t("Remove from saved boards") } else { t("Save board") },
                                                aria_pressed: is_saved,
                                                onclick: move |_| {
                                                    let was_saved = is_saved;
                                                    crate::components::app::imageboard_contract::toggle_ib_saved_board(&save_id);
                                                    if !was_saved {
                                                        crate::components::app::toasts::show(t("Board saved to your Private boards list."));
                                                    }
                                                },
                                                Ld { icon: LdBookmark, size: 13 }
                                                span { class: "hidden xl:inline", {if is_saved { t("Saved") } else { t("Save board") }} }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: if is_fav {
                                                "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-400 cursor-pointer"
                                            } else {
                                                "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text cursor-pointer"
                                            },
                                            title: t("Toggle favorite"),
                                            aria_label: t("Toggle favorite"),
                                            onclick: move |_| crate::components::app::imageboard_contract::toggle_ib_favorite(&fav_id),
                                            Ld { icon: LdStar, size: 14 }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text cursor-pointer",
                                            title: t("Copy board link"),
                                            aria_label: t("Copy board link"),
                                            onclick: move |_| {
                                                let url = crate::util::freenet_open_url(&format!("/ib/{link_id}"));
                                                crate::util::copy_to_clipboard(&url);
                                                crate::components::app::toasts::show(t("Board link copied."));
                                            },
                                            Ld { icon: LdLink, size: 14 }
                                        }
                                        if is_owner {
                                            button {
                                                r#type: "button",
                                                class: "h-8 w-8 inline-flex items-center justify-center rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text cursor-pointer",
                                                title: t("Board Settings"),
                                                aria_label: t("Board Settings"),
                                                onclick: move |_| {
                                                    *crate::components::imageboard_view::IB_HEADER_CMD.write() = Some((
                                                        meta_inst,
                                                        crate::components::imageboard_view::IbHeaderCmd::ToggleSettings,
                                                    ));
                                                },
                                                Ld { icon: LdSlidersHorizontal, size: 13, class: "text-accent" }
                                            }
                                        }
                                        if can_presidio {
                                            button {
                                                r#type: "button",
                                                class: "h-8 inline-flex items-center justify-center gap-1 px-2 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/50 text-xs text-amber-500 font-semibold transition-colors cursor-pointer",
                                                title: if is_owner { t("Owner & Presidio control") } else { t("Safety Mod Presidio control") },
                                                aria_label: t("Presidio"),
                                                onclick: move |_| {
                                                    *crate::components::imageboard_view::IB_HEADER_CMD.write() = Some((
                                                        meta_inst,
                                                        crate::components::imageboard_view::IbHeaderCmd::TogglePresidio,
                                                    ));
                                                },
                                                if is_owner {
                                                    Ld { icon: LdCrown, size: 14 }
                                                } else {
                                                    Ld { icon: LdShieldCheck, size: 14 }
                                                }
                                                if active_report_count > 0 {
                                                    span { class: "px-1.5 py-0.5 rounded-full bg-red-500 text-white text-[10px] leading-none", "{active_report_count}" }
                                                }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "h-8 inline-flex items-center justify-center gap-1 px-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text cursor-pointer",
                                            title: t("Fork this imageboard"),
                                            aria_label: t("Fork this imageboard"),
                                            onclick: move |_| {
                                                *crate::components::imageboard_view::IB_HEADER_CMD.write() = Some((
                                                    meta_inst,
                                                    crate::components::imageboard_view::IbHeaderCmd::OpenFork,
                                                ));
                                            },
                                            Ld { icon: LdGitFork, size: 13, class: "text-accent" }
                                            span { class: "hidden 2xl:inline", {t("Fork")} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "h-8 px-2.5 inline-flex items-center justify-center gap-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold cursor-pointer",
                                            title: t("New thread"),
                                            aria_label: t("New thread"),
                                            onclick: move |_| {
                                                *crate::components::imageboard_view::IB_HEADER_CMD.write() = Some((
                                                    meta_inst,
                                                    crate::components::imageboard_view::IbHeaderCmd::ToggleNewThread,
                                                ));
                                            },
                                            Ld { icon: LdPlus, size: 15 }
                                            span { class: "hidden xl:inline", {t("New thread")} }
                                        }
                                        span { class: "h-5 w-px bg-border/80 mx-0.5 flex-shrink-0" }
                                    }
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
                            title: t("Identities and backup"),
                            aria_label: t("Open identities"),
                            onclick: move |_| {
                                is_open.set(false);
                                user_menu_open.set(false);
                                open_device(DeviceTab::Identities);
                            },
                            Ld { icon: LdKeyRound, size: 15, class: "text-accent" }
                            span { class: if ib_meta.is_some() { "hidden 2xl:inline" } else { "hidden sm:inline" }, {t("This device")} }
                            span { class: if ib_meta.is_some() { "hidden 2xl:inline text-text-muted text-sm" } else { "hidden sm:inline text-text-muted text-sm" }, "›" }
                        }
                    }
                } else if let Some((
                    active_owner_vk,
                    active_board_id,
                    active_nickname,
                    active_avatar,
                    active_is_owner,
                    active_is_admin,
                    active_can_manage,
                    active_unread,
                    active_chat_href,
                    active_is_spectator,
                )) = active_identity
                {
                    {
                        let nav_board = format!("/forum/{active_board_id}");
                        let nav_messages = format!("/forum/{active_board_id}/messages");
                        let nav_notifications = format!("/forum/{active_board_id}/notifications");
                        let nav_search = format!("/forum/{active_board_id}/search");
                        let nav_members = format!("/forum/{active_board_id}/members");
                        let nav_admin = format!("/forum/{active_board_id}/admin");
                        let nav_board_d = nav_board.clone();
                        let nav_messages_d = nav_messages.clone();
                        let nav_notifications_d = nav_notifications.clone();
                        let nav_search_d = nav_search.clone();
                        let nav_members_d = nav_members.clone();
                        let nav_admin_d = nav_admin.clone();
                        let unread_dms =
                            crate::components::app::dm_inbox_contract::total_unread_dms();
                        let board_active = active_hash == nav_board
                            || (active_hash.starts_with(&format!("/forum/{active_board_id}"))
                                && !active_hash.contains("/admin")
                                && !active_hash.contains("/members")
                                && !active_hash.contains("/messages")
                                && !active_hash.contains("/search")
                                && !active_hash.contains("/notifications"));
                        let messages_active = active_hash.contains("/messages");
                        let notifications_active = active_hash.contains("/notifications");
                        let search_active = active_hash.contains("/search");
                        let members_active = active_hash.contains("/members");
                        let admin_active = active_hash.contains("/admin");
                        let tab_class = |active: bool| {
                            if active {
                                "inline-flex items-center justify-center p-2 bg-accent hover:bg-accent/80 text-white rounded-lg transition-colors"
                            } else {
                                "inline-flex items-center justify-center p-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors"
                            }
                        };
                        let tab_icon_class = |active: bool| {
                            if active {
                                ""
                            } else {
                                "text-accent"
                            }
                        };
                        rsx! {
                            div { class: "flex items-center justify-end gap-2 md:justify-self-end flex-shrink-0",
                                // Desktop sync chip + icon-only navigation buttons
                                div { class: "hidden md:flex items-center gap-2 flex-shrink-0",
                                    BoardSyncChip { board: active_owner_vk }
                                    div { class: "flex items-center gap-1.5",
                                        button {
                                            r#type: "button",
                                            class: tab_class(board_active),
                                            title: t("View Forum"),
                                            aria_label: t("Forum"),
                                            onclick: move |ev: MouseEvent| {
                                                ev.prevent_default();
                                                is_open.set(false);
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_board_d);
                                                }
                                            },
                                            Ld { icon: LdHome, size: 16, class: tab_icon_class(board_active) }
                                        }
                                        if !active_is_spectator {
                                            button {
                                                r#type: "button",
                                                class: tab_class(messages_active),
                                                title: t("Messages"),
                                                aria_label: t("Messages"),
                                                onclick: move |ev: MouseEvent| {
                                                    ev.prevent_default();
                                                    is_open.set(false);
                                                    if let Some(win) = window() {
                                                        let _ = win.location().set_hash(&nav_messages_d);
                                                    }
                                                },
                                                span { class: "relative inline-flex items-center",
                                                    Ld { icon: LdMessageSquare, size: 16, class: tab_icon_class(messages_active) }
                                                    if unread_dms > 0 {
                                                        span {
                                                            class: "absolute -top-2 -right-2 min-w-4 h-4 px-1 rounded-full bg-red-500 text-white text-[10px] leading-4 text-center font-semibold",
                                                            "{unread_dms}"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(ref chat_href_d) = active_chat_href {
                                            a {
                                                href: "{chat_href_d}",
                                                target: "_blank",
                                                rel: "noopener noreferrer",
                                                class: format!("{} border border-border hover:border-border-hover", tab_class(false)),
                                                title: t("Official Chat"),
                                                aria_label: t("Official Chat"),
                                                onclick: move |_| is_open.set(false),
                                                Ld { icon: LdMessagesSquare, size: 16, class: tab_icon_class(false) }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: tab_class(notifications_active),
                                            title: t("Notifications"),
                                            aria_label: t("Notifications"),
                                            onclick: move |ev: MouseEvent| {
                                                ev.prevent_default();
                                                is_open.set(false);
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_notifications_d);
                                                }
                                            },
                                            span { class: "relative inline-flex items-center",
                                                Ld { icon: LdBell, size: 16, class: tab_icon_class(notifications_active) }
                                                if active_unread > 0 {
                                                    span {
                                                        class: "absolute -top-2 -right-2 min-w-4 h-4 px-1 rounded-full bg-accent text-white text-[10px] leading-4 text-center",
                                                        "{active_unread}"
                                                    }
                                                }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: tab_class(search_active),
                                            title: t("Search this forum"),
                                            aria_label: t("Search"),
                                            onclick: move |ev: MouseEvent| {
                                                ev.prevent_default();
                                                is_open.set(false);
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_search_d);
                                                }
                                            },
                                            Ld { icon: LdSearch, size: 16, class: tab_icon_class(search_active) }
                                        }
                                        // Unified Feed button (across all joined non-muted forums)
                                        button {
                                            r#type: "button",
                                            class: tab_class(active_hash.starts_with("/feed")),
                                            title: t("Unified Feed"),
                                            aria_label: t("Feed"),
                                            onclick: move |ev: MouseEvent| {
                                                ev.prevent_default();
                                                is_open.set(false);
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash("/feed");
                                                }
                                            },
                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdRss, size: 16, class: tab_icon_class(active_hash.starts_with("/feed")) }
                                        }
                                        // Bookmarks button (device-local private bookmarks)
                                        {
                                            let bm_count = crate::components::bookmarks_modal::BOOKMARKS.read().len();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: tab_class(false),
                                                    title: t("Bookmarks"),
                                                    aria_label: t("Bookmarks"),
                                                    onclick: move |ev: MouseEvent| {
                                                        ev.prevent_default();
                                                        is_open.set(false);
                                                        crate::components::bookmarks_modal::open_bookmarks();
                                                    },
                                                    span { class: "relative inline-flex items-center",
                                                        Ld { icon: dioxus_free_icons::icons::ld_icons::LdBookmark, size: 16, class: tab_icon_class(false) }
                                                        if bm_count > 0 {
                                                            span {
                                                                class: "absolute -top-2 -right-2 min-w-4 h-4 px-1 rounded-full bg-accent text-white text-[10px] leading-4 text-center",
                                                                "{bm_count}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: tab_class(members_active),
                                            title: t("View Members"),
                                            aria_label: t("Members"),
                                            onclick: move |ev: MouseEvent| {
                                                ev.prevent_default();
                                                is_open.set(false);
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_members_d);
                                                }
                                            },
                                            Ld { icon: LdUsers, size: 16, class: tab_icon_class(members_active) }
                                        }
                                        if active_can_manage {
                                            button {
                                                r#type: "button",
                                                class: tab_class(admin_active),
                                                title: t("Manage"),
                                                aria_label: t("Manage"),
                                                onclick: move |ev: MouseEvent| {
                                                    ev.prevent_default();
                                                    is_open.set(false);
                                                    if let Some(win) = window() {
                                                        let _ = win.location().set_hash(&nav_admin_d);
                                                    }
                                                },
                                                Ld { icon: LdSlidersHorizontal, size: 16, class: tab_icon_class(admin_active) }
                                            }
                                        }
                                    }
                                }
                                div { class: "relative md:hidden flex-shrink-0",
                                MobileAvatarSyncTrigger {
                                    owner_vk: active_owner_vk,
                                    avatar: active_avatar.clone(),
                                    active_unread,
                                    unread_dms,
                                    on_toggle: move |event: MouseEvent| {
                                        event.stop_propagation();
                                        is_open.set(false);
                                        let next = !*user_menu_open.peek();
                                        user_menu_open.set(next);
                                    },
                                }

                                if *user_menu_open.read() {
                                    div {
                                        class: "fixed inset-0 z-40",
                                        onclick: move |_| user_menu_open.set(false),
                                    }
                                    div {
                                        class: "absolute end-0 top-full mt-2 w-60 max-w-[calc(100vw-1rem)] max-h-[calc(100dvh-4.5rem)] overflow-y-auto bg-panel border border-border shadow-xl rounded-xl z-50",
                                        onclick: move |evt| evt.stop_propagation(),
                                        // Clickable identity header (opens Identities & backup)
                                        button {
                                            r#type: "button",
                                            class: "w-full flex items-center gap-2.5 px-4 py-3 bg-surface/60 hover:bg-surface border-b border-border text-start transition-colors",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                open_device(DeviceTab::Identities);
                                            },
                                            img {
                                                src: "{active_avatar}",
                                                alt: t("Your avatar"),
                                                class: "w-9 h-9 rounded-full flex-shrink-0",
                                            }
                                            div { class: "flex-1 min-w-0",
                                                div { class: "flex items-center gap-1 min-w-0",
                                                    span { class: "text-sm font-semibold text-text truncate", "{active_nickname}" }
                                                    if active_is_owner {
                                                        span { class: "flex-shrink-0 inline-flex items-center", title: t("Forum Owner"),
                                                            Ld { icon: LdCrown, size: 14, class: "text-icon-warn" }
                                                        }
                                                    } else if active_is_admin {
                                                        span { class: "flex-shrink-0 inline-flex items-center", title: t("Admin"),
                                                            Ld { icon: LdCrown, size: 14, class: "text-accent" }
                                                        }
                                                    }
                                                }
                                                span { class: "block text-[11px] text-text-muted",
                                                    {if active_is_owner {
                                                        t("Forum Owner · Identities ›")
                                                    } else if active_is_admin {
                                                        t("Admin · Identities ›")
                                                    } else {
                                                        t("Identities & backup ›")
                                                    }}
                                                }
                                            }
                                        }

                                        // Syncing status row (only shown while syncing or on sync error)
                                        MobileSyncStatusRow { owner_vk: active_owner_vk }

                                        // Full navigation items
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_board);
                                                }
                                            },
                                            Ld { icon: LdHome, size: 16, class: "text-accent" }
                                            span { {t("Forum")} }
                                        }
                                        if !active_is_spectator {
                                            button {
                                                r#type: "button",
                                                class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                                onclick: move |_| {
                                                    user_menu_open.set(false);
                                                    crate::components::device_drawer::close();
                                                    if let Some(win) = window() {
                                                        let _ = win.location().set_hash(&nav_messages);
                                                    }
                                                },
                                                Ld { icon: LdMessageSquare, size: 16, class: "text-accent" }
                                                span { {t("Messages")} }
                                                if unread_dms > 0 {
                                                    span {
                                                        class: "ms-auto min-w-5 h-5 px-1.5 rounded-full bg-red-500 text-white text-[11px] leading-5 text-center font-semibold",
                                                        "{unread_dms}"
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(ref chat_href_m) = active_chat_href {
                                            a {
                                                href: "{chat_href_m}",
                                                target: "_blank",
                                                rel: "noopener noreferrer",
                                                class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                                onclick: move |_| {
                                                    user_menu_open.set(false);
                                                    crate::components::device_drawer::close();
                                                },
                                                Ld { icon: LdMessagesSquare, size: 16, class: "text-accent" }
                                                span { {t("Official Chat")} }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_notifications);
                                                }
                                            },
                                            Ld { icon: LdBell, size: 16, class: "text-accent" }
                                            span { {t("Notifications")} }
                                            if active_unread > 0 {
                                                span {
                                                    class: "ms-auto min-w-5 h-5 px-1.5 rounded-full bg-accent text-text-inverse text-[11px] leading-5 text-center",
                                                    "{active_unread}"
                                                }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_search);
                                                }
                                            },
                                            Ld { icon: LdSearch, size: 16, class: "text-accent" }
                                            span { {t("Search")} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash("/feed");
                                                }
                                            },
                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdRss, size: 16, class: "text-accent" }
                                            span { {t("Unified Feed")} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::bookmarks_modal::open_bookmarks();
                                            },
                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdBookmark, size: 16, class: "text-accent" }
                                            span { {t("Bookmarks")} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_members);
                                                }
                                            },
                                            Ld { icon: LdUsers, size: 16, class: "text-accent" }
                                            span { {t("Members")} }
                                        }
                                        if active_can_manage {
                                            button {
                                                r#type: "button",
                                                class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                                onclick: move |_| {
                                                    user_menu_open.set(false);
                                                    crate::components::device_drawer::close();
                                                    if let Some(win) = window() {
                                                        let _ = win.location().set_hash(&nav_admin);
                                                    }
                                                },
                                                Ld { icon: LdSlidersHorizontal, size: 16, class: "text-accent" }
                                                span { {t("Manage")} }
                                            }
                                        }
                                        div { class: "border-t border-border",
                                            button {
                                                r#type: "button",
                                                class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-start",
                                                onclick: move |_| {
                                                    user_menu_open.set(false);
                                                    *ABOUT_MODAL.write() = true;
                                                },
                                                Ld { icon: LdInfo, size: 16, class: "text-accent" }
                                                span { {t("About")} }
                                            }
                                        }
                                    }
                                }
                                }
                            }
                        }
                    }
                } else {
                    // Fallback when a forum is still loading without an active identity:
                    // provide one-tap access to "This device" (Identities & backup).
                    button {
                        r#type: "button",
                        class: "md:justify-self-end inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
                        title: t("Identities and backup"),
                        aria_label: t("Open identities"),
                        onclick: move |_| {
                            is_open.set(false);
                            open_device(DeviceTab::Identities);
                        },
                        Ld { icon: LdKeyRound, size: 14, class: "text-accent" }
                        span { class: "hidden sm:inline", {t("This device")} }
                    }
                }
            }

            // Dropdown panel
            if is_open() {
                // Backdrop to close dropdown when clicking outside (also catches drag move/drop if pointer drifts outside)
                div {
                    class: "fixed inset-0 z-50 bg-black/0",
                    onpointermove: move |event| {
                        if dragging_key.peek().is_some() {
                            if let Some(target_idx) = board_drop_index_from_y(event.client_coordinates().y, active_count) {
                                drag_over_index.set(Some(target_idx));
                            }
                        }
                    },
                    onpointerup: move |_| {
                        if dragging_key.peek().is_some() {
                            finish_board_drag(
                                hold_seq,
                                dragging_key,
                                drag_over_index,
                                drag_origin_index,
                                suppress_next_click,
                            );
                        }
                    },
                    onclick: move |_| {
                        if dragging_key.peek().is_none() {
                            is_open.set(false);
                            menu_board.set(None);
                            show_archived.set(false);
                        }
                    }
                }

                // Dropdown menu - centered like the button, above the backdrop.
                div { class: "absolute left-0 right-0 flex justify-center z-50 pointer-events-none",
                    div {
                        class: "w-full md:w-auto max-w-full bg-panel border-x border-b border-border shadow-xl md:rounded-b-xl overflow-hidden pointer-events-auto",
                        style: "min-width: min(100vw, 540px); max-width: min(100vw, 680px);",
                        onpointermove: move |event| {
                            let y = event.client_coordinates().y;
                            if dragging_key.peek().is_some() {
                                if let Some(target_idx) = board_drop_index_from_y(y, active_count) {
                                    drag_over_index.set(Some(target_idx));
                                }
                            } else if (y - *hold_start_y.peek()).abs() > 8.0 {
                                // User is scrolling the list: cancel any pending long-press drag.
                                bump_signal_u64(hold_seq);
                            }
                        },
                        onpointerup: move |_| {
                            finish_board_drag(
                                hold_seq,
                                dragging_key,
                                drag_over_index,
                                drag_origin_index,
                                suppress_next_click,
                            );
                        },
                        onpointercancel: move |_| {
                            bump_signal_u64(hold_seq);
                            dragging_key.set(None);
                            drag_over_index.set(None);
                            drag_origin_index.set(None);
                            suppress_next_click.set(false);
                        },

                        // Compact dropdown header with desktop Sidebar switcher toggle
                        div { class: "px-3 sm:px-4 py-2 border-b border-border/80 bg-surface/40 flex items-center justify-between gap-2",
                            span { class: "text-xs font-semibold text-text-muted",
                                {tf("Your forums ({count})", &[("count", &active_count.to_string())])}
                            }
                            button {
                                r#type: "button",
                                class: "hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-panel hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors",
                                title: t("Try desktop left sidebar layout"),
                                onclick: move |_| {
                                    is_open.set(false);
                                    menu_board.set(None);
                                    editing_alias_board.set(None);
                                    set_board_switcher_layout(BoardSwitcherLayout::Sidebar);
                                },
                                Ld { icon: LdPanelLeft, size: 13, class: "text-accent" }
                                span { {t("Sidebar view")} }
                            }
                        }

                        // Quick search input (shown automatically from BOARD_FILTER_THRESHOLD boards)
                        if active_count >= BOARD_FILTER_THRESHOLD {
                            BoardSearchInput {
                                search_query,
                                placeholder: t("Filter forums by name, local label, or ID…"),
                                compact: false,
                            }
                        }

                        // Active board list (compact 2-line rows, fits ~10-12 boards cleanly)
                        div {
                            class: if dragging_key.read().is_some() {
                                "max-h-[65vh] overflow-y-auto select-none touch-none divide-y divide-border/40"
                            } else {
                                "max-h-[65vh] overflow-y-auto divide-y divide-border/40"
                            },
                            for (index, entry) in active_items.iter().enumerate() {
                                {
                                    let board_key = entry.board_key;
                                    let remove_name = entry.original_name.clone();
                                    let is_current = entry.is_current;
                                    let is_dragging_this = *dragging_key.read() == Some(board_key);
                                    let is_drop_target = dragging_key.read().is_some()
                                        && *drag_over_index.read() == Some(index)
                                        && !is_dragging_this;
                                    let drop_below = is_drop_target
                                        && (*drag_origin_index.read()).map(|o| o < index).unwrap_or(false);
                                    let is_editing_alias = *editing_alias_board.read() == Some(board_key);
                                    let row_class = format!(
                                        "w-full flex items-center gap-1.5 pr-2 sm:pr-3 min-w-0 transition-colors {}{}{}{}",
                                        if is_current {
                                            " bg-accent/10"
                                        } else {
                                            " hover:bg-surface"
                                        },
                                        if is_dragging_this {
                                            " bg-accent/15 opacity-75 ring-1 ring-accent"
                                        } else {
                                            ""
                                        },
                                        if is_drop_target && !drop_below {
                                            " border-t-2 border-accent"
                                        } else {
                                            ""
                                        },
                                        if is_drop_target && drop_below {
                                            " border-b-2 border-accent"
                                        } else {
                                            ""
                                        },
                                    );
                                    rsx! {
                                        div {
                                            key: "dd-{entry.board_id}",
                                            "data-board-drag-idx": "{index}",
                                            class: "flex flex-col",
                                            div { class: "{row_class}",
                                                if can_drag {
                                                    span {
                                                        class: "pl-2 pr-0.5 py-2.5 text-text-muted hover:text-text cursor-grab active:cursor-grabbing select-none touch-none flex-shrink-0 leading-none",
                                                        title: t("Drag to reorder"),
                                                        aria_label: t("Drag to reorder"),
                                                        onpointerdown: move |event| {
                                                            event.stop_propagation();
                                                            bump_signal_u64(hold_seq);
                                                            dragging_key.set(Some(board_key));
                                                            drag_origin_index.set(Some(index));
                                                            drag_over_index.set(Some(index));
                                                            suppress_next_click.set(true);
                                                        },
                                                        Ld { icon: LdGripVertical, size: 15 }
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: format!(
                                                        "flex-1 min-w-0 overflow-hidden flex items-center gap-2.5 {} py-2 sm:py-2.5 text-left transition-colors",
                                                        if can_drag { "pl-1 pr-1.5" } else { "px-3 sm:px-4" }
                                                    ),
                                                    aria_label: "{entry.display_name}",
                                                    title: "{entry.original_name} ({entry.short_id})",
                                                    onpointerdown: move |event| {
                                                        if !can_drag {
                                                            return;
                                                        }
                                                        let seq = bump_signal_u64(hold_seq);
                                                        hold_start_y.set(event.client_coordinates().y);
                                                        spawn(async move {
                                                            crate::util::sleep(std::time::Duration::from_millis(250)).await;
                                                            if *hold_seq.peek() == seq && *is_open.peek() {
                                                                dragging_key.set(Some(board_key));
                                                                drag_origin_index.set(Some(index));
                                                                drag_over_index.set(Some(index));
                                                                suppress_next_click.set(true);
                                                            }
                                                        });
                                                    },
                                                    onclick: move |_| {
                                                        bump_signal_u64(hold_seq);
                                                        if *suppress_next_click.peek() {
                                                            suppress_next_click.set(false);
                                                            return;
                                                        }
                                                        navigate_to_board(board_key);
                                                        is_open.set(false);
                                                        show_archived.set(false);
                                                        search_query.set(String::new());
                                                        editing_alias_board.set(None);
                                                        menu_board.set(None);
                                                    },
                                                    BoardMonogram {
                                                        initials: entry.initials.clone(),
                                                        badge_style: entry.badge_style,
                                                        compact: false,
                                                    }
                                                    div { class: "flex-1 min-w-0",
                                                        div { class: "flex items-center gap-2 min-w-0",
                                                            span {
                                                                class: if is_current {
                                                                    "text-sm sm:text-base font-semibold text-accent truncate"
                                                                } else {
                                                                    "text-sm sm:text-base font-medium text-text truncate"
                                                                },
                                                                dir: "auto",
                                                                "{entry.display_name}"
                                                            }
                                                            if entry.awaiting_sync {
                                                                span { class: "animate-spin w-3.5 h-3.5 border-2 border-text-muted border-t-transparent rounded-full flex-shrink-0" }
                                                            }
                                                        }
                                                        BoardRowMeta {
                                                            entry: entry.clone(),
                                                            compact: false,
                                                        }
                                                    }
                                                    if entry.unread_count > 0 {
                                                        span {
                                                            class: "px-2 py-0.5 rounded-full bg-accent text-text-inverse text-[11px] font-semibold flex-shrink-0",
                                                            title: crate::util::notifications::format_unread_summary(
                                                                crate::util::notifications::UnreadCounts {
                                                                    topics: entry.unread_topics,
                                                                    messages: entry.unread_count,
                                                                },
                                                            ),
                                                            "{entry.unread_count}"
                                                        }
                                                    }
                                                }
                                                if *menu_board.read() == Some(board_key) {
                                                    div {
                                                        class: "flex items-center gap-1.5 flex-shrink-0",
                                                        onclick: move |event| event.stop_propagation(),
                                                        button {
                                                            r#type: "button",
                                                            class: "w-7 h-7 rounded-md bg-surface hover:bg-surface-hover border border-border text-text transition-colors flex items-center justify-center",
                                                            title: t("Local label (alias)"),
                                                            aria_label: t("Local label"),
                                                            onclick: {
                                                                let cur_alias = entry.local_alias.clone().unwrap_or_default();
                                                                move |event| {
                                                                    event.stop_propagation();
                                                                    alias_draft.set(cur_alias.clone());
                                                                    editing_alias_board.set(Some(board_key));
                                                                    menu_board.set(None);
                                                                }
                                                            },
                                                            Ld { icon: LdPencil, size: 14, class: "text-accent" }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "w-7 h-7 rounded-md bg-surface hover:bg-surface-hover border border-border text-text transition-colors flex items-center justify-center",
                                                            title: t("Forum Settings"),
                                                            aria_label: t("Forum Settings"),
                                                            onclick: move |event| {
                                                                event.stop_propagation();
                                                                menu_board.set(None);
                                                                is_open.set(false);
                                                                EDIT_BOARD_MODAL.write().board = Some(board_key);
                                                            },
                                                            SettingsGearIcon {}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "w-7 h-7 rounded-md bg-surface hover:bg-surface-hover border border-border text-text transition-colors flex items-center justify-center",
                                                            title: t("Archive forum"),
                                                            aria_label: t("Archive forum"),
                                                            onclick: move |event| {
                                                                event.stop_propagation();
                                                                menu_board.set(None);
                                                                set_board_archived(board_key, true);
                                                            },
                                                            ArchiveBoxIcon {}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "w-7 h-7 rounded-md bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/30 transition-colors flex items-center justify-center",
                                                            title: t("Remove from this device"),
                                                            aria_label: t("Remove from this device"),
                                                            onclick: move |event| {
                                                                event.stop_propagation();
                                                                menu_board.set(None);
                                                                is_open.set(false);
                                                                remove_confirm_input.set(String::new());
                                                                delist_on_remove.set(false);
                                                                *REMOVE_BOARD_MODAL.write() = Some((board_key, remove_name.clone()));
                                                            },
                                                            TrashIcon {}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "px-1.5 py-1 text-xs text-text-muted hover:text-text rounded-md transition-colors",
                                                            title: t("Close actions"),
                                                            aria_label: t("Close actions"),
                                                            onclick: move |event| {
                                                                event.stop_propagation();
                                                                menu_board.set(None);
                                                            },
                                                            Ld { icon: LdX, size: 14 }
                                                        }
                                                    }
                                                } else {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-1.5 rounded-md text-text-muted hover:text-text hover:bg-surface flex-shrink-0 transition-colors inline-flex items-center justify-center",
                                                        title: t("Forum options"),
                                                        aria_label: t("Forum options"),
                                                        onclick: move |event| {
                                                            event.stop_propagation();
                                                            editing_alias_board.set(None);
                                                            menu_board.set(Some(board_key));
                                                        },
                                                        Ld { icon: LdEllipsisVertical, size: 16 }
                                                    }
                                                }
                                            }
                                            if is_editing_alias {
                                                BoardAliasEditor {
                                                    board_key,
                                                    alias_draft,
                                                    editing_alias_board,
                                                    compact: false,
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Empty state for active boards
                            if active_items.is_empty() {
                                div { class: "px-6 py-6 text-sm text-text-muted text-center",
                                    {if !*BOARDS_LOADED.read() {
                                        t("Loading forums…")
                                    } else if !query.is_empty() {
                                        tf("No forums match \"{query}\".", &[("query", &query)])
                                    } else if archived_count > 0 {
                                        t("No active forums — open Archived below to view archived forums.")
                                    } else {
                                        t("No forums yet")
                                    }}
                                }
                            }
                        }

                        // Collapsible Archived button & hidden list
                        if archived_count > 0 {
                            div { class: "border-t border-border",
                                button {
                                    r#type: "button",
                                    class: "w-full flex items-center justify-between gap-3 px-4 py-2.5 text-xs sm:text-sm text-text-muted hover:text-text hover:bg-surface transition-colors",
                                    onclick: move |event| {
                                        event.stop_propagation();
                                        let next = !*show_archived.peek();
                                        show_archived.set(next);
                                    },
                                    span { class: "flex items-center gap-2 font-medium",
                                        ArchiveBoxIcon {}
                                        span { {tf("Archive ({count})", &[("count", &archived_count.to_string())])} }
                                    }
                                    span { class: "text-xs",
                                        if *show_archived.read() { "▾" } else { "▸" }
                                    }
                                }
                                if *show_archived.read() {
                                    div { class: "max-h-56 overflow-y-auto bg-surface/35 border-t border-border/60 divide-y divide-border/40",
                                        for entry in archived_items.iter() {
                                            {
                                                let board_key = entry.board_key;
                                                let remove_name = entry.original_name.clone();
                                                let is_current = entry.is_current;
                                                rsx! {
                                                    div {
                                                        key: "dd-arch-{entry.board_id}",
                                                        class: format!(
                                                            "w-full flex items-center gap-1.5 sm:gap-2 pr-2 sm:pr-3 min-w-0 transition-colors {}",
                                                            if is_current { "bg-accent/10" } else { "hover:bg-surface" }
                                                        ),
                                                        button {
                                                            r#type: "button",
                                                            class: format!(
                                                                "flex-1 min-w-0 overflow-hidden flex items-center gap-2.5 px-4 py-2 text-left transition-colors {}",
                                                                if is_current {
                                                                    "text-accent"
                                                                } else {
                                                                    "text-text-muted"
                                                                }
                                                            ),
                                                            aria_label: "{entry.display_name}",
                                                            title: "{entry.original_name} ({entry.short_id})",
                                                            onclick: move |_| {
                                                                navigate_to_board(board_key);
                                                                is_open.set(false);
                                                                show_archived.set(false);
                                                                search_query.set(String::new());
                                                            },
                                                            BoardMonogram {
                                                                initials: entry.initials.clone(),
                                                                badge_style: entry.badge_style,
                                                                compact: true,
                                                            }
                                                            div { class: "flex-1 min-w-0",
                                                                span { class: "block text-sm truncate", dir: "auto", "{entry.display_name}" }
                                                                span { class: "block text-[10px] font-mono text-text-muted truncate", "{entry.short_id}" }
                                                            }
                                                        }
                                                        if *menu_board.read() == Some(board_key) {
                                                            div {
                                                                class: "flex items-center gap-1.5 flex-shrink-0",
                                                                onclick: move |event| event.stop_propagation(),
                                                                button {
                                                                    r#type: "button",
                                                                    class: "w-7 h-7 rounded-md bg-panel hover:bg-surface-hover border border-border text-text transition-colors flex items-center justify-center",
                                                                    title: t("Forum Settings"),
                                                                    aria_label: t("Forum Settings"),
                                                                    onclick: move |event| {
                                                                        event.stop_propagation();
                                                                        menu_board.set(None);
                                                                        is_open.set(false);
                                                                        show_archived.set(false);
                                                                        EDIT_BOARD_MODAL.write().board = Some(board_key);
                                                                    },
                                                                    SettingsGearIcon {}
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "w-7 h-7 rounded-md bg-panel hover:bg-surface-hover border border-border text-text transition-colors flex items-center justify-center",
                                                                    title: t("Restore forum"),
                                                                    aria_label: t("Restore forum"),
                                                                    onclick: move |event| {
                                                                        event.stop_propagation();
                                                                        menu_board.set(None);
                                                                        set_board_archived(board_key, false);
                                                                    },
                                                                    RestoreBoxIcon {}
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "w-7 h-7 rounded-md bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/30 transition-colors flex items-center justify-center",
                                                                    title: t("Remove from this device"),
                                                                    aria_label: t("Remove from this device"),
                                                                    onclick: move |event| {
                                                                        event.stop_propagation();
                                                                        menu_board.set(None);
                                                                        is_open.set(false);
                                                                        show_archived.set(false);
                                                                        remove_confirm_input.set(String::new());
                                                                        delist_on_remove.set(false);
                                                                        *REMOVE_BOARD_MODAL.write() = Some((board_key, remove_name.clone()));
                                                                    },
                                                                    TrashIcon {}
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "px-1.5 py-1 text-xs text-text-muted hover:text-text rounded-md transition-colors",
                                                                    title: t("Close actions"),
                                                                    aria_label: t("Close actions"),
                                                                    onclick: move |event| {
                                                                        event.stop_propagation();
                                                                        menu_board.set(None);
                                                                    },
                                                                    Ld { icon: LdX, size: 14 }
                                                                }
                                                            }
                                                        } else {
                                                            button {
                                                                r#type: "button",
                                                                class: "px-2 py-1.5 rounded-md text-text-muted hover:text-text hover:bg-surface flex-shrink-0 transition-colors inline-flex items-center justify-center",
                                                                title: t("Forum options"),
                                                                aria_label: t("Forum options"),
                                                                onclick: move |event| {
                                                                    event.stop_propagation();
                                                                    menu_board.set(Some(board_key));
                                                                },
                                                                Ld { icon: LdEllipsisVertical, size: 16 }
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

                        // Compact footer actions (Explore + saved forums, Imageboards + favorites, Media, Create, Import)
                        div { class: "border-t border-border bg-surface/35 divide-y divide-border/60",
                            div {
                                button {
                                    r#type: "button",
                                    class: "w-full flex items-center gap-3 px-4 py-2.5 text-sm font-medium text-text hover:text-accent hover:bg-surface transition-colors",
                                    onclick: move |_| {
                                        is_open.set(false);
                                        crate::components::device_drawer::close();
                                        if let Some(win) = window() {
                                            let _ = win.location().set_hash("/explore");
                                        }
                                    },
                                    Ld { size: 18, icon: LdGlobe, class: "text-accent flex-shrink-0" }
                                    span { {t("Explore Public Forums")} }
                                }
                                {
                                    let saved_forums = collect_starred_forums();
                                    if saved_forums.is_empty() {
                                        rsx! {}
                                    } else {
                                        rsx! {
                                            div { class: "px-4 pb-2.5 pt-0.5 flex items-center gap-1.5 flex-wrap",
                                                for (sf_id, sf_label) in saved_forums {
                                                    button {
                                                        key: "dd-saved-forum-{sf_id}",
                                                        r#type: "button",
                                                        class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-panel hover:bg-surface-hover border border-amber-500/40 text-[11px] font-medium text-text max-w-[190px] transition-colors",
                                                        title: "{sf_label}",
                                                        onclick: move |_| {
                                                            is_open.set(false);
                                                            crate::components::device_drawer::close();
                                                            if let Some(win) = window() {
                                                                let _ = win.location().set_hash(&format!("/view/{sf_id}"));
                                                            }
                                                        },
                                                        span { "⭐" }
                                                        span { class: "truncate", "{sf_label}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div {
                                {
                                    let dd_ib_summary = crate::components::app::imageboard_contract::compute_global_ib_notifications();
                                    let dd_ib_total = dd_ib_summary.total_badge();
                                    let dd_ib_tooltip = crate::components::app::imageboard_contract::format_ib_notification_tooltip(dd_ib_summary);
                                    rsx! {
                                        button {
                                            r#type: "button",
                                            class: "w-full flex items-center justify-between gap-2 px-4 py-2.5 text-sm font-medium text-text hover:text-accent hover:bg-surface transition-colors",
                                            title: "{dd_ib_tooltip}",
                                            onclick: move |_| {
                                                is_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash("/ib");
                                                }
                                            },
                                            span { class: "inline-flex items-center gap-3 min-w-0",
                                                Ld { size: 18, icon: LdImage, class: "text-accent flex-shrink-0" }
                                                span { class: "truncate", {t("Imageboards")} }
                                            }
                                            if dd_ib_total > 0 {
                                                span {
                                                    class: if dd_ib_summary.has_urgent() {
                                                        "px-1.5 py-0.5 rounded-full bg-red-500 text-white text-[10px] font-semibold flex-shrink-0"
                                                    } else {
                                                        "px-1.5 py-0.5 rounded-full bg-accent text-white text-[10px] font-semibold flex-shrink-0"
                                                    },
                                                    "{dd_ib_total}"
                                                }
                                            }
                                        }
                                    }
                                }
                                {
                                    let fav_ibs = collect_favorite_imageboards();
                                    if fav_ibs.is_empty() {
                                        rsx! {}
                                    } else {
                                        rsx! {
                                            div { class: "px-4 pb-2.5 pt-0.5 flex items-center gap-1.5 flex-wrap",
                                                for (fav_id, fav_label) in fav_ibs {
                                                    button {
                                                        key: "dd-fav-ib-{fav_id}",
                                                        r#type: "button",
                                                        class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-panel hover:bg-surface-hover border border-accent/40 text-[11px] font-medium text-text transition-colors",
                                                        onclick: move |_| {
                                                            is_open.set(false);
                                                            crate::components::device_drawer::close();
                                                            if let Some(win) = window() {
                                                                let _ = win.location().set_hash(&format!("/ib/{fav_id}"));
                                                            }
                                                        },
                                                        "⭐ {fav_label}"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: "w-full flex items-center gap-3 px-4 py-2.5 text-sm font-medium text-text hover:text-accent hover:bg-surface transition-colors",
                                onclick: move |_| {
                                    is_open.set(false);
                                    crate::components::device_drawer::close();
                                    crate::components::app::navigate_hash("/media");
                                },
                                Ld { size: 18, icon: LdFilm, class: "text-accent flex-shrink-0" }
                                span { {t("Media")} }
                            }
                            button {
                                r#type: "button",
                                class: "w-full flex items-center gap-3 px-4 py-2.5 text-sm font-medium text-text hover:text-accent hover:bg-surface transition-colors",
                                onclick: move |_| {
                                    CREATE_BOARD_MODAL.write().show = true;
                                    is_open.set(false);
                                },
                                Ld { size: 18, icon: LdPlus, class: "text-accent flex-shrink-0" }
                                span { {t("Create Forum")} }
                            }
                            button {
                                r#type: "button",
                                class: "w-full flex items-center gap-3 px-4 py-2.5 text-sm font-medium text-text-muted hover:text-accent hover:bg-surface transition-colors",
                                onclick: move |_| {
                                    *IMPORT_IDENTITY_MODAL.write() = true;
                                    is_open.set(false);
                                },
                                Ld { size: 18, icon: LdDownload, class: "text-accent flex-shrink-0" }
                                span { {t("Import identity or forum")} }
                            }
                        }
                    }
                }
            }
        }
        ImportIdentityModal {
            is_active: IMPORT_IDENTITY_MODAL.signal()
        }
        if let Some((target_key, target_name)) = REMOVE_BOARD_MODAL.read().clone() {
            {
                let (target_is_spectator, active_owner_sk_for_delist) = {
                    let boards = BOARDS.read();
                    match boards.map.get(&target_key) {
                        Some(bd) => {
                            let delist_sk = if !bd.spectator
                                && bd.is_active_owner()
                                && crate::components::app::directory_contract::listing_for_board(
                                    &target_key,
                                )
                                .is_some()
                            {
                                bd.owner_sk.clone().or_else(|| {
                                    (bd.self_sk.key_set_id() == target_key)
                                        .then(|| bd.self_sk.clone())
                                })
                            } else {
                                None
                            };
                            (bd.spectator, delist_sk)
                        }
                        None => (false, None),
                    }
                };
                let can_delist = active_owner_sk_for_delist.is_some();
                let expected = target_name.trim().to_string();
                let matches_name =
                    target_is_spectator || remove_confirm_input.read().trim() == expected;
                rsx! {
                    div {
                        class: "fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4",
                        role: "dialog",
                        aria_modal: "true",
                        tabindex: "0",
                        onmounted: move |evt| {
                            spawn(async move {
                                let _ = evt.set_focus(true).await;
                            });
                        },
                        onkeydown: move |evt: KeyboardEvent| {
                            if evt.key() == Key::Escape {
                                evt.prevent_default();
                                *REMOVE_BOARD_MODAL.write() = None;
                                remove_confirm_input.set(String::new());
                                delist_on_remove.set(false);
                            }
                        },
                        onclick: move |_| {
                            *REMOVE_BOARD_MODAL.write() = None;
                            remove_confirm_input.set(String::new());
                            delist_on_remove.set(false);
                        },
                        div {
                            class: "bg-panel border border-border rounded-xl shadow-2xl max-w-md w-full p-5 space-y-4",
                            onclick: move |event| event.stop_propagation(),
                            div { class: "space-y-1.5",
                                h3 { class: "text-base font-semibold text-text",
                                    {t("Remove forum from this device?")}
                                }
                                p { class: "text-xs sm:text-sm text-text-muted",
                                    if target_is_spectator {
                                        {t("This removes this read-only preview from your forum list.")}
                                    } else {
                                        {t("This removes your local copy and keys for this forum from this device. Your membership stays on the network, so make sure you backed up your identity token before continuing.")}
                                    }
                                }
                            }
                            if !target_is_spectator {
                                div { class: "space-y-2",
                                    p { class: "text-xs text-text-muted",
                                        {t("Type ")}
                                        span { class: "font-mono font-semibold text-text bg-surface px-1.5 py-0.5 rounded border border-border break-all",
                                            "{target_name}"
                                        }
                                        {t(" to confirm:")}
                                    }
                                    input {
                                        r#type: "text",
                                        class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-red-500/50",
                                        placeholder: "{target_name}",
                                        value: "{remove_confirm_input}",
                                        oninput: move |evt| remove_confirm_input.set(evt.value()),
                                    }
                                }
                            }
                            if can_delist {
                                label { class: "flex items-start gap-2.5 p-3 rounded-lg bg-surface border border-border cursor-pointer",
                                    input {
                                        r#type: "checkbox",
                                        class: "w-4 h-4 mt-0.5 rounded border-border accent-accent flex-shrink-0",
                                        checked: *delist_on_remove.read(),
                                        onchange: move |evt| delist_on_remove.set(evt.checked()),
                                    }
                                    div { class: "min-w-0",
                                        p { class: "text-xs sm:text-sm font-medium text-text",
                                            {t("Also unlist this forum from Explore (Public Directory)")}
                                        }
                                        p { class: "text-xs text-text-muted mt-0.5",
                                            {t("Available only because you are the active owner. Removes the public listing for everyone.")}
                                        }
                                    }
                                }
                            }
                            div { class: "flex items-center justify-end gap-2 pt-1",
                                button {
                                    r#type: "button",
                                    class: "px-3.5 py-2 text-xs sm:text-sm rounded-lg bg-surface hover:bg-surface-hover text-text transition-colors",
                                    onclick: move |_| {
                                        *REMOVE_BOARD_MODAL.write() = None;
                                        remove_confirm_input.set(String::new());
                                        delist_on_remove.set(false);
                                    },
                                    {t("Cancel")}
                                }
                                button {
                                    r#type: "button",
                                    disabled: !matches_name,
                                    class: "px-3.5 py-2 text-xs sm:text-sm font-medium rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-40 disabled:cursor-not-allowed text-white transition-colors",
                                    onclick: move |_| {
                                        let should_delist = *delist_on_remove.peek();
                                        let delist_sk = active_owner_sk_for_delist.clone();
                                        *REMOVE_BOARD_MODAL.write() = None;
                                        remove_confirm_input.set(String::new());
                                        delist_on_remove.set(false);
                                        if should_delist {
                                            if let Some(owner_sk) = delist_sk {
                                                wasm_bindgen_futures::spawn_local(async move {
                                                    match crate::components::app::directory_contract::delist_board(owner_sk).await {
                                                        Ok(()) => crate::components::app::toasts::show(t("Forum unlisted from Explore.")),
                                                        Err(err) => crate::components::app::toasts::show_error(tf(
                                                            "Could not unlist forum from Explore: {error}",
                                                            &[("error", &err)],
                                                        )),
                                                    }
                                                });
                                            }
                                        }
                                        remove_board_from_device(target_key);
                                    },
                                    {t("Remove from this device")}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
