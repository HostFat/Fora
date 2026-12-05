//! Permissionless Public Board Directory ("Explore") view.
//!
//! Displays two independent buckets from the global `fora-directory-contract`:
//! - `Active Now` (top 50 boards by latest activity)
//! - `Top (30d)` (top 50 boards by unique daily contributors in the last 30 days)
//! Plus client-side search, tag filtering, a "New" boards filter (`first_listed_at`),
//! and the user's global opt-out toggle for background directory activity pings.

use crate::components::app::{
    directory_contract::{
        self, DIRECTORY_LOADING, DIRECTORY_STATE, DIRECTORY_SYNCED,
    },
    hide_directory_board, parse_board_id_for_blacklist, set_share_directory_activity,
    unhide_directory_board, BOARDS, CURRENT_BOARD, DIRECTORY_HIDDEN_BOARDS,
    SHARE_DIRECTORY_ACTIVITY,
};
use crate::components::board_list::{
    board_badge_style, board_initials, short_board_id, BoardMonogram,
};
use crate::components::icons::{BackHomeIcons, Ld};
use crate::i18n::{t, tf};
use crate::util::format_dm_message_time;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdClock, LdEyeOff, LdFlame, LdGlobe, LdLink, LdRefreshCw, LdSearch, LdSettings, LdSparkles,
    LdUsers, LdX,
};
use fora_core::crypto::KeySetId;
use fora_directory_core::{DirectoryBoardEntryV1, MS_PER_DAY};
use std::collections::BTreeSet;
use web_sys::window;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MobileBucketTab {
    ActiveNow,
    Top30d,
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn format_short_date(ts_ms: i64) -> String {
    crate::util::format_dm_list_time(ts_ms)
}

fn format_short_board_id(id: &str) -> String {
    if id.len() <= 16 {
        id.to_string()
    } else {
        format!("{}…{}", &id[..8], &id[id.len() - 6..])
    }
}

fn open_public_board(owner_bytes: [u8; 32]) {
    let b58 = bs58::encode(owner_bytes).into_string();
    let already_joined = BOARDS
        .peek()
        .map
        .contains_key(&KeySetId::from_bytes(owner_bytes));
    let target = if already_joined {
        format!("/forum/{b58}")
    } else {
        format!("/view/{b58}")
    };
    if let Some(win) = window() {
        let _ = win.location().set_hash(&target);
    }
}

fn matches_filters(entry: &DirectoryBoardEntryV1, query: &str, selected_tag: &str) -> bool {
    if !selected_tag.is_empty() && !entry.listing.tag.eq_ignore_ascii_case(selected_tag) {
        return false;
    }
    if query.is_empty() {
        return true;
    }
    let q = query.to_lowercase();
    entry.listing.name.to_lowercase().contains(&q)
        || entry.listing.description.to_lowercase().contains(&q)
        || entry.listing.tag.to_lowercase().contains(&q)
}

#[component]
fn DirectoryBoardCard(
    entry: DirectoryBoardEntryV1,
    ref_day: u32,
    now: i64,
) -> Element {
    let owner_bytes = entry.listing.board_owner;
    let owner_key = KeySetId::from_bytes(owner_bytes);
    let board_id_b58 = bs58::encode(owner_bytes).into_string();
    let short_id = short_board_id(&board_id_b58);
    let initials = board_initials(&entry.listing.name);
    let badge_style = board_badge_style(&owner_key);
    let already_joined = BOARDS.read().map.contains_key(&owner_key);
    let score_7d = entry.score_7d(ref_day);
    let score_30d = entry.score_30d(ref_day);
    let last_act = entry.last_activity_at();
    let is_new = now.saturating_sub(entry.listing.first_listed_at) <= 7 * MS_PER_DAY;
    let last_act_label = format_dm_message_time(last_act);
    let listed_label = format_short_date(entry.listing.first_listed_at);

    rsx! {
        div { class: "rounded-xl border border-border bg-panel hover:border-accent/50 transition-colors p-4 flex flex-col gap-2.5",
            div { class: "flex items-start justify-between gap-2.5",
                div { class: "flex items-start gap-2.5 min-w-0 flex-1",
                    div { class: "mt-0.5 flex-shrink-0",
                        BoardMonogram { initials, badge_style, compact: false }
                    }
                    div { class: "min-w-0 flex-1",
                        button {
                            r#type: "button",
                            class: "block w-full text-left text-base sm:text-lg font-bold leading-snug text-text hover:text-accent hover:underline transition-colors",
                            title: "{entry.listing.name}",
                            aria_label: tf("Open forum {name}", &[("name", &entry.listing.name)]),
                            onclick: move |_| open_public_board(owner_bytes),
                            span { class: "line-clamp-2 break-words",
                                "{entry.listing.name}"
                            }
                        }
                        div { class: "flex items-center gap-1.5 flex-wrap mt-1",
                            span {
                                class: "font-mono text-[11px] text-text-muted",
                                title: "{board_id_b58}",
                                "{short_id}"
                            }
                            if !entry.listing.tag.is_empty() {
                                span { class: "px-2 py-0.5 rounded-full bg-surface border border-border text-[11px] text-text-muted font-medium",
                                    "#{entry.listing.tag}"
                                }
                            }
                            if is_new {
                                span { class: "px-1.5 py-0.5 rounded-full bg-accent/15 text-accent text-[10px] font-semibold uppercase tracking-wide",
                                    {t("New")}
                                }
                            }
                            if already_joined {
                                span { class: "px-1.5 py-0.5 rounded-full bg-surface border border-accent/40 text-accent text-[10px] font-medium",
                                    {t("Joined")}
                                }
                            }
                        }
                        if !entry.listing.description.is_empty() {
                            p { class: "text-xs sm:text-sm text-text-muted mt-1.5 line-clamp-2 break-words",
                                "{entry.listing.description}"
                            }
                        }
                    }
                }
                div { class: "flex items-center gap-1.5 flex-shrink-0",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center justify-center p-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                        title: t("Copy public preview link"),
                        aria_label: t("Copy public preview link"),
                        onclick: {
                            let board_id_b58 = bs58::encode(owner_bytes).into_string();
                            move |_| {
                                let url =
                                    crate::util::freenet_open_url(&format!("/view/{board_id_b58}"));
                                crate::util::copy_to_clipboard(&url);
                                crate::components::app::toasts::show(t(
                                    "Public preview link copied.",
                                ));
                            }
                        },
                        Ld { icon: LdLink, size: 14 }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center justify-center p-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                        title: t("Hide forum from Explore"),
                        aria_label: t("Hide forum from Explore"),
                        onclick: {
                            let board_id_b58 = bs58::encode(owner_bytes).into_string();
                            let board_label = entry.listing.name.clone();
                            move |_| {
                                hide_directory_board(board_id_b58.clone(), board_label.clone());
                                crate::components::app::toasts::show(t("Forum hidden from Explore."));
                            }
                        },
                        Ld { icon: LdEyeOff, size: 14 }
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors",
                        onclick: move |_| open_public_board(owner_bytes),
                        {if already_joined { t("Open") } else { t("View") }}
                    }
                }
            }

            div { class: "flex items-center justify-between gap-2 flex-wrap text-[11px] text-text-muted pt-1 border-t border-border/50",
                div { class: "flex items-center gap-3 flex-wrap",
                    span {
                        class: "inline-flex items-center gap-1",
                        title: t("Unique daily contributors in the last 7 / 30 days"),
                        Ld { icon: LdUsers, size: 12, class: "text-accent" }
                        {if score_30d == 0 {
                            t("New listing")
                        } else {
                            tf(
                                "{score_7d} (7d) · {score_30d} (30d)",
                                &[
                                    ("score_7d", &score_7d.to_string()),
                                    ("score_30d", &score_30d.to_string()),
                                ],
                            )
                        }}
                    }
                    span {
                        class: "inline-flex items-center gap-1",
                        title: t("Latest activity"),
                        Ld { icon: LdClock, size: 12 }
                        "{last_act_label}"
                    }
                }
                span { title: t("First listed in directory"),
                    {tf("Listed {date}", &[("date", &listed_label)])}
                }
            }
        }
    }
}

#[component]
pub fn ExploreView() -> Element {
    let mut search_query = use_signal(String::new);
    let mut selected_tag = use_signal(String::new);
    let mut only_new = use_signal(|| false);
    let mut mobile_tab = use_signal(|| MobileBucketTab::ActiveNow);
    let mut blacklist_modal_open = use_signal(|| false);
    let mut blacklist_input = use_signal(String::new);
    let mut blacklist_error = use_signal(|| None::<String>);

    use_effect(move || {
        spawn(async {
            let _ = directory_contract::load_directory(false).await;
        });
    });

    let state = DIRECTORY_STATE.read().clone();
    let hidden_boards = DIRECTORY_HIDDEN_BOARDS.read().clone();
    let hidden_count = hidden_boards.len();
    let synced = *DIRECTORY_SYNCED.read();
    let loading = *DIRECTORY_LOADING.read();
    let share_activity = *SHARE_DIRECTORY_ACTIVITY.read();
    let now = now_ms();
    let ref_day = state.max_day();

    let is_hidden = |entry: &DirectoryBoardEntryV1| -> bool {
        let b58 = bs58::encode(entry.listing.board_owner).into_string();
        hidden_boards.contains_key(&b58)
    };

    let back_target = CURRENT_BOARD
        .read()
        .owner_key
        .map(|vk| format!("/forum/{}", bs58::encode(vk.as_bytes()).into_string()))
        .unwrap_or_else(|| "/".to_string());

    let visible_entries: Vec<&DirectoryBoardEntryV1> = state
        .entries
        .iter()
        .filter(|e| !is_hidden(e))
        .collect();

    let all_tags: Vec<String> = visible_entries
        .iter()
        .filter_map(|e| {
            let t = e.listing.tag.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_lowercase())
            }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let query = search_query.read().trim().to_string();
    let cur_tag = selected_tag.read().clone();

    let active_now: Vec<DirectoryBoardEntryV1> = state
        .active_now_ranked()
        .into_iter()
        .filter(|e| !is_hidden(e) && matches_filters(e, &query, &cur_tag))
        .cloned()
        .collect();

    let top_30d: Vec<DirectoryBoardEntryV1> = state
        .top_30d_ranked()
        .into_iter()
        .filter(|e| !is_hidden(e) && matches_filters(e, &query, &cur_tag))
        .cloned()
        .collect();

    let mut newest_boards: Vec<DirectoryBoardEntryV1> = visible_entries
        .iter()
        .copied()
        .filter(|e| matches_filters(e, &query, &cur_tag))
        .cloned()
        .collect();
    newest_boards.sort_by(|a, b| {
        b.listing
            .first_listed_at
            .cmp(&a.listing.first_listed_at)
            .then_with(|| b.last_activity_at().cmp(&a.last_activity_at()))
    });

    let total_raw = state.entries.len();
    let total_listed = visible_entries.len();
    let recent_new_count = visible_entries
        .iter()
        .filter(|e| now.saturating_sub(e.listing.first_listed_at) <= 14 * MS_PER_DAY)
        .count();

    let mut add_blacklist_entry = {
        let entries_snapshot = state.entries.clone();
        move || {
            let raw = blacklist_input.peek().clone();
            match parse_board_id_for_blacklist(&raw) {
                Ok(canonical_id) => {
                    let known_name = entries_snapshot
                        .iter()
                        .find(|e| bs58::encode(e.listing.board_owner).into_string() == canonical_id)
                        .map(|e| e.listing.name.clone())
                        .unwrap_or_default();
                    hide_directory_board(canonical_id, known_name);
                    blacklist_input.set(String::new());
                    blacklist_error.set(None);
                    crate::components::app::toasts::show(t("Forum added to blacklist."));
                }
                Err(err) => {
                    blacklist_error.set(Some(err));
                }
            }
        }
    };

    let show_new_only = *only_new.read();
    let current_mobile_tab = *mobile_tab.read();

    rsx! {
        div { class: "flex-1 flex flex-col bg-bg overflow-hidden min-h-0",
            // Page header
            div { class: "px-4 py-3 border-b border-border flex items-center justify-between gap-2 flex-shrink-0",
                div { class: "flex items-center gap-2.5 min-w-0",
                    button {
                        r#type: "button",
                        class: "md:hidden inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-accent text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
                        title: t("Back"),
                        onclick: move |_| {
                            if let Some(win) = window() {
                                let _ = win.location().set_hash(&back_target);
                            }
                        },
                        BackHomeIcons { size: 14 }
                    }
                    h2 { class: "text-base sm:text-lg font-semibold text-text flex items-center gap-2 truncate",
                        Ld { icon: LdGlobe, size: 18, class: "text-accent flex-shrink-0" }
                        span { class: "truncate", {t("Explore Public Forums")} }
                    }
                    if total_listed > 0 {
                        span { class: "hidden sm:inline-flex px-2 py-0.5 rounded-full bg-surface border border-border text-xs text-text-muted",
                            "{total_listed}"
                        }
                    }
                }
                div { class: "flex items-center gap-2 flex-shrink-0",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text transition-colors flex-shrink-0",
                        title: t("Directory settings & hidden forums"),
                        aria_label: t("Directory settings"),
                        onclick: move |_| {
                            blacklist_error.set(None);
                            blacklist_modal_open.set(true);
                        },
                        Ld { icon: LdSettings, size: 14, class: "text-text-muted" }
                        span { class: "hidden sm:inline", {t("Settings")} }
                        if hidden_count > 0 {
                            span {
                                class: "px-1.5 py-0.5 rounded-full bg-panel border border-border text-[11px] text-text-muted",
                                title: tf("{count} hidden forum(s)", &[("count", &hidden_count.to_string())]),
                                "{hidden_count}"
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text transition-colors flex-shrink-0",
                        title: t("Refresh directory from Freenet"),
                        disabled: loading,
                        onclick: move |_| {
                            spawn(async {
                                let _ = directory_contract::load_directory(true).await;
                            });
                        },
                        Ld {
                            icon: LdRefreshCw,
                            size: 14,
                            class: if loading { "animate-spin text-accent" } else { "text-accent" },
                        }
                        span { class: "hidden sm:inline", {t("Refresh")} }
                    }
                }
            }

            // Main scrollable body
            div { class: "flex-1 overflow-y-auto",
                div { class: "max-w-6xl mx-auto px-3 sm:px-6 py-4 space-y-4",
                    // Search + New filter + Tag chips
                    div { class: "flex flex-col gap-2.5",
                        div { class: "flex items-center gap-2 flex-wrap",
                            div { class: "relative flex-1 min-w-[200px]",
                                span { class: "absolute left-3 top-1/2 -translate-y-1/2 text-text-muted pointer-events-none",
                                    Ld { icon: LdSearch, size: 14 }
                                }
                                input {
                                    r#type: "text",
                                    class: "w-full pl-9 pr-8 py-1.5 rounded-lg bg-surface border border-border text-sm text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                                    placeholder: t("Search public forums by name, description, or tag…"),
                                    value: "{search_query}",
                                    oninput: move |evt| search_query.set(evt.value()),
                                }
                                if !search_query.read().is_empty() {
                                    button {
                                        r#type: "button",
                                        class: "absolute right-2 top-1/2 -translate-y-1/2 p-1 text-text-muted hover:text-text",
                                        aria_label: t("Clear search"),
                                        onclick: move |_| search_query.set(String::new()),
                                        Ld { icon: LdX, size: 14 }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: if show_new_only {
                                    "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent text-white text-xs sm:text-sm font-medium transition-colors"
                                } else {
                                    "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs sm:text-sm font-medium transition-colors"
                                },
                                onclick: move |_| {
                                    let next = !*only_new.peek();
                                    only_new.set(next);
                                },
                                Ld { icon: LdSparkles, size: 14 }
                                span { {t("New")} }
                                if recent_new_count > 0 {
                                    span { class: if show_new_only {
                                        "px-1.5 py-0.5 rounded-full bg-white/20 text-[11px]"
                                    } else {
                                        "px-1.5 py-0.5 rounded-full bg-panel text-text-muted text-[11px]"
                                    },
                                        "{recent_new_count}"
                                    }
                                }
                            }
                        }

                        if !all_tags.is_empty() {
                            div { class: "flex items-center gap-1.5 flex-wrap",
                                button {
                                    r#type: "button",
                                    class: if cur_tag.is_empty() {
                                        "px-2.5 py-1 rounded-full bg-accent/15 border border-accent/50 text-accent text-xs font-medium"
                                    } else {
                                        "px-2.5 py-1 rounded-full bg-surface border border-border text-text-muted hover:text-text text-xs"
                                    },
                                    onclick: move |_| selected_tag.set(String::new()),
                                    {t("All tags")}
                                }
                                for tag in all_tags.iter() {
                                    {
                                        let t = tag.clone();
                                        let is_sel = cur_tag.eq_ignore_ascii_case(&t);
                                        rsx! {
                                            button {
                                                key: "tag-{t}",
                                                r#type: "button",
                                                class: if is_sel {
                                                    "px-2.5 py-1 rounded-full bg-accent/15 border border-accent/50 text-accent text-xs font-medium"
                                                } else {
                                                    "px-2.5 py-1 rounded-full bg-surface border border-border text-text-muted hover:text-text text-xs"
                                                },
                                                onclick: move |_| {
                                                    if is_sel {
                                                        selected_tag.set(String::new());
                                                    } else {
                                                        selected_tag.set(t.clone());
                                                    }
                                                },
                                                "#{tag}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Empty / loading states
                    if !synced && loading && total_raw == 0 {
                        div { class: "rounded-xl border border-border bg-panel p-8 text-center text-sm text-text-muted",
                            {t("Loading public forums from Freenet…")}
                        }
                    } else if total_raw == 0 {
                        div { class: "rounded-xl border border-border bg-panel p-8 text-center space-y-2",
                            p { class: "text-base font-medium text-text", {t("No public forums listed yet")} }
                            p { class: "text-xs sm:text-sm text-text-muted max-w-md mx-auto",
                                {t("Forum owners can opt-in when creating a public forum or anytime under Forum Settings → Public Directory.")}
                            }
                        }
                    } else if total_listed == 0 {
                        div { class: "rounded-xl border border-border bg-panel p-8 text-center space-y-3",
                            p { class: "text-base font-medium text-text", {t("All listed forums are currently hidden")} }
                            p { class: "text-xs sm:text-sm text-text-muted max-w-md mx-auto",
                                {tf("You have {count} forum(s) in your local blacklist.", &[("count", &hidden_count.to_string())])}
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-accent transition-colors",
                                onclick: move |_| blacklist_modal_open.set(true),
                                {t("Manage hidden forums")}
                            }
                        }
                    } else if show_new_only {
                        // Dedicated "Newest Boards" view when the New filter is active
                        div { class: "space-y-3",
                            div { class: "flex items-center justify-between gap-2",
                                h3 { class: "text-sm font-semibold text-text flex items-center gap-1.5",
                                    Ld { icon: LdSparkles, size: 15, class: "text-accent" }
                                    span { {t("Newest Listed Forums")} }
                                }
                                span { class: "text-xs text-text-muted",
                                    {tf("{count} forum(s)", &[("count", &newest_boards.len().to_string())])}
                                }
                            }
                            if newest_boards.is_empty() {
                                p { class: "text-sm text-text-muted py-6 text-center",
                                    {t("No forums match your current filter.")}
                                }
                            } else {
                                div { class: "grid grid-cols-1 lg:grid-cols-2 gap-3",
                                    for entry in newest_boards.into_iter() {
                                        {
                                            let key = bs58::encode(entry.listing.board_owner).into_string();
                                            rsx! {
                                                DirectoryBoardCard {
                                                    key: "new-{key}",
                                                    entry,
                                                    ref_day,
                                                    now,
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        // Mobile bucket switcher (Active Now / Top 30d)
                        div { class: "flex lg:hidden gap-2",
                            button {
                                r#type: "button",
                                class: if current_mobile_tab == MobileBucketTab::ActiveNow {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-accent text-white text-xs font-medium"
                                } else {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-surface border border-border text-text-muted text-xs font-medium"
                                },
                                onclick: move |_| mobile_tab.set(MobileBucketTab::ActiveNow),
                                Ld { icon: LdClock, size: 14 }
                                span { {tf("Active Now ({count})", &[("count", &active_now.len().to_string())])} }
                            }
                            button {
                                r#type: "button",
                                class: if current_mobile_tab == MobileBucketTab::Top30d {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-accent text-white text-xs font-medium"
                                } else {
                                    "flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-surface border border-border text-text-muted text-xs font-medium"
                                },
                                onclick: move |_| mobile_tab.set(MobileBucketTab::Top30d),
                                Ld { icon: LdFlame, size: 14 }
                                span { {tf("Top 30d ({count})", &[("count", &top_30d.len().to_string())])} }
                            }
                        }

                        // Two-column layout on desktop, tabbed on mobile
                        div { class: "grid grid-cols-1 lg:grid-cols-2 gap-5 items-start",
                            // Column 1: Active Now
                            div {
                                class: if current_mobile_tab == MobileBucketTab::ActiveNow {
                                    "space-y-3"
                                } else {
                                    "hidden lg:block space-y-3"
                                },
                                div { class: "flex items-center justify-between gap-2 pb-1 border-b border-border/70",
                                    div {
                                        h3 { class: "text-sm font-semibold text-text flex items-center gap-1.5",
                                            Ld { icon: LdClock, size: 15, class: "text-accent" }
                                            span { {t("Active Now")} }
                                        }
                                        p { class: "text-[11px] text-text-muted",
                                            {t("Latest activity across listed public forums (up to 50)")}
                                        }
                                    }
                                    span { class: "text-xs text-text-muted", "{active_now.len()}" }
                                }
                                if active_now.is_empty() {
                                    p { class: "text-xs text-text-muted py-4 text-center",
                                        {t("No forums match your filter.")}
                                    }
                                } else {
                                    div { class: "space-y-2.5",
                                        for entry in active_now.into_iter() {
                                            {
                                                let key = bs58::encode(entry.listing.board_owner).into_string();
                                                rsx! {
                                                    DirectoryBoardCard {
                                                        key: "active-{key}",
                                                        entry,
                                                        ref_day,
                                                        now,
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Column 2: Top (30d)
                            div {
                                class: if current_mobile_tab == MobileBucketTab::Top30d {
                                    "space-y-3"
                                } else {
                                    "hidden lg:block space-y-3"
                                },
                                div { class: "flex items-center justify-between gap-2 pb-1 border-b border-border/70",
                                    div {
                                        h3 { class: "text-sm font-semibold text-text flex items-center gap-1.5",
                                            Ld { icon: LdFlame, size: 15, class: "text-accent" }
                                            span { {t("Top (30d)")} }
                                        }
                                        p { class: "text-[11px] text-text-muted",
                                            {t("Most active by unique daily contributors in the last 30 days (up to 50)")}
                                        }
                                    }
                                    span { class: "text-xs text-text-muted", "{top_30d.len()}" }
                                }
                                if top_30d.is_empty() {
                                    p { class: "text-xs text-text-muted py-4 text-center",
                                        {t("No forums match your filter.")}
                                    }
                                } else {
                                    div { class: "space-y-2.5",
                                        for entry in top_30d.into_iter() {
                                            {
                                                let key = bs58::encode(entry.listing.board_owner).into_string();
                                                rsx! {
                                                    DirectoryBoardCard {
                                                        key: "top-{key}",
                                                        entry,
                                                        ref_day,
                                                        now,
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
                crate::components::app::AppFooter {}
            }
        }

        // Directory Settings modal (global activity default + hidden boards blacklist)
        if *blacklist_modal_open.read() {
            div {
                class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                role: "dialog",
                aria_modal: "true",
                tabindex: "0",
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Escape {
                        evt.prevent_default();
                        blacklist_modal_open.set(false);
                    }
                },
                div {
                    class: "absolute inset-0 bg-black/50",
                    onclick: move |_| blacklist_modal_open.set(false),
                }
                div {
                    class: "relative z-10 w-full max-w-md bg-panel rounded-xl shadow-xl border border-border overflow-hidden flex flex-col max-h-[85vh]",
                    onclick: move |evt| evt.stop_propagation(),
                    div { class: "px-5 py-4 border-b border-border flex items-center justify-between flex-shrink-0",
                        h3 { class: "text-base font-semibold text-text inline-flex items-center gap-2",
                            Ld { icon: LdSettings, size: 16, class: "text-accent" }
                            span { {t("Directory Settings")} }
                        }
                        button {
                            r#type: "button",
                            class: "p-1 text-text-muted hover:text-text transition-colors",
                            aria_label: t("Close"),
                            onclick: move |_| blacklist_modal_open.set(false),
                            Ld { icon: LdX, size: 16 }
                        }
                    }
                    div { class: "px-5 py-4 space-y-5 overflow-y-auto",
                        // Default activity sharing toggle
                        div { class: "rounded-lg bg-surface border border-border p-3 space-y-1.5",
                            label { class: "flex items-start gap-2.5 cursor-pointer",
                                input {
                                    r#type: "checkbox",
                                    class: "w-4 h-4 mt-0.5 rounded border-border accent-accent flex-shrink-0",
                                    checked: share_activity,
                                    onchange: move |evt| {
                                        set_share_directory_activity(evt.checked());
                                    },
                                }
                                div { class: "min-w-0",
                                    p { class: "text-xs sm:text-sm font-medium text-text",
                                        {t("Share activity on public forums by default")}
                                    }
                                    p { class: "text-xs text-text-muted mt-0.5",
                                        {t("Applies unless overridden per forum in Forum Settings or the post composer. Sends at most one anonymous daily PoW ping; message text and your identity are never shared.")}
                                    }
                                }
                            }
                        }

                        // Hidden boards (Blacklist)
                        div { class: "border-t border-border/60 pt-4 space-y-3",
                            div { class: "flex items-center justify-between gap-2",
                                h4 { class: "text-sm font-semibold text-text inline-flex items-center gap-1.5",
                                    Ld { icon: LdEyeOff, size: 15, class: "text-accent" }
                                    span { {t("Hidden forums (Blacklist)")} }
                                }
                                if hidden_count > 0 {
                                    span { class: "px-2 py-0.5 rounded-full bg-surface border border-border text-[11px] text-text-muted",
                                        "{hidden_count}"
                                    }
                                }
                            }
                            div { class: "space-y-2",
                                label { class: "block text-xs font-medium text-text-muted",
                                    {t("Add a forum to hide by ID or link")}
                                }
                                div { class: "flex items-center gap-2",
                                    input {
                                        r#type: "text",
                                        class: "flex-1 min-w-0 px-3 py-1.5 rounded-lg bg-surface border border-border text-xs sm:text-sm text-text placeholder:text-text-muted font-mono focus:outline-none focus:border-accent",
                                        placeholder: t("Forum ID (base58) or /forum/… link"),
                                        value: "{blacklist_input}",
                                        oninput: move |evt| {
                                            blacklist_input.set(evt.value());
                                            blacklist_error.set(None);
                                        },
                                        onkeydown: {
                                            let mut add_on_enter = add_blacklist_entry.clone();
                                            move |evt: KeyboardEvent| {
                                                if evt.key() == Key::Enter {
                                                    evt.prevent_default();
                                                    add_on_enter();
                                                }
                                            }
                                        },
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
                                        onclick: move |_| add_blacklist_entry(),
                                        {t("Add")}
                                    }
                                }
                                if let Some(err) = blacklist_error.read().as_ref() {
                                    p { class: "text-xs text-red-400", "{err}" }
                                }
                            }

                            div { class: "space-y-2",
                                if hidden_boards.is_empty() {
                                    p { class: "text-xs sm:text-sm text-text-muted",
                                        {t("No hidden forums. Click the eye-off icon on any forum in Explore or paste its ID above.")}
                                    }
                                } else {
                                    for (bid, saved_label) in hidden_boards.iter() {
                                        {
                                            let bid_remove = bid.clone();
                                            let live_name = state
                                                .entries
                                                .iter()
                                                .find(|e| bs58::encode(e.listing.board_owner).into_string() == *bid)
                                                .map(|e| e.listing.name.clone());
                                            let display_label = live_name
                                                .filter(|s| !s.is_empty())
                                                .or_else(|| (!saved_label.is_empty()).then(|| saved_label.clone()))
                                                .unwrap_or_else(|| t("Hidden forum"));
                                            let short_id = format_short_board_id(bid);
                                            rsx! {
                                                div {
                                                    key: "hidden-{bid}",
                                                    class: "flex items-center justify-between gap-3 px-3 py-2 rounded-lg bg-surface border border-border",
                                                    div { class: "min-w-0",
                                                        p { class: "text-sm font-medium text-text truncate", "{display_label}" }
                                                        p {
                                                            class: "text-xs font-mono text-text-muted truncate",
                                                            title: "{bid}",
                                                            "{short_id}"
                                                        }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2.5 py-1 rounded-lg bg-panel hover:bg-surface-hover border border-border text-xs font-medium text-accent transition-colors flex-shrink-0",
                                                        onclick: move |_| {
                                                            unhide_directory_board(&bid_remove);
                                                            crate::components::app::toasts::show(t("Forum restored to Explore."));
                                                        },
                                                        {t("Remove")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "px-5 py-3 border-t border-border flex justify-end flex-shrink-0",
                        button {
                            r#type: "button",
                            class: "px-4 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-sm text-text transition-colors",
                            onclick: move |_| blacklist_modal_open.set(false),
                            {t("Close")}
                        }
                    }
                }
            }
        }
    }
}
