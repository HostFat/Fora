//! Unified Home Feed (`#/feed`) aggregating activity across all joined,
//! non-muted forums using strictly local, deterministic, transparent views:
//! - Unread: topics with activity newer than the user's last read timestamp
//! - Recent: newest activity with optional anti-noise balancing (max 3 consecutive per forum)
//! - Active (7d): most discussed topics over the last 7 days

use crate::board_data::NotificationMode;
use crate::components::app::{topic_contract, topic_meta_contract, Route, BOARDS, READING_WIDTH};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdCheck, LdFlame, LdInbox, LdMessageSquare, LdRss, LdSparkles,
};
use fora_core::crypto::KeySetId;

const SEVEN_DAYS_MS: i64 = 7 * 86_400_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FeedTab {
    Unread,
    Recent,
    Active7d,
}

#[derive(Clone)]
struct FeedTopicItem {
    board_vk: KeySetId,
    board_id: String,
    board_name: String,
    topic_id_b58: String,
    title: String,
    preview: String,
    author: String,
    section_name: Option<String>,
    last_activity: i64,
    reply_count: u32,
    unread: bool,
    tags: Vec<String>,
    solved: bool,
}

/// Reorder a `Recent` list so at most `max_run` consecutive topics come from the
/// same forum when other forums still have topics waiting (deterministic anti-noise balancing).
fn balance_consecutive_by_board(items: Vec<FeedTopicItem>, max_run: usize) -> Vec<FeedTopicItem> {
    if items.len() <= max_run || max_run == 0 {
        return items;
    }
    let mut remaining = items;
    let mut out = Vec::with_capacity(remaining.len());
    let mut last_board: Option<KeySetId> = None;
    let mut run_len = 0usize;

    while !remaining.is_empty() {
        let pick_idx = if run_len >= max_run {
            remaining
                .iter()
                .position(|item| Some(item.board_vk) != last_board)
                .unwrap_or(0)
        } else {
            0
        };
        let chosen = remaining.remove(pick_idx);
        if Some(chosen.board_vk) == last_board {
            run_len += 1;
        } else {
            last_board = Some(chosen.board_vk);
            run_len = 1;
        }
        out.push(chosen);
    }
    out
}

#[component]
pub fn FeedView() -> Element {
    let navigator = navigator();
    let mut tab = use_signal(|| FeedTab::Recent);
    let mut selected_board = use_signal(String::new);
    let mut balance_noisy_forums = use_signal(|| true);

    use_effect(move || {
        let board_vks: Vec<KeySetId> = BOARDS
            .read()
            .map
            .iter()
            .filter(|(_, b)| !b.spectator && b.notification_mode != NotificationMode::Muted)
            .map(|(vk, _)| *vk)
            .collect();
        for vk in board_vks {
            topic_meta_contract::ensure_meta_loaded(vk);
        }
    });

    let width_class = READING_WIDTH.read().container_class();
    let now_ms = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );

    let (board_choices, mut items): (Vec<(String, String)>, Vec<FeedTopicItem>) = {
        let boards_guard = BOARDS.read();
        let mut choices = Vec::new();
        let mut all_items = Vec::new();

        for (vk, raw_board) in boards_guard.map.iter() {
            if raw_board.spectator || raw_board.notification_mode == NotificationMode::Muted {
                continue;
            }
            let board = raw_board.clone().with_merged_topics();
            let bid = bs58::encode(vk.as_bytes()).into_string();
            let bname = board
                .board_state
                .configuration
                .configuration
                .display
                .name
                .as_public_bytes()
                .map(|b| String::from_utf8_lossy(b).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| t("Forum"));
            choices.push((bid.clone(), bname.clone()));

            let topics_idx = &board.board_state.topics;
            for entry in &topics_idx.entries {
                let tid = entry.entry.topic_id;
                if topics_idx.is_hidden(&tid) || topics_idx.merged_into(&tid).is_some() {
                    continue;
                }
                let activity = topics_idx.activity_for(&tid);
                let last_at = activity
                    .map(|a| a.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                let reply_count = activity.map(|a| a.activity.reply_count).unwrap_or(0);
                let unread = last_at > board.topic_last_read(&tid);
                let title = topic_contract::read_text(&board, &entry.entry.title)
                    .unwrap_or_else(|| t("Untitled"));
                let preview = topic_contract::read_text(&board, &entry.entry.preview)
                    .map(|raw| crate::util::mentions::readable_mentions(&raw))
                    .unwrap_or_default();
                let author = board
                    .display_nickname(entry.entry.author)
                    .unwrap_or_else(|| {
                        let s = bs58::encode(entry.entry.author.as_bytes()).into_string();
                        s.chars().take(8).collect()
                    });
                let section_name = topics_idx
                    .section_of(&tid)
                    .0
                    .and_then(|sid| topic_contract::section_name(&board, &sid));
                let meta = topic_meta_contract::effective_topic_meta(&board, tid);

                all_items.push(FeedTopicItem {
                    board_vk: *vk,
                    board_id: bid.clone(),
                    board_name: bname.clone(),
                    topic_id_b58: bs58::encode(tid.as_bytes()).into_string(),
                    title,
                    preview,
                    author,
                    section_name,
                    last_activity: last_at,
                    reply_count,
                    unread,
                    tags: meta.tags,
                    solved: meta.accepted_answer.is_some(),
                });
            }
        }
        choices.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
        (choices, all_items)
    };

    let board_filter = selected_board.read().clone();
    if !board_filter.is_empty() {
        items.retain(|i| i.board_id == board_filter);
    }

    let unread_total = items.iter().filter(|i| i.unread).count();
    let active_tab = *tab.read();
    let apply_balance = *balance_noisy_forums.read();

    let visible: Vec<FeedTopicItem> = match active_tab {
        FeedTab::Unread => {
            let mut list: Vec<_> = items.into_iter().filter(|i| i.unread).collect();
            list.sort_by(|a, b| b.last_activity.cmp(&a.last_activity));
            list
        }
        FeedTab::Recent => {
            items.sort_by(|a, b| b.last_activity.cmp(&a.last_activity));
            if apply_balance && board_filter.is_empty() {
                balance_consecutive_by_board(items, 3)
            } else {
                items
            }
        }
        FeedTab::Active7d => {
            let cutoff = now_ms.saturating_sub(SEVEN_DAYS_MS);
            let mut list: Vec<_> = items
                .into_iter()
                .filter(|i| i.last_activity >= cutoff)
                .collect();
            list.sort_by(|a, b| {
                b.reply_count
                    .cmp(&a.reply_count)
                    .then_with(|| b.last_activity.cmp(&a.last_activity))
            });
            list
        }
    };
    let visible: Vec<FeedTopicItem> = visible.into_iter().take(100).collect();

    let tab_btn = |is_active: bool| {
        if is_active {
            "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
        } else {
            "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text-muted hover:text-text transition-colors"
        }
    };

    rsx! {
        div { class: "flex-1 flex flex-col overflow-y-auto",
            div { class: "{width_class} py-4 sm:py-6 flex-1 flex flex-col gap-4",
                // Header
                div { class: "flex items-center justify-between gap-3 flex-wrap",
                    div { class: "flex items-center gap-2.5 min-w-0",
                        Ld { icon: LdRss, size: 20, class: "text-accent flex-shrink-0" }
                        div { class: "min-w-0",
                            h1 { class: "text-lg sm:text-xl font-bold text-text truncate",
                                {t("Unified Feed")}
                            }
                            p { class: "text-xs text-text-muted",
                                {t("Deterministic local stream across your joined non-muted forums.")}
                            }
                        }
                    }
                    if board_choices.len() > 1 {
                        select {
                            class: "px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text max-w-[220px]",
                            value: "{selected_board}",
                            onchange: move |evt| selected_board.set(evt.value()),
                            option { value: "", {t("All joined forums")} }
                            for (bid, bname) in board_choices.iter() {
                                option { key: "feed-opt-{bid}", value: "{bid}", "{bname}" }
                            }
                        }
                    }
                }

                // 3 deterministic tabs + anti-noise balance toggle
                div { class: "flex items-center justify-between gap-2 flex-wrap",
                    div { class: "flex items-center gap-1.5 flex-wrap",
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == FeedTab::Unread),
                            onclick: move |_| tab.set(FeedTab::Unread),
                            Ld { icon: LdInbox, size: 13 }
                            span { {t("Unread")} }
                            if unread_total > 0 {
                                span { class: "px-1.5 py-0.2 rounded-full bg-white/20 text-[10px] font-bold",
                                    "{unread_total}"
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == FeedTab::Recent),
                            onclick: move |_| tab.set(FeedTab::Recent),
                            Ld { icon: LdSparkles, size: 13 }
                            span { {t("Recent")} }
                        }
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == FeedTab::Active7d),
                            onclick: move |_| tab.set(FeedTab::Active7d),
                            Ld { icon: LdFlame, size: 13 }
                            span { {t("Active (7d)")} }
                        }
                    }
                    if active_tab == FeedTab::Recent && board_filter.is_empty() {
                        label { class: "inline-flex items-center gap-1.5 text-xs text-text-muted cursor-pointer select-none",
                            input {
                                r#type: "checkbox",
                                checked: apply_balance,
                                onchange: move |evt| balance_noisy_forums.set(evt.checked()),
                            }
                            {t("Balance busy forums (max 3 in a row)")}
                        }
                    }
                }

                // Topic stream
                if visible.is_empty() {
                    div { class: "rounded-xl border border-border bg-panel p-8 text-center text-sm text-text-muted space-y-1",
                        p { class: "font-medium text-text",
                            {match active_tab {
                                FeedTab::Unread => t("You are all caught up! No unread topics."),
                                FeedTab::Recent => t("No recent topics across your joined forums yet."),
                                FeedTab::Active7d => t("No active topics in the last 7 days."),
                            }}
                        }
                        p { class: "text-xs",
                            {t("Muted forums are automatically excluded from your feed.")}
                        }
                    }
                } else {
                    div { class: "flex flex-col gap-2",
                        for item in visible {
                            {
                                let nav = navigator;
                                let bid_nav = item.board_id.clone();
                                let tid_nav = item.topic_id_b58.clone();
                                let time_str = crate::util::format_dm_message_time(item.last_activity);
                                rsx! {
                                    button {
                                        key: "feed-{item.board_id}-{item.topic_id_b58}",
                                        r#type: "button",
                                        class: "w-full text-left block rounded-xl border border-border/80 bg-panel hover:border-accent/50 hover:bg-surface/40 transition-colors px-4 py-3 space-y-1.5 cursor-pointer",
                                        onclick: move |_| {
                                            *crate::components::app::PENDING_TOPIC_JUMP.write() = None;
                                            nav.push(Route::Topic {
                                                board_id: bid_nav.clone(),
                                                topic_id: tid_nav.clone(),
                                            });
                                        },
                                        div { class: "flex items-center justify-between gap-2 flex-wrap text-[11px] text-text-muted",
                                            div { class: "flex items-center gap-1.5 flex-wrap min-w-0",
                                                span { class: "px-2 py-0.5 rounded-full bg-surface border border-border font-semibold text-accent truncate max-w-[200px]",
                                                    "{item.board_name}"
                                                }
                                                if let Some(ref sec) = item.section_name {
                                                    span { class: "truncate max-w-[160px]", "· {sec}" }
                                                }
                                                span { "· {item.author}" }
                                            }
                                            span { class: "flex-shrink-0", "{time_str}" }
                                        }
                                        div { class: "flex items-center gap-2 flex-wrap",
                                            span {
                                                class: "text-sm sm:text-base font-semibold text-text line-clamp-2 break-words",
                                                title: "{item.title}",
                                                "{item.title}"
                                            }
                                            if item.unread {
                                                span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-accent/20 text-accent font-semibold flex-shrink-0",
                                                    {t("New")}
                                                }
                                            }
                                            if item.solved {
                                                span { class: "inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/35 text-emerald-400 font-semibold flex-shrink-0",
                                                    Ld { icon: LdCheck, size: 10 }
                                                    {t("Solved")}
                                                }
                                            }
                                        }
                                        if !item.preview.is_empty() {
                                            p { class: "text-xs text-text-muted line-clamp-2 break-words",
                                                "{item.preview}"
                                            }
                                        }
                                        div { class: "flex items-center justify-between gap-2 flex-wrap pt-0.5",
                                            div { class: "flex items-center gap-1.5 flex-wrap",
                                                for tag in item.tags.iter() {
                                                    span {
                                                        key: "ftag-{tag}",
                                                        class: "px-1.5 py-0.5 rounded bg-surface border border-border text-[10px] text-text-muted font-medium",
                                                        "#{tag}"
                                                    }
                                                }
                                            }
                                            span { class: "inline-flex items-center gap-1 text-[11px] text-text-muted",
                                                Ld { icon: LdMessageSquare, size: 12 }
                                                {tf("{count} replies", &[("count", &item.reply_count.to_string())])}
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
}
