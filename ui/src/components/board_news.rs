//! Forum-wide top news / announcement banner (`BoardNewsBar`) and its editor
//! (`BoardNewsField`) for the board owner and owner-authorized admins.

use fora_core::sort::CompactSort;
use crate::components::app::{
    dismiss_board_notice, is_board_notice_dismissed, topic_contract, BOARDS, CURRENT_BOARD,
    CURRENT_HASH,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::markdown::notice_to_html;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdLink, LdMegaphone, LdPencil, LdX};
use fora_core::board_state::notice::MAX_BOARD_NOTICE_BYTES;
use fora_core::crypto::KeySetId;

/// Subtle, always-visible news strip rendered below `TopBar` whenever the
/// currently active forum has an enabled news banner that the user has not
/// dismissed at its current revision.
#[component]
pub fn BoardNewsBar() -> Element {
    let active_notice = use_memo(move || {
        let active_hash = CURRENT_HASH.read();
        let path = active_hash.trim_start_matches('#');
        if !path.starts_with("/forum/") && !path.starts_with("/view/") {
            return None;
        }
        let board_vk = CURRENT_BOARD.read().owner_key?;
        let boards = BOARDS.read();
        let board = boards.map.get(&board_vk)?;
        let (enabled, show_label, text, version) = board.decoded_notice()?;
        if !enabled || text.trim().is_empty() {
            return None;
        }
        let can_edit = board.can_edit_news() && !crate::components::app::view_as_member();
        Some((board_vk, show_label, text, version, can_edit))
    });

    let Some((board_vk, show_label, text, version, can_edit)) = active_notice.read().clone() else {
        return rsx! {};
    };

    if is_board_notice_dismissed(&board_vk, version) {
        return rsx! {};
    }

    let html = notice_to_html(&text);
    if html.is_empty() {
        return rsx! {};
    }

    let board_id_b58 = bs58::encode(board_vk.as_bytes()).into_string();

    rsx! {
        div {
            class: "flex-shrink-0 border-b border-border/70 bg-surface/65 px-3 sm:px-4 py-1.5 text-xs text-text",
            role: "region",
            aria_label: t("Forum news"),
            div { class: "flex items-start sm:items-center gap-2 min-w-0",
                span { class: "inline-flex items-center gap-1 font-semibold text-accent flex-shrink-0 pt-0.5 sm:pt-0 select-none",
                    Ld { icon: LdMegaphone, size: 13 }
                    if show_label {
                        span { {t("News:")} }
                    }
                }
                div {
                    class: "flex-1 min-w-0 break-words leading-snug text-text",
                    dir: "auto",
                    dangerous_inner_html: "{html}",
                }
                div { class: "flex items-center gap-0.5 flex-shrink-0",
                    if can_edit {
                        button {
                            r#type: "button",
                            class: "p-1 rounded text-text-muted hover:text-accent hover:bg-surface-hover transition-colors",
                            title: t("Edit news banner"),
                            aria_label: t("Edit news banner"),
                            onclick: move |_| {
                                let path = format!("/forum/{board_id_b58}/admin/settings");
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash(&path);
                                }
                            },
                            Ld { icon: LdPencil, size: 12 }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded text-text-muted hover:text-text hover:bg-surface-hover transition-colors",
                        title: t("Dismiss news"),
                        aria_label: t("Dismiss news"),
                        onclick: move |_| dismiss_board_notice(board_vk, version),
                        Ld { icon: LdX, size: 13 }
                    }
                }
            }
        }
    }
}

/// Editor card for configuring the forum's top news banner.
/// Shown in Forum Settings to the owner and any admin granted `can_edit_news`.
#[component]
pub fn BoardNewsField(
    board_vk: KeySetId,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let stored_notice = use_memo(move || {
        BOARDS
            .read()
            .map
            .get(&board_vk)
            .and_then(|board| board.decoded_notice())
    });

    let available_topics = use_memo(move || {
        let Some(board) = BOARDS.read().map.get(&board_vk).cloned() else {
            return Vec::<(String, String)>::new();
        };
        let merged = board.with_merged_topics();
        let mut items: Vec<(i64, String, String)> = merged
            .board_state
            .topics
            .entries
            .iter()
            .filter(|entry| {
                !merged.board_state.topics.is_hidden(&entry.entry.topic_id)
                    && merged
                        .board_state
                        .topics
                        .merged_into(&entry.entry.topic_id)
                        .is_none()
            })
            .map(|entry| {
                let topic_id = entry.entry.topic_id;
                let title = topic_contract::read_text(&merged, &entry.entry.title)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| t("Untitled"));
                let last_activity = merged
                    .board_state
                    .topics
                    .activity_for(&topic_id)
                    .map(|a| a.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                let id_b58 = bs58::encode(topic_id.as_bytes()).into_string();
                (last_activity, id_b58, title)
            })
            .collect();
        items.compact_sort_by(|a, b| b.0.cmp(&a.0));
        items.truncate(50);
        items
            .into_iter()
            .map(|(_, id, title)| (id, title))
            .collect()
    });

    let mut enabled = use_signal(|| {
        stored_notice
            .peek()
            .as_ref()
            .map(|(en, _, _, _)| *en)
            .unwrap_or(false)
    });
    let mut show_label = use_signal(|| {
        stored_notice
            .peek()
            .as_ref()
            .map(|(_, sl, _, _)| *sl)
            .unwrap_or(true)
    });
    let mut text = use_signal(|| {
        stored_notice
            .peek()
            .as_ref()
            .map(|(_, _, txt, _)| txt.clone())
            .unwrap_or_default()
    });
    let mut dirty = use_signal(|| false);
    let mut selected_topic = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);

    use_effect(move || {
        let current = stored_notice.read().clone();
        if !*dirty.peek() {
            if let Some((en, sl, txt, _)) = current {
                enabled.set(en);
                show_label.set(sl);
                text.set(txt);
            } else {
                enabled.set(false);
                show_label.set(true);
                text.set(String::new());
            }
        }
    });

    let id_prefix = if is_modal {
        "edit-board-modal"
    } else {
        "board-settings"
    };
    let board_id_b58 = bs58::encode(board_vk.as_bytes()).into_string();
    let current_text = text.read().clone();
    let current_len = current_text.trim().len();
    let over_limit = current_len > MAX_BOARD_NOTICE_BYTES;
    let preview_html = notice_to_html(&current_text);
    let topics = available_topics.read().clone();
    let stored_snapshot = stored_notice.read().clone();
    let has_changes = match stored_snapshot {
        Some((saved_en, saved_sl, saved_txt, _)) => {
            *enabled.read() != saved_en
                || *show_label.read() != saved_sl
                || current_text.trim() != saved_txt.trim()
        }
        None => *enabled.read() || !*show_label.read() || !current_text.trim().is_empty(),
    };

    let save_notice = move |_| {
        error.set(None);
        let next_enabled = *enabled.read();
        let next_show_label = *show_label.read();
        let next_text = text.read().clone();
        match crate::util::messaging::save_board_notice(
            board_vk,
            next_enabled,
            next_show_label,
            next_text,
        ) {
            Ok(()) => {
                dirty.set(false);
                crate::components::app::toasts::show(t("News banner saved. Syncing with the network…"));
            }
            Err(err) => {
                error.set(Some(err.clone()));
                crate::components::app::toasts::show_error(tf(
                    "Could not save news banner: {error}",
                    &[("error", &err)],
                ));
            }
        }
    };

    rsx! {
        div { class: "space-y-3",
            p { class: "text-xs text-text-muted",
                {t("Display a compact news line at the top of every page in this forum. Supports inline Markdown links (external URLs or internal forum discussions).")}
            }

            div { class: "flex flex-wrap items-center gap-x-5 gap-y-2",
                label {
                    r#for: "{id_prefix}-news-enabled",
                    class: "flex items-center gap-2.5 cursor-pointer",
                    input {
                        id: "{id_prefix}-news-enabled",
                        name: "board-news-enabled",
                        r#type: "checkbox",
                        class: "w-4 h-4 rounded border-border accent-accent",
                        checked: *enabled.read(),
                        onchange: move |evt| {
                            dirty.set(true);
                            enabled.set(evt.checked());
                        },
                    }
                    span { class: "text-xs sm:text-sm font-medium text-text",
                        {t("Show news banner")}
                    }
                }

                label {
                    r#for: "{id_prefix}-news-show-label",
                    class: "flex items-center gap-2.5 cursor-pointer",
                    input {
                        id: "{id_prefix}-news-show-label",
                        name: "board-news-show-label",
                        r#type: "checkbox",
                        class: "w-4 h-4 rounded border-border accent-accent",
                        checked: *show_label.read(),
                        onchange: move |evt| {
                            dirty.set(true);
                            show_label.set(evt.checked());
                        },
                    }
                    span { class: "text-xs sm:text-sm text-text",
                        {t("Show \"News:\" label")}
                    }
                }
            }

            div {
                div { class: "flex items-center justify-between mb-1",
                    label {
                        r#for: "{id_prefix}-news-text",
                        class: "block text-xs font-medium text-text-muted",
                        {t("News text (inline Markdown)")}
                    }
                    span {
                        class: if over_limit {
                            "text-[11px] text-red-400"
                        } else {
                            "text-[11px] text-text-muted"
                        },
                        "{current_len}/{MAX_BOARD_NOTICE_BYTES}"
                    }
                }
                textarea {
                    id: "{id_prefix}-news-text",
                    name: "board-news-text",
                    rows: 2,
                    class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text placeholder:text-text-muted focus:outline-none focus:border-accent resize-y",
                    dir: "auto",
                    placeholder: t("e.g. Latest release: **[1.0](https://example.org)** · [Read announcement](#/...)"),
                    value: "{text}",
                    oninput: move |evt| {
                        dirty.set(true);
                        text.set(evt.value());
                    },
                }
            }

            if !topics.is_empty() {
                div { class: "flex flex-wrap items-center gap-2",
                    label {
                        r#for: "{id_prefix}-news-topic-picker",
                        class: "sr-only",
                        {t("Insert link to forum topic")}
                    }
                    select {
                        id: "{id_prefix}-news-topic-picker",
                        name: "board-news-topic-picker",
                        class: "flex-1 min-w-[180px] px-2.5 py-1.5 bg-surface border border-border rounded-lg text-xs text-text focus:outline-none focus:border-accent",
                        value: "{selected_topic}",
                        onchange: move |evt| selected_topic.set(evt.value()),
                        option { value: "", {t("Link a forum discussion…")} }
                        for (tid, title) in topics.iter() {
                            option {
                                key: "{tid}",
                                value: "{tid}",
                                "{title}"
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text disabled:opacity-40 transition-colors flex-shrink-0",
                        disabled: selected_topic.read().is_empty(),
                        onclick: {
                            let topics_for_insert = topics.clone();
                            let board_id_for_link = board_id_b58.clone();
                            move |_| {
                                let tid = selected_topic.read().clone();
                                if tid.is_empty() {
                                    return;
                                }
                                let title = topics_for_insert
                                    .iter()
                                    .find(|(id, _)| id == &tid)
                                    .map(|(_, title)| title.as_str())
                                    .unwrap_or("Discussion");
                                let safe_label = title.replace(['[', ']'], "");
                                let snippet = format!("[{safe_label}](#/forum/{board_id_for_link}/topic/{tid})");
                                text.with_mut(|cur| {
                                    if !cur.trim().is_empty() && !cur.ends_with(' ') {
                                        cur.push(' ');
                                    }
                                    cur.push_str(&snippet);
                                });
                                dirty.set(true);
                                selected_topic.set(String::new());
                            }
                        },
                        Ld { icon: LdLink, size: 12, class: "text-accent" }
                        span { {t("Insert link")} }
                    }
                }
            }

            if !preview_html.is_empty() {
                div { class: "rounded-lg border border-border/70 bg-surface/65 px-3 py-1.5 text-xs text-text",
                    div { class: "flex items-start sm:items-center gap-2 min-w-0",
                        span { class: "inline-flex items-center gap-1 font-semibold text-accent flex-shrink-0 pt-0.5 sm:pt-0",
                            Ld { icon: LdMegaphone, size: 12 }
                            if *show_label.read() {
                                span { {t("News:")} }
                            }
                        }
                        div {
                            class: "flex-1 min-w-0 break-words leading-snug text-text",
                            dir: "auto",
                            dangerous_inner_html: "{preview_html}",
                        }
                    }
                }
            }

            if let Some(err) = error.read().as_ref() {
                p { class: "text-xs text-icon-danger", "{err}" }
            }

            div { class: "flex items-center gap-2",
                button {
                    r#type: "button",
                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium disabled:opacity-45 transition-colors",
                    disabled: over_limit || !has_changes || (*enabled.read() && current_text.trim().is_empty()),
                    onclick: save_notice,
                    {t("Save news banner")}
                }
            }
        }
    }
}
