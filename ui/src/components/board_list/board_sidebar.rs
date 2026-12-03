//! Collapsible desktop left sidebar board switcher (alternative to the top
//! dropdown bar). Users can switch between Sidebar and Top Dropdown in 1 click
//! and compare both layouts on desktop.

use super::{
    board_drop_index_from_y, bump_signal_u64, collect_board_entries, finish_board_drag,
    matches_board_query, navigate_to_board, ArchiveBoxIcon, BoardMonogram, RestoreBoxIcon,
    SettingsGearIcon, TrashIcon,
};
use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::{
    set_board_alias, set_board_switcher_layout, BoardSwitcherLayout, BOARDS, BOARDS_LOADED,
    CREATE_BOARD_MODAL, EDIT_BOARD_MODAL, IMPORT_IDENTITY_MODAL, REMOVE_BOARD_MODAL,
};
use crate::components::icons::Ld;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdCheck, LdChevronLeft, LdChevronRight, LdDownload, LdEllipsisVertical, LdGlobe,
    LdGripVertical, LdPanelTop, LdPencil, LdPlus, LdSearch, LdX,
};
use web_sys::window;

#[component]
pub fn BoardSidebar() -> Element {
    let mut collapsed = use_signal(|| false);
    let mut search_query = use_signal(String::new);
    let mut show_archived = use_signal(|| false);
    let mut menu_board = use_signal(|| None::<ed25519_dalek::VerifyingKey>);
    let mut editing_alias_board = use_signal(|| None::<ed25519_dalek::VerifyingKey>);
    let mut alias_draft = use_signal(String::new);
    let mut dragging_key = use_signal(|| None::<ed25519_dalek::VerifyingKey>);
    let mut drag_over_index = use_signal(|| None::<usize>);
    let mut drag_origin_index = use_signal(|| None::<usize>);
    let mut suppress_next_click = use_signal(|| false);
    let hold_seq = use_signal(|| 0u64);
    let mut hold_start_y = use_signal(|| 0.0f64);

    let entries = collect_board_entries();
    let active_all: Vec<_> = entries.iter().filter(|e| !e.archived).cloned().collect();
    let archived_all: Vec<_> = entries.iter().filter(|e| e.archived).cloned().collect();
    let active_total = active_all.len();
    let archived_total = archived_all.len();

    let query = search_query.read().trim().to_string();
    let active_filtered: Vec<_> = active_all
        .iter()
        .filter(|e| matches_board_query(e, &query))
        .cloned()
        .collect();
    let archived_filtered: Vec<_> = archived_all
        .iter()
        .filter(|e| matches_board_query(e, &query))
        .cloned()
        .collect();
    let can_drag = active_total > 1 && query.is_empty();
    let is_collapsed = *collapsed.read();

    if is_collapsed {
        return rsx! {
            aside {
                class: "hidden md:flex flex-col items-center w-16 flex-shrink-0 border-r border-border bg-panel py-2 gap-2 overflow-hidden",
                // Brand + expand button
                button {
                    r#type: "button",
                    class: "w-10 h-10 rounded-lg hover:bg-surface flex items-center justify-center transition-colors",
                    title: "Expand boards sidebar",
                    aria_label: "Expand boards sidebar",
                    onclick: move |_| collapsed.set(false),
                    img {
                        src: asset!("/assets/plaza_logo.svg"),
                        class: "w-7 h-7",
                        alt: "FreeTalk Plaza",
                    }
                }
                button {
                    r#type: "button",
                    class: "w-8 h-7 rounded-md bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text flex items-center justify-center transition-colors",
                    title: "Expand sidebar",
                    aria_label: "Expand sidebar",
                    onclick: move |_| collapsed.set(false),
                    Ld { icon: LdChevronRight, size: 14 }
                }

                // Vertical icon rail of active boards
                div { class: "flex-1 min-h-0 w-full overflow-y-auto flex flex-col items-center gap-2 py-1 px-1",
                    for entry in active_all.iter() {
                        {
                            let board_key = entry.board_key;
                            let is_current = entry.is_current;
                            let tooltip = if entry.local_alias.is_some() {
                                format!("{} ({}) · {}", entry.display_name, entry.original_name, entry.short_id)
                            } else {
                                format!("{} · {}", entry.display_name, entry.short_id)
                            };
                            rsx! {
                                button {
                                    key: "rail-{entry.board_id}",
                                    r#type: "button",
                                    class: if is_current {
                                        "relative p-0.5 rounded-xl ring-2 ring-accent transition-all"
                                    } else {
                                        "relative p-0.5 rounded-xl opacity-85 hover:opacity-100 hover:ring-1 hover:ring-border transition-all"
                                    },
                                    title: "{tooltip}",
                                    aria_label: "{entry.display_name}",
                                    onclick: move |_| navigate_to_board(board_key),
                                    BoardMonogram {
                                        initials: entry.initials.clone(),
                                        badge_style: entry.badge_style,
                                        compact: false,
                                    }
                                    if entry.unread_count > 0 {
                                        span {
                                            class: "absolute -top-1 -right-1 min-w-4 h-4 px-1 rounded-full bg-accent text-white text-[9px] leading-4 text-center font-bold border border-panel",
                                            "{entry.unread_count}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Compact bottom icon actions
                div { class: "w-full border-t border-border pt-2 flex flex-col items-center gap-1.5",
                    button {
                        r#type: "button",
                        class: "w-9 h-9 rounded-lg hover:bg-surface text-accent flex items-center justify-center transition-colors",
                        title: "Explore Public Boards",
                        aria_label: "Explore Public Boards",
                        onclick: move |_| {
                            crate::components::device_drawer::close();
                            if let Some(win) = window() {
                                let _ = win.location().set_hash("/explore");
                            }
                        },
                        Ld { icon: LdGlobe, size: 17 }
                    }
                    button {
                        r#type: "button",
                        class: "w-9 h-9 rounded-lg hover:bg-surface text-accent flex items-center justify-center transition-colors",
                        title: "Create Board",
                        aria_label: "Create Board",
                        onclick: move |_| CREATE_BOARD_MODAL.write().show = true,
                        Ld { icon: LdPlus, size: 17 }
                    }
                    button {
                        r#type: "button",
                        class: "w-9 h-9 rounded-lg hover:bg-surface text-text-muted hover:text-text flex items-center justify-center transition-colors",
                        title: "Switch to top dropdown bar",
                        aria_label: "Switch to top dropdown bar",
                        onclick: move |_| set_board_switcher_layout(BoardSwitcherLayout::Dropdown),
                        Ld { icon: LdPanelTop, size: 16 }
                    }
                }
            }
        };
    }

    rsx! {
        aside {
            class: "hidden md:flex flex-col w-64 lg:w-72 flex-shrink-0 border-r border-border bg-panel overflow-hidden",
            onpointermove: move |event| {
                let y = event.client_coordinates().y;
                if dragging_key.peek().is_some() {
                    if let Some(target_idx) = board_drop_index_from_y(y, active_total) {
                        drag_over_index.set(Some(target_idx));
                    }
                } else if (y - *hold_start_y.peek()).abs() > 8.0 {
                    bump_signal_u64(hold_seq);
                }
            },
            onpointerup: move |_| {
                finish_board_drag(hold_seq, dragging_key, drag_over_index, drag_origin_index);
            },
            onpointercancel: move |_| {
                bump_signal_u64(hold_seq);
                dragging_key.set(None);
                drag_over_index.set(None);
                drag_origin_index.set(None);
            },

            // Sidebar header: logo + title + mode switch + collapse
            div { class: "px-3 py-2.5 border-b border-border flex items-center justify-between gap-2 flex-shrink-0",
                div { class: "flex items-center gap-2 min-w-0",
                    img {
                        src: asset!("/assets/plaza_logo.svg"),
                        class: "w-6 h-6 flex-shrink-0",
                        alt: "",
                    }
                    span { class: "text-sm font-semibold text-text truncate", "Boards" }
                    if active_total > 0 {
                        span { class: "px-1.5 py-0.2 rounded-full bg-surface border border-border text-[10px] text-text-muted",
                            "{active_total}"
                        }
                    }
                }
                div { class: "flex items-center gap-1 flex-shrink-0",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1 px-2 py-1 rounded-md bg-surface hover:bg-surface-hover border border-border text-[11px] text-text-muted hover:text-text transition-colors",
                        title: "Switch back to top dropdown bar",
                        onclick: move |_| set_board_switcher_layout(BoardSwitcherLayout::Dropdown),
                        Ld { icon: LdPanelTop, size: 12 }
                        span { "Top bar" }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-md text-text-muted hover:text-text hover:bg-surface transition-colors",
                        title: "Collapse sidebar to icons",
                        aria_label: "Collapse sidebar",
                        onclick: move |_| collapsed.set(true),
                        Ld { icon: LdChevronLeft, size: 15 }
                    }
                }
            }

            // Quick filter (shown from 4+ boards)
            if active_total >= 4 {
                div { class: "px-2.5 py-2 border-b border-border/70 flex-shrink-0",
                    div { class: "relative",
                        span { class: "absolute left-2.5 top-1/2 -translate-y-1/2 text-text-muted pointer-events-none",
                            Ld { icon: LdSearch, size: 13 }
                        }
                        input {
                            r#type: "text",
                            class: "w-full pl-8 pr-7 py-1.5 rounded-lg bg-surface border border-border text-xs text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                            placeholder: "Filter boards or ID…",
                            value: "{search_query}",
                            oninput: move |evt| search_query.set(evt.value()),
                        }
                        if !search_query.read().is_empty() {
                            button {
                                r#type: "button",
                                class: "absolute right-1.5 top-1/2 -translate-y-1/2 p-0.5 text-text-muted hover:text-text",
                                aria_label: "Clear board filter",
                                onclick: move |_| search_query.set(String::new()),
                                Ld { icon: LdX, size: 12 }
                            }
                        }
                    }
                }
            }

            // Active boards scrollable list
            div {
                class: if dragging_key.read().is_some() {
                    "flex-1 min-h-0 overflow-y-auto py-1 select-none touch-none"
                } else {
                    "flex-1 min-h-0 overflow-y-auto py-1"
                },
                for (index, entry) in active_filtered.iter().enumerate() {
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
                            "w-full flex items-center gap-1 pr-1.5 min-w-0 transition-colors {}{}{}{}",
                            if is_current { " bg-accent/12 border-l-2 border-accent" } else { " hover:bg-surface border-l-2 border-transparent" },
                            if is_dragging_this { " bg-accent/15 opacity-75 ring-1 ring-accent" } else { "" },
                            if is_drop_target && !drop_below { " border-t-2 border-t-accent" } else { "" },
                            if is_drop_target && drop_below { " border-b-2 border-b-accent" } else { "" },
                        );
                        rsx! {
                            div {
                                key: "sb-{entry.board_id}",
                                "data-board-drag-idx": "{index}",
                                class: "flex flex-col",
                                div { class: "{row_class}",
                                    if can_drag {
                                        span {
                                            class: "pl-1.5 pr-0.5 py-2 text-text-muted/70 hover:text-text cursor-grab active:cursor-grabbing select-none touch-none flex-shrink-0",
                                            title: "Drag to reorder",
                                            onpointerdown: move |event| {
                                                event.stop_propagation();
                                                bump_signal_u64(hold_seq);
                                                dragging_key.set(Some(board_key));
                                                drag_origin_index.set(Some(index));
                                                drag_over_index.set(Some(index));
                                                suppress_next_click.set(true);
                                            },
                                            Ld { icon: LdGripVertical, size: 13 }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: format!(
                                            "flex-1 min-w-0 overflow-hidden flex items-center gap-2 {} py-2 text-left transition-colors",
                                            if can_drag { "pl-0.5 pr-1" } else { "pl-2.5 pr-1" }
                                        ),
                                        title: "{entry.original_name} ({entry.short_id})",
                                        onpointerdown: move |event| {
                                            if !can_drag {
                                                return;
                                            }
                                            let seq = bump_signal_u64(hold_seq);
                                            hold_start_y.set(event.client_coordinates().y);
                                            spawn(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(250)).await;
                                                if *hold_seq.peek() == seq {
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
                                        },
                                        BoardMonogram {
                                            initials: entry.initials.clone(),
                                            badge_style: entry.badge_style,
                                            compact: true,
                                        }
                                        div { class: "flex-1 min-w-0",
                                            div { class: "flex items-center gap-1.5 min-w-0",
                                                span {
                                                    class: if is_current {
                                                        "text-sm font-semibold text-accent truncate"
                                                    } else {
                                                        "text-sm font-medium text-text truncate"
                                                    },
                                                    dir: "auto",
                                                    "{entry.display_name}"
                                                }
                                                if entry.awaiting_sync {
                                                    span { class: "animate-spin w-3 h-3 border-2 border-text-muted border-t-transparent rounded-full flex-shrink-0" }
                                                }
                                            }
                                            div { class: "flex items-center gap-1 text-[10px] text-text-muted truncate",
                                                span { class: "font-mono flex-shrink-0", "{entry.short_id}" }
                                                span { "·" }
                                                span { class: "flex-shrink-0",
                                                    if entry.is_private { "Private" } else { "Public" }
                                                }
                                                if entry.is_owner {
                                                    span { class: "text-icon-warn flex-shrink-0", "· Owner" }
                                                } else if entry.is_spectator {
                                                    span { class: "text-accent flex-shrink-0", "· Preview" }
                                                }
                                                if entry.local_alias.is_some() {
                                                    span { class: "truncate italic", "· {entry.original_name}" }
                                                }
                                            }
                                        }
                                        if entry.unread_count > 0 {
                                            span {
                                                class: "px-1.5 py-0.2 rounded-full bg-accent text-white text-[10px] font-semibold flex-shrink-0",
                                                "{entry.unread_count}"
                                            }
                                        }
                                    }
                                    if *menu_board.read() == Some(board_key) {
                                        div {
                                            class: "flex items-center gap-1 flex-shrink-0",
                                            onclick: move |evt| evt.stop_propagation(),
                                            button {
                                                r#type: "button",
                                                class: "w-6 h-6 rounded bg-surface hover:bg-surface-hover border border-border text-text flex items-center justify-center",
                                                title: "Local nickname (alias)",
                                                aria_label: "Local nickname",
                                                onclick: {
                                                    let cur_alias = entry.local_alias.clone().unwrap_or_default();
                                                    move |evt| {
                                                        evt.stop_propagation();
                                                        alias_draft.set(cur_alias.clone());
                                                        editing_alias_board.set(Some(board_key));
                                                        menu_board.set(None);
                                                    }
                                                },
                                                Ld { icon: LdPencil, size: 12, class: "text-accent" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "w-6 h-6 rounded bg-surface hover:bg-surface-hover border border-border text-text flex items-center justify-center",
                                                title: "Board Settings",
                                                aria_label: "Board Settings",
                                                onclick: move |evt| {
                                                    evt.stop_propagation();
                                                    menu_board.set(None);
                                                    EDIT_BOARD_MODAL.write().board = Some(board_key);
                                                },
                                                SettingsGearIcon {}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "w-6 h-6 rounded bg-surface hover:bg-surface-hover border border-border text-text flex items-center justify-center",
                                                title: "Archive board",
                                                aria_label: "Archive board",
                                                onclick: move |evt| {
                                                    evt.stop_propagation();
                                                    menu_board.set(None);
                                                    BOARDS.with_mut(|b| b.set_archived(board_key, true));
                                                    spawn(async {
                                                        let _ = save_boards_to_delegate().await;
                                                    });
                                                },
                                                ArchiveBoxIcon {}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "w-6 h-6 rounded bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/30 flex items-center justify-center",
                                                title: "Remove from this device",
                                                aria_label: "Remove from this device",
                                                onclick: move |evt| {
                                                    evt.stop_propagation();
                                                    menu_board.set(None);
                                                    *REMOVE_BOARD_MODAL.write() = Some((board_key, remove_name.clone()));
                                                },
                                                TrashIcon {}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "p-0.5 text-text-muted hover:text-text",
                                                title: "Close actions",
                                                onclick: move |evt| {
                                                    evt.stop_propagation();
                                                    menu_board.set(None);
                                                },
                                                Ld { icon: LdX, size: 12 }
                                            }
                                        }
                                    } else {
                                        button {
                                            r#type: "button",
                                            class: "p-1 rounded text-text-muted hover:text-text hover:bg-surface flex-shrink-0",
                                            title: "Board options",
                                            aria_label: "Board options",
                                            onclick: move |evt| {
                                                evt.stop_propagation();
                                                editing_alias_board.set(None);
                                                menu_board.set(Some(board_key));
                                            },
                                            Ld { icon: LdEllipsisVertical, size: 14 }
                                        }
                                    }
                                }

                                // Inline local alias editor
                                if is_editing_alias {
                                    div {
                                        class: "px-2.5 py-2 bg-surface/70 border-y border-border/60 flex items-center gap-1.5",
                                        onclick: move |evt| evt.stop_propagation(),
                                        input {
                                            r#type: "text",
                                            class: "flex-1 min-w-0 px-2 py-1 rounded bg-panel border border-border text-xs text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                                            placeholder: "Local label (empty resets)…",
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
                                        button {
                                            r#type: "button",
                                            class: "p-1 rounded bg-accent hover:bg-accent-hover text-white",
                                            title: "Save local label",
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
                                            title: "Cancel",
                                            onclick: move |_| editing_alias_board.set(None),
                                            Ld { icon: LdX, size: 13 }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if active_filtered.is_empty() {
                    div { class: "px-3 py-6 text-xs text-text-muted text-center",
                        if !*BOARDS_LOADED.read() {
                            "Loading boards…"
                        } else if !query.is_empty() {
                            "No boards match \"{query}\"."
                        } else if archived_total > 0 {
                            "No active boards."
                        } else {
                            "No boards yet."
                        }
                    }
                }

                // Archived collapsible section inside sidebar
                if archived_total > 0 {
                    div { class: "mt-1 border-t border-border/70",
                        button {
                            r#type: "button",
                            class: "w-full flex items-center justify-between gap-2 px-3 py-2 text-xs text-text-muted hover:text-text hover:bg-surface transition-colors",
                            onclick: move |_| {
                                let next = !*show_archived.peek();
                                show_archived.set(next);
                            },
                            span { class: "flex items-center gap-1.5 font-medium",
                                ArchiveBoxIcon {}
                                span { "Archive ({archived_total})" }
                            }
                            span { class: "text-[10px]",
                                if *show_archived.read() { "▾" } else { "▸" }
                            }
                        }
                        if *show_archived.read() {
                            div { class: "bg-surface/30",
                                for entry in archived_filtered.iter() {
                                    {
                                        let board_key = entry.board_key;
                                        rsx! {
                                            div {
                                                key: "sb-arch-{entry.board_id}",
                                                class: "flex items-center gap-1.5 px-2.5 py-1.5 hover:bg-surface transition-colors",
                                                button {
                                                    r#type: "button",
                                                    class: "flex-1 min-w-0 flex items-center gap-2 text-left text-xs text-text-muted hover:text-text",
                                                    onclick: move |_| navigate_to_board(board_key),
                                                    BoardMonogram {
                                                        initials: entry.initials.clone(),
                                                        badge_style: entry.badge_style,
                                                        compact: true,
                                                    }
                                                    span { class: "truncate", "{entry.display_name}" }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "p-1 rounded hover:bg-panel text-accent",
                                                    title: "Restore board",
                                                    onclick: move |_| {
                                                        BOARDS.with_mut(|b| b.set_archived(board_key, false));
                                                        spawn(async {
                                                            let _ = save_boards_to_delegate().await;
                                                        });
                                                    },
                                                    RestoreBoxIcon {}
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

            // Bottom quick actions
            div { class: "border-t border-border p-2 space-y-1 flex-shrink-0 bg-panel",
                button {
                    r#type: "button",
                    class: "w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-text hover:text-accent hover:bg-surface transition-colors",
                    onclick: move |_| {
                        crate::components::device_drawer::close();
                        if let Some(win) = window() {
                            let _ = win.location().set_hash("/explore");
                        }
                    },
                    Ld { icon: LdGlobe, size: 15, class: "text-accent flex-shrink-0" }
                    span { class: "truncate", "Explore Public Boards" }
                }
                button {
                    r#type: "button",
                    class: "w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-text hover:text-accent hover:bg-surface transition-colors",
                    onclick: move |_| CREATE_BOARD_MODAL.write().show = true,
                    Ld { icon: LdPlus, size: 15, class: "text-accent flex-shrink-0" }
                    span { class: "truncate", "Create Board" }
                }
                button {
                    r#type: "button",
                    class: "w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-text-muted hover:text-text hover:bg-surface transition-colors",
                    onclick: move |_| *IMPORT_IDENTITY_MODAL.write() = true,
                    Ld { icon: LdDownload, size: 15, class: "text-accent flex-shrink-0" }
                    span { class: "truncate", "Import identity or board" }
                }
            }
        }
    }
}
