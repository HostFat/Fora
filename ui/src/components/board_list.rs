pub(crate) mod board_features_field;
pub(crate) mod board_name_field;
pub(crate) mod contact_mail_field;
pub(crate) mod create_board_modal;
pub(crate) mod edit_board_modal;
pub(crate) mod image_limits_field;
pub(crate) mod read_only_field;
pub(crate) mod receive_invitation_modal;

use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::document_title::mark_current_board_as_read;
use crate::components::app::sync_info::{retry_board_sync, BoardSyncStatus, SYNC_INFO};
use crate::components::app::{
    ABOUT_MODAL, BOARDS, BOARDS_LOADED, CREATE_BOARD_MODAL, CURRENT_BOARD, EDIT_BOARD_MODAL,
    REMOVE_BOARD_MODAL, SYNC_TICK,
};
use crate::components::device_drawer::{open as open_device, DeviceTab};
use crate::components::icons::Ld;
use crate::components::members::ImportIdentityModal;
use crate::util::avatar::get_avatar;
use crate::util::ecies::unseal_bytes_with_secrets;
use dioxus::logger::tracing::error;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArchive, LdArchiveRestore, LdBell, LdChevronDown, LdCrown, LdDownload, LdEllipsisVertical,
    LdGripVertical, LdGlobe, LdHome, LdInfo, LdMessageSquare, LdNewspaper, LdPlus, LdSearch,
    LdSettings, LdTrash2, LdUsers, LdX,
};
use plaza_core::board_state::member::MemberId;
use web_sys::window;

/// Drop the local copy of a board and its tombstones. The board itself, the
/// membership and the contract state are untouched.
fn remove_board_from_device(board_key: ed25519_dalek::VerifyingKey) {
    BOARDS.with_mut(|boards| {
        boards.map.remove(&board_key);
        if !boards.removed.contains(&board_key) {
            boards.removed.push(board_key);
        }
    });
    let was_current = CURRENT_BOARD.read().owner_key == Some(board_key);
    if was_current {
        crate::components::app::select_board(None);
    }
    crate::components::app::toasts::show("Board removed from this device.");
    wasm_bindgen_futures::spawn_local(async {
        if let Err(error) = save_boards_to_delegate().await {
            error!("Failed to save boards after removing one: {error}");
            crate::components::app::toasts::show_error(format!(
                "The removal was not saved: {error}"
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
fn board_drop_index_from_y(client_y: f64, active_count: usize) -> Option<usize> {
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
fn board_drop_index_from_y(_client_y: f64, _active_count: usize) -> Option<usize> {
    None
}

fn bump_signal_u64(mut sig: Signal<u64>) -> u64 {
    let next = sig.peek().wrapping_add(1);
    sig.set(next);
    next
}

fn finish_board_drag(
    hold_seq: Signal<u64>,
    mut dragging_key: Signal<Option<ed25519_dalek::VerifyingKey>>,
    mut drag_over_index: Signal<Option<usize>>,
    mut drag_origin_index: Signal<Option<usize>>,
) {
    bump_signal_u64(hold_seq);
    let dragged = *dragging_key.peek();
    let target = *drag_over_index.peek();
    let origin = *drag_origin_index.peek();
    dragging_key.set(None);
    drag_over_index.set(None);
    drag_origin_index.set(None);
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
fn SettingsGearIcon() -> Element {
    rsx! { Ld { icon: LdSettings, size: 15, class: "text-accent" } }
}

/// Lucide restore-from-archive icon (15x15).
#[component]
fn RestoreBoxIcon() -> Element {
    rsx! { Ld { icon: LdArchiveRestore, size: 15, class: "text-accent" } }
}

/// Lucide archive-box icon (15x15).
#[component]
fn ArchiveBoxIcon() -> Element {
    rsx! { Ld { icon: LdArchive, size: 15, class: "text-text-muted" } }
}

/// Lucide trash-can icon (15x15) for removing a board from this device.
#[component]
fn TrashIcon() -> Element {
    rsx! { Ld { icon: LdTrash2, size: 15, class: "text-icon-danger" } }
}

#[component]
pub fn BoardList() -> Element {
    let mut is_open = use_signal(|| false);
    let mut user_menu_open = use_signal(|| false);
    let mut show_archived = use_signal(|| false);
    let mut import_modal_active = use_signal(|| false);
    let mut menu_board = use_signal(|| None::<ed25519_dalek::VerifyingKey>);
    let mut remove_confirm_input = use_signal(String::new);
    let mut dragging_key = use_signal(|| None::<ed25519_dalek::VerifyingKey>);
    let mut drag_over_index = use_signal(|| None::<usize>);
    let mut drag_origin_index = use_signal(|| None::<usize>);
    let mut suppress_next_click = use_signal(|| false);
    let hold_seq = use_signal(|| 0u64);
    let mut hold_start_y = use_signal(|| 0.0f64);

    // Memoize the board list to avoid reading signals during render
    let board_items = use_memo(move || {
        let boards = BOARDS.read();
        let current_board_key = CURRENT_BOARD.read().owner_key;

        boards
            .ordered_keys()
            .into_iter()
            .filter_map(|board_key| {
                let board_data = boards.map.get(&board_key)?;
                let awaiting_sync = board_data.is_awaiting_initial_sync();
                // Decrypt board name if board is private and we have the secret
                let sealed_name = &board_data
                    .board_state
                    .configuration
                    .configuration
                    .display
                    .name;
                let board_name = if board_data.spectator
                    && board_data.is_awaiting_initial_sync()
                {
                    // A cold read-only contract has no state yet: do not show
                    // the default placeholder name as if it were the board.
                    "Read-only board — loading…".to_string()
                } else {
                    match unseal_bytes_with_secrets(sealed_name, &board_data.secrets) {
                        Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                        // The name is sealed and this client has no board key. Point
                        // at the board instead of showing raw ciphertext.
                        Err(_) => {
                            let short = bs58::encode(board_key.as_bytes()).into_string();
                            format!("Private board — key missing ({}…)", &short[..6])
                        }
                    }
                };
                let is_current = current_board_key == Some(board_key);
                let archived = boards.is_archived(board_key);
                Some((board_key, board_name, is_current, awaiting_sync, archived))
            })
            .collect::<Vec<_>>()
    });

    // Get current board name for the dropdown button
    let current_board_name = use_memo(move || {
        board_items
            .read()
            .iter()
            .find(|(_, _, is_current, _, _)| *is_current)
            .map(|(_, name, _, _, _)| name.clone())
            .unwrap_or_else(|| "Select or Create Board".to_string())
    });
    let mut items = board_items.read().clone();
    // Active boards first, archived ones after them.
    items.sort_by_key(|item| item.4);
    let active_items: Vec<_> = items.iter().filter(|item| !item.4).cloned().collect();
    let archived_items: Vec<_> = items.iter().filter(|item| item.4).cloned().collect();
    let active_count = active_items.len();
    let archived_count = archived_items.len();

    // Active identity & sync info for the mobile top-right avatar/syncing menu.
    let _tick = SYNC_TICK.read();
    let active_identity = CURRENT_BOARD.read().owner_key.and_then(|owner_vk| {
        let board = BOARDS.read().map.get(&owner_vk)?.clone().with_merged_topics();
        let self_member_id = MemberId::from(&board.self_sk.verifying_key());
        let as_member = crate::components::app::view_as_member();
        let is_owner = !as_member && !board.spectator && board.is_active_owner();
        let is_admin = !as_member
            && !board.spectator
            && board
                .board_state
                .admin
                .admins
                .iter()
                .any(|a| a.admin.id() == self_member_id);
        let can_open_manage = is_owner || is_admin;
        let nickname = if board.spectator {
            "Spectator".to_string()
        } else {
            board
                .display_nickname(self_member_id)
                .unwrap_or_else(|| "You".to_string())
        };
        let avatar = get_avatar(&self_member_id);
        let unread_count = crate::util::notifications::count_unread_topics(&board);
        let (sync_status, is_syncing) = {
            let info = SYNC_INFO.read();
            (info.sync_status_of(&owner_vk), info.is_syncing(&owner_vk))
        };
        let board_id = bs58::encode(owner_vk.as_bytes()).into_string();
        Some((
            owner_vk,
            board_id,
            nickname,
            avatar,
            is_owner,
            is_admin,
            can_open_manage,
            unread_count,
            sync_status,
            is_syncing,
        ))
    });

    rsx! {
        div { class: "relative w-full border-b border-border bg-panel",
            // Slim top board bar (reclaims vertical space for messages)
            div { class: "flex items-center justify-between gap-2 px-2 sm:px-4 py-1.5 min-w-0",
                div {
                    class: "flex-1 min-w-0 overflow-hidden flex items-center gap-2 sm:gap-3 px-2 py-1 rounded-lg text-text hover:bg-surface transition-colors cursor-pointer",
                    role: "button",
                    tabindex: "0",
                    onclick: move |_| {
                        user_menu_open.set(false);
                        is_open.set(!is_open());
                    },
                    img {
                        src: asset!("/assets/plaza_logo.svg"),
                        class: "w-7 h-7 sm:w-8 sm:h-8 flex-shrink-0",
                        alt: "",
                    }
                    span {
                        class: "flex-1 min-w-0 block text-left text-sm sm:text-xl font-semibold leading-tight truncate",
                        dir: "auto",
                        title: "{current_board_name}",
                        "{current_board_name}"
                    }
                    Ld {
                        size: 16,
                        icon: LdChevronDown,
                        class: format!("text-accent transition-transform flex-shrink-0 {}", if is_open() { "rotate-180" } else { "" })
                    }
                }
                // Mobile-only top-right identity avatar / syncing menu trigger (replaces old (i); nothing shown when no board/identity exists)
                if let Some((
                    active_owner_vk,
                    active_board_id,
                    active_nickname,
                    active_avatar,
                    active_is_owner,
                    active_is_admin,
                    active_can_manage,
                    active_unread,
                    active_sync_status,
                    active_is_syncing,
                )) = active_identity
                {
                    {
                        let nav_board = format!("/board/{active_board_id}");
                        let nav_messages = format!("/board/{active_board_id}/messages");
                        let nav_notifications = format!("/board/{active_board_id}/notifications");
                        let nav_search = format!("/board/{active_board_id}/search");
                        let nav_members = format!("/board/{active_board_id}/members");
                        let nav_admin = format!("/board/{active_board_id}/admin");
                        let unread_dms =
                            crate::components::app::dm_inbox_contract::total_unread_dms();
                        let sync_err_msg = match active_sync_status {
                            Some(BoardSyncStatus::Error(msg)) => Some(msg),
                            _ => None,
                        };
                        let has_any_alert =
                            sync_err_msg.is_some() || active_unread > 0 || unread_dms > 0;
                        rsx! {
                            div { class: "relative md:hidden flex-shrink-0",
                                button {
                                    r#type: "button",
                                    class: "relative flex items-center justify-center w-9 h-9 rounded-full hover:bg-surface transition-colors",
                                    title: if active_is_syncing { "Syncing… (open menu)" } else { "Account & board menu" },
                                    aria_label: "Account and board menu",
                                    onclick: move |event| {
                                        event.stop_propagation();
                                        is_open.set(false);
                                        let next = !*user_menu_open.peek();
                                        user_menu_open.set(next);
                                    },
                                    if active_is_syncing {
                                        span {
                                            class: "w-5 h-5 rounded-full border-2 border-accent border-t-transparent animate-spin",
                                            title: "Syncing…",
                                        }
                                    } else {
                                        img {
                                            src: "{active_avatar}",
                                            alt: "Your avatar",
                                            class: "w-8 h-8 rounded-full border border-border",
                                        }
                                    }
                                    if has_any_alert {
                                        span {
                                            class: "absolute -top-0.5 -right-0.5 w-3 h-3 rounded-full bg-red-500 border-2 border-panel",
                                            title: if sync_err_msg.is_some() {
                                                "Sync failed"
                                            } else {
                                                "Unread notifications or messages"
                                            },
                                        }
                                    }
                                }

                                if *user_menu_open.read() {
                                    div {
                                        class: "fixed inset-0 z-40",
                                        onclick: move |_| user_menu_open.set(false),
                                    }
                                    div {
                                        class: "absolute right-0 top-full mt-2 w-60 bg-panel border border-border shadow-xl rounded-xl overflow-hidden z-50",
                                        onclick: move |evt| evt.stop_propagation(),
                                        // Clickable identity header (opens Identities & backup)
                                        button {
                                            r#type: "button",
                                            class: "w-full flex items-center gap-2.5 px-4 py-3 bg-surface/60 hover:bg-surface border-b border-border text-left transition-colors",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                open_device(DeviceTab::Identities);
                                            },
                                            img {
                                                src: "{active_avatar}",
                                                alt: "Your avatar",
                                                class: "w-9 h-9 rounded-full flex-shrink-0",
                                            }
                                            div { class: "flex-1 min-w-0",
                                                div { class: "flex items-center gap-1 min-w-0",
                                                    span { class: "text-sm font-semibold text-text truncate", "{active_nickname}" }
                                                    if active_is_owner {
                                                        span { class: "flex-shrink-0 inline-flex items-center", title: "Board Owner",
                                                            Ld { icon: LdCrown, size: 14, class: "text-icon-warn" }
                                                        }
                                                    } else if active_is_admin {
                                                        span { class: "flex-shrink-0 inline-flex items-center", title: "Admin",
                                                            Ld { icon: LdCrown, size: 14, class: "text-accent" }
                                                        }
                                                    }
                                                }
                                                span { class: "block text-[11px] text-text-muted",
                                                    if active_is_owner {
                                                        "Board Owner · Identities ›"
                                                    } else if active_is_admin {
                                                        "Admin · Identities ›"
                                                    } else {
                                                        "Identities & backup ›"
                                                    }
                                                }
                                            }
                                        }

                                        // Syncing status row (only shown while syncing or on sync error)
                                        if let Some(ref err_msg) = sync_err_msg {
                                            div { class: "flex items-center justify-between gap-2 px-4 py-2 bg-red-500/10 border-b border-red-500/20 text-xs text-icon-danger",
                                                span { title: "{err_msg}", "Sync failed" }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-0.5 rounded bg-red-500/20 hover:bg-red-500/30 text-icon-danger font-medium",
                                                    onclick: move |_| retry_board_sync(active_owner_vk),
                                                    "Retry"
                                                }
                                            }
                                        } else if active_is_syncing {
                                            div { class: "flex items-center gap-2 px-4 py-2 bg-surface/40 border-b border-border text-xs text-text-muted",
                                                span { class: "h-3.5 w-3.5 flex-shrink-0 animate-spin rounded-full border-2 border-accent border-t-transparent" }
                                                span { "Syncing…" }
                                            }
                                        }

                                        // Full navigation items
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-left",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_board);
                                                }
                                            },
                                            Ld { icon: LdHome, size: 16, class: "text-accent" }
                                            span { "Board" }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-left",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_messages);
                                                }
                                            },
                                            Ld { icon: LdMessageSquare, size: 16, class: "text-accent" }
                                            span { "Messages" }
                                            if unread_dms > 0 {
                                                span {
                                                    class: "ml-auto min-w-5 h-5 px-1.5 rounded-full bg-red-500 text-white text-[11px] leading-5 text-center font-semibold",
                                                    "{unread_dms}"
                                                }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-left",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_notifications);
                                                }
                                            },
                                            Ld { icon: LdBell, size: 16, class: "text-accent" }
                                            span { "Notifications" }
                                            if active_unread > 0 {
                                                span {
                                                    class: "ml-auto min-w-5 h-5 px-1.5 rounded-full bg-accent text-white text-[11px] leading-5 text-center",
                                                    "{active_unread}"
                                                }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-left",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_search);
                                                }
                                            },
                                            Ld { icon: LdSearch, size: 16, class: "text-accent" }
                                            span { "Search" }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-left",
                                            onclick: move |_| {
                                                user_menu_open.set(false);
                                                crate::components::device_drawer::close();
                                                if let Some(win) = window() {
                                                    let _ = win.location().set_hash(&nav_members);
                                                }
                                            },
                                            Ld { icon: LdUsers, size: 16, class: "text-accent" }
                                            span { "Members" }
                                        }
                                        if active_can_manage {
                                            button {
                                                r#type: "button",
                                                class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-left",
                                                onclick: move |_| {
                                                    user_menu_open.set(false);
                                                    crate::components::device_drawer::close();
                                                    if let Some(win) = window() {
                                                        let _ = win.location().set_hash(&nav_admin);
                                                    }
                                                },
                                                Ld { icon: LdSettings, size: 16, class: "text-accent" }
                                                span { "Manage" }
                                            }
                                        }
                                        div { class: "border-t border-border",
                                            button {
                                                r#type: "button",
                                                class: "flex items-center gap-3 px-4 py-2.5 text-sm text-text hover:bg-surface transition-colors w-full text-left",
                                                onclick: move |_| {
                                                    user_menu_open.set(false);
                                                    *ABOUT_MODAL.write() = true;
                                                },
                                                Ld { icon: LdInfo, size: 16, class: "text-accent" }
                                                span { "About" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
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
                            finish_board_drag(hold_seq, dragging_key, drag_over_index, drag_origin_index);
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
                        class: "w-full md:w-auto max-w-full bg-panel shadow-lg md:rounded-b-xl overflow-hidden pointer-events-auto",
                        style: "min-width: min(100vw, 60vw);",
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
                            finish_board_drag(hold_seq, dragging_key, drag_over_index, drag_origin_index);
                        },
                        onpointercancel: move |_| {
                            bump_signal_u64(hold_seq);
                            dragging_key.set(None);
                            drag_over_index.set(None);
                            drag_origin_index.set(None);
                        },

                        // Active board list (archived boards stay hidden behind the Archived button)
                        div {
                            class: if dragging_key.read().is_some() {
                                "max-h-96 overflow-y-auto select-none touch-none"
                            } else {
                                "max-h-96 overflow-y-auto"
                            },
                            for (index, (board_key, board_name, is_current, awaiting_sync, _archived)) in active_items.iter().enumerate() {
                                {
                                    let board_key = *board_key;
                                    let board_name = board_name.clone();
                                    let remove_name = board_name.clone();
                                    let is_current = *is_current;
                                    let awaiting_sync = *awaiting_sync;
                                    let is_dragging_this = *dragging_key.read() == Some(board_key);
                                    let is_drop_target = dragging_key.read().is_some()
                                        && *drag_over_index.read() == Some(index)
                                        && !is_dragging_this;
                                    let drop_below = is_drop_target
                                        && (*drag_origin_index.read()).map(|o| o < index).unwrap_or(false);
                                    let row_class = format!(
                                        "w-full flex items-center gap-1.5 sm:gap-2 pr-2 sm:pr-3 min-w-0 transition-colors {}{}{}{}",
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
                                            "data-board-drag-idx": "{index}",
                                            class: "{row_class}",
                                            if active_count > 1 {
                                                span {
                                                    class: "pl-2.5 pr-1 py-3 text-text-muted hover:text-text cursor-grab active:cursor-grabbing select-none touch-none flex-shrink-0 text-base leading-none",
                                                    title: "Drag to reorder",
                                                    aria_label: "Drag to reorder",
                                                    onpointerdown: move |event| {
                                                        event.stop_propagation();
                                                        bump_signal_u64(hold_seq);
                                                        dragging_key.set(Some(board_key));
                                                        drag_origin_index.set(Some(index));
                                                        drag_over_index.set(Some(index));
                                                        suppress_next_click.set(true);
                                                    },
                                                    Ld { icon: LdGripVertical, size: 16 }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: format!(
                                                    "flex-1 min-w-0 overflow-hidden flex items-center gap-3 sm:gap-4 {} py-3.5 sm:py-4 transition-colors {}",
                                                    if active_count > 1 { "pl-1.5 pr-2" } else { "px-4 sm:px-6" },
                                                    if is_current {
                                                        "text-accent"
                                                    } else {
                                                        "text-text"
                                                    }
                                                ),
                                                onpointerdown: move |event| {
                                                    if active_count <= 1 {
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
                                                    // Navigate to board URL using hash (component is outside Router context)
                                                    crate::components::device_drawer::close();
                                                    let board_id = bs58::encode(board_key.as_bytes()).into_string();
                                                    if let Some(win) = window() {
                                                        let _ = win.location().set_hash(&format!("/board/{}", board_id));
                                                    }
                                                    mark_current_board_as_read();
                                                    is_open.set(false);
                                                    show_archived.set(false);
                                                    spawn(async move {
                                                        if let Err(e) = save_boards_to_delegate().await {
                                                            error!("Failed to save current board selection: {}", e);
                                                            crate::components::app::toasts::show_error(format!(
                                                                "The board selection was not saved: {e}"
                                                            ));
                                                        }
                                                    });
                                                },
                                                Ld {
                                                    size: 22,
                                                    icon: LdNewspaper,
                                                    class: format!(
                                                        "flex-shrink-0 {}",
                                                        if is_current { "text-accent" } else { "text-text-muted" }
                                                    )
                                                }
                                                if awaiting_sync {
                                                    div { class: "flex-1 min-w-0 flex items-center gap-2",
                                                        span { class: "min-w-0 block text-left text-base sm:text-xl truncate", dir: "auto", "{board_name}" }
                                                        div { class: "animate-spin w-4 h-4 border-2 border-text-muted border-t-transparent rounded-full flex-shrink-0" }
                                                    }
                                                } else {
                                                    span { class: "flex-1 min-w-0 block text-left text-base sm:text-xl truncate", dir: "auto", "{board_name}" }
                                                }
                                            }
                                            if *menu_board.read() == Some(board_key) {
                                                div {
                                                    class: "flex items-center gap-1.5 flex-shrink-0",
                                                    onclick: move |event| event.stop_propagation(),
                                                    button {
                                                        r#type: "button",
                                                        class: "w-7 h-7 rounded-md bg-surface hover:bg-surface-hover border border-border text-text transition-colors flex items-center justify-center",
                                                        title: "Board Settings",
                                                        aria_label: "Board Settings",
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
                                                        title: "Archive board",
                                                        aria_label: "Archive board",
                                                        onclick: move |event| {
                                                            event.stop_propagation();
                                                            menu_board.set(None);
                                                            BOARDS.with_mut(|boards| boards.set_archived(board_key, true));
                                                            spawn(async move {
                                                                let _ = save_boards_to_delegate().await;
                                                            });
                                                        },
                                                        ArchiveBoxIcon {}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "w-7 h-7 rounded-md bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/30 transition-colors flex items-center justify-center",
                                                        title: "Remove from this device",
                                                        aria_label: "Remove from this device",
                                                        onclick: move |event| {
                                                            event.stop_propagation();
                                                            menu_board.set(None);
                                                            is_open.set(false);
                                                            remove_confirm_input.set(String::new());
                                                            *REMOVE_BOARD_MODAL.write() = Some((board_key, remove_name.clone()));
                                                        },
                                                        TrashIcon {}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-1.5 py-1 text-xs text-text-muted hover:text-text rounded-md transition-colors",
                                                        title: "Close actions",
                                                        aria_label: "Close actions",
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
                                                    title: "Board options",
                                                    aria_label: "Board options",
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

                            // Empty state for active boards
                            if active_items.is_empty() {
                                div { class: "px-6 py-6 text-base sm:text-lg text-text-muted text-center",
                                    if !*BOARDS_LOADED.read() {
                                        "Loading boards…"
                                    } else if archived_count > 0 {
                                        "No active boards — open Archived below to view archived boards."
                                    } else {
                                        "No boards yet"
                                    }
                                }
                            }
                        }

                        // Collapsible Archived button & hidden list
                        if archived_count > 0 {
                            div { class: "border-t border-border",
                                button {
                                    r#type: "button",
                                    class: "w-full flex items-center justify-between gap-3 px-4 sm:px-6 py-3 text-sm sm:text-base text-text-muted hover:text-text hover:bg-surface transition-colors",
                                    onclick: move |event| {
                                        event.stop_propagation();
                                        let next = !*show_archived.peek();
                                        show_archived.set(next);
                                    },
                                    span { class: "flex items-center gap-2 font-medium",
                                        ArchiveBoxIcon {}
                                        span { "Archive ({archived_count})" }
                                    }
                                    span { class: "text-xs",
                                        if *show_archived.read() { "▾" } else { "▸" }
                                    }
                                }
                                if *show_archived.read() {
                                    div { class: "max-h-56 overflow-y-auto bg-surface/35 border-t border-border/60",
                                        for (board_key, board_name, is_current, awaiting_sync, _archived) in archived_items.iter() {
                                            {
                                                let board_key = *board_key;
                                                let board_name = board_name.clone();
                                                let remove_name = board_name.clone();
                                                let is_current = *is_current;
                                                let awaiting_sync = *awaiting_sync;
                                                rsx! {
                                                    div {
                                                        class: format!(
                                                            "w-full flex items-center gap-1.5 sm:gap-2 pr-2 sm:pr-3 min-w-0 transition-colors {}",
                                                            if is_current { "bg-accent/10" } else { "hover:bg-surface" }
                                                        ),
                                                        button {
                                                            r#type: "button",
                                                            class: format!(
                                                                "flex-1 min-w-0 overflow-hidden flex items-center gap-3 px-4 sm:px-6 py-3 transition-colors {}",
                                                                if is_current {
                                                                    "text-accent"
                                                                } else {
                                                                    "text-text-muted"
                                                                }
                                                            ),
                                                            onclick: move |_| {
                                                                crate::components::device_drawer::close();
                                                                let board_id = bs58::encode(board_key.as_bytes()).into_string();
                                                                if let Some(win) = window() {
                                                                    let _ = win.location().set_hash(&format!("/board/{}", board_id));
                                                                }
                                                                mark_current_board_as_read();
                                                                is_open.set(false);
                                                                show_archived.set(false);
                                                                spawn(async move {
                                                                    let _ = save_boards_to_delegate().await;
                                                                });
                                                            },
                                                            Ld {
                                                                size: 19,
                                                                icon: LdNewspaper,
                                                                class: format!(
                                                                    "flex-shrink-0 {}",
                                                                    if is_current { "text-accent" } else { "text-text-muted" }
                                                                )
                                                            }
                                                            if awaiting_sync {
                                                                div { class: "flex-1 min-w-0 flex items-center gap-2",
                                                                    span { class: "min-w-0 block text-left text-sm sm:text-base truncate", dir: "auto", "{board_name}" }
                                                                    div { class: "animate-spin w-3.5 h-3.5 border-2 border-text-muted border-t-transparent rounded-full flex-shrink-0" }
                                                                }
                                                            } else {
                                                                span { class: "flex-1 min-w-0 block text-left text-sm sm:text-base truncate", dir: "auto", "{board_name}" }
                                                            }
                                                        }
                                                        if *menu_board.read() == Some(board_key) {
                                                            div {
                                                                class: "flex items-center gap-1.5 flex-shrink-0",
                                                                onclick: move |event| event.stop_propagation(),
                                                                button {
                                                                    r#type: "button",
                                                                    class: "w-7 h-7 rounded-md bg-panel hover:bg-surface-hover border border-border text-text transition-colors flex items-center justify-center",
                                                                    title: "Board Settings",
                                                                    aria_label: "Board Settings",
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
                                                                    title: "Restore board",
                                                                    aria_label: "Restore board",
                                                                    onclick: move |event| {
                                                                        event.stop_propagation();
                                                                        menu_board.set(None);
                                                                        BOARDS.with_mut(|boards| boards.set_archived(board_key, false));
                                                                        spawn(async move {
                                                                            let _ = save_boards_to_delegate().await;
                                                                        });
                                                                    },
                                                                    RestoreBoxIcon {}
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "w-7 h-7 rounded-md bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/30 transition-colors flex items-center justify-center",
                                                                    title: "Remove from this device",
                                                                    aria_label: "Remove from this device",
                                                                    onclick: move |event| {
                                                                        event.stop_propagation();
                                                                        menu_board.set(None);
                                                                        is_open.set(false);
                                                                        show_archived.set(false);
                                                                        remove_confirm_input.set(String::new());
                                                                        *REMOVE_BOARD_MODAL.write() = Some((board_key, remove_name.clone()));
                                                                    },
                                                                    TrashIcon {}
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "px-1.5 py-1 text-xs text-text-muted hover:text-text rounded-md transition-colors",
                                                                    title: "Close actions",
                                                                    aria_label: "Close actions",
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
                                                                title: "Board options",
                                                                aria_label: "Board options",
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

                        // Explore public boards button
                        button {
                            class: "w-full flex items-center gap-4 px-6 py-4 border-t border-border text-text-muted hover:text-accent hover:bg-surface transition-colors",
                            onclick: move |_| {
                                is_open.set(false);
                                crate::components::device_drawer::close();
                                if let Some(win) = window() {
                                    let _ = win.location().set_hash("/explore");
                                }
                            },
                            Ld { size: 24, icon: LdGlobe, class: "text-accent" }
                            span { class: "text-lg sm:text-2xl", "Explore Public Boards" }
                        }

                        // Create board button
                        button {
                            class: "w-full flex items-center gap-4 px-6 py-4 border-t border-border text-text-muted hover:text-accent hover:bg-surface transition-colors",
                            onclick: move |_| {
                                CREATE_BOARD_MODAL.write().show = true;
                                is_open.set(false);
                            },
                            Ld { size: 24, icon: LdPlus, class: "text-accent" }
                            span { class: "text-lg sm:text-2xl", "Create Board" }
                        }

                        // Import ID button
                        button {
                            class: "w-full flex items-center gap-4 px-6 py-4 border-t border-border text-text-muted hover:text-accent hover:bg-surface transition-colors",
                            onclick: move |_| {
                                import_modal_active.set(true);
                                is_open.set(false);
                            },
                            Ld { size: 24, icon: LdDownload, class: "text-accent" }
                            span { class: "text-lg sm:text-2xl", "Import identity or board" }
                        }
                    }
                }
            }
        }
        ImportIdentityModal {
            is_active: import_modal_active
        }
        if let Some((target_key, target_name)) = REMOVE_BOARD_MODAL.read().clone() {
            {
                let expected = target_name.trim().to_string();
                let matches_name = remove_confirm_input.read().trim() == expected;
                rsx! {
                    div {
                        class: "fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4",
                        onclick: move |_| {
                            *REMOVE_BOARD_MODAL.write() = None;
                            remove_confirm_input.set(String::new());
                        },
                        div {
                            class: "bg-panel border border-border rounded-xl shadow-2xl max-w-md w-full p-5 space-y-4",
                            onclick: move |event| event.stop_propagation(),
                            div { class: "space-y-1.5",
                                h3 { class: "text-base font-semibold text-text",
                                    "Remove board from this device?"
                                }
                                p { class: "text-xs sm:text-sm text-text-muted",
                                    "This removes your local copy and keys for this board from this device. Your membership stays on the network, so make sure you backed up your identity token before continuing."
                                }
                            }
                            div { class: "space-y-2",
                                p { class: "text-xs text-text-muted",
                                    "Type "
                                    span { class: "font-mono font-semibold text-text bg-surface px-1.5 py-0.5 rounded border border-border break-all",
                                        "{target_name}"
                                    }
                                    " to confirm:"
                                }
                                input {
                                    r#type: "text",
                                    class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-red-500/50",
                                    placeholder: "{target_name}",
                                    value: "{remove_confirm_input}",
                                    oninput: move |evt| remove_confirm_input.set(evt.value()),
                                }
                            }
                            div { class: "flex items-center justify-end gap-2 pt-1",
                                button {
                                    r#type: "button",
                                    class: "px-3.5 py-2 text-xs sm:text-sm rounded-lg bg-surface hover:bg-surface-hover text-text transition-colors",
                                    onclick: move |_| {
                                        *REMOVE_BOARD_MODAL.write() = None;
                                        remove_confirm_input.set(String::new());
                                    },
                                    "Cancel"
                                }
                                button {
                                    r#type: "button",
                                    disabled: !matches_name,
                                    class: "px-3.5 py-2 text-xs sm:text-sm font-medium rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-40 disabled:cursor-not-allowed text-white transition-colors",
                                    onclick: move |_| {
                                        *REMOVE_BOARD_MODAL.write() = None;
                                        remove_confirm_input.set(String::new());
                                        remove_board_from_device(target_key);
                                    },
                                    "Remove from this device"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
