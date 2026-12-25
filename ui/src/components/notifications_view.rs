//! Local notifications: unread topics and per-board notification settings.

use fora_core::sort::CompactSort;
use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::{Route, BOARDS, CURRENT_BOARD};
use crate::i18n::{t, tf};
use crate::util::format_utc_as_local_time;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;

#[component]
pub fn NotificationsView() -> Element {
    rsx! { TopicNotificationsView {} }
}

#[cfg(target_arch = "wasm32")]
fn notifications_api_available() -> bool {
    web_sys::window()
        .and_then(|win| js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("Notification")).ok())
        .map(|val| !val.is_undefined() && !val.is_null())
        .unwrap_or(false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
enum PermissionState {
    UnavailableBrowser,
    Granted,
    Denied,
    NotEnabled,
}

impl PermissionState {
    fn label(self) -> String {
        match self {
            Self::UnavailableBrowser => t("System notifications unavailable in this browser"),
            Self::Granted => t("System notifications allowed"),
            Self::Denied => t("System notifications blocked by the browser"),
            Self::NotEnabled => t("System notifications not enabled"),
        }
    }
}

#[component]
fn NotificationPermissionStatus() -> Element {
    #[cfg(target_arch = "wasm32")]
    let mut state = use_signal(current_permission_state);
    #[cfg(not(target_arch = "wasm32"))]
    let state = use_signal(current_permission_state);
    let request = move |_| {
        #[cfg(target_arch = "wasm32")]
        {
            if !notifications_api_available() {
                state.set(PermissionState::UnavailableBrowser);
                return;
            }
            if let Ok(promise) = web_sys::Notification::request_permission() {
                spawn(async move {
                    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
                    state.set(current_permission_state());
                });
            }
        }
    };

    let current = state();
    rsx! {
        div { class: "flex items-center gap-2",
            span { class: "text-[11px] text-text-muted", "{current.label()}" }
            if current == PermissionState::NotEnabled {
                button {
                    r#type: "button",
                    class: "px-2 py-1 text-[11px] rounded-md bg-accent/10 text-accent hover:bg-accent/20",
                    onclick: request,
                    {t("Enable")}
                }
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn current_permission_state() -> PermissionState {
    if !notifications_api_available() {
        return PermissionState::UnavailableBrowser;
    }
    match web_sys::Notification::permission() {
        web_sys::NotificationPermission::Granted => PermissionState::Granted,
        web_sys::NotificationPermission::Denied => PermissionState::Denied,
        _ => PermissionState::NotEnabled,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn current_permission_state() -> PermissionState {
    PermissionState::UnavailableBrowser
}

#[component]
fn TopicNotificationsView() -> Element {
    let navigator = navigator();
    let mut loading_pages = use_signal(|| false);
    let board = use_memo(move || {
        let current = CURRENT_BOARD.read().owner_key?;
        BOARDS
            .read()
            .map
            .get(&current)
            .cloned()
            .map(|board| board.with_merged_topics())
    });

    // Lazily fetch member/profile shards for authors of unread topics inside an effect.
    use_effect(move || {
        let Some(board_data) = board.read().clone() else {
            return;
        };
        if board_data.notification_mode == crate::board_data::NotificationMode::Muted {
            return;
        }
        let owner = board_data.owner_vk;
        let unread_authors: Vec<MemberId> = board_data
            .board_state
            .topics
            .entries
            .iter()
            .filter(|entry| {
                !board_data.board_state.topics.is_hidden(&entry.entry.topic_id)
                    && board_data
                        .board_state
                        .topics
                        .merged_into(&entry.entry.topic_id)
                        .is_none()
            })
            .filter_map(|entry| {
                let topic_id = entry.entry.topic_id;
                let last_at = board_data
                    .board_state
                    .topics
                    .activity_for(&topic_id)
                    .map(|activity| activity.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                (last_at > board_data.topic_last_read(&topic_id)).then_some(entry.entry.author)
            })
            .collect();
        if unread_authors.is_empty() {
            return;
        }
        crate::util::safe_spawn_local(async move {
            crate::components::app::member_contract::load_member_shards_for(
                owner,
                unread_authors.iter().copied(),
            )
            .await;
            crate::components::app::profile_contract::load_profile_shards_for(
                owner,
                unread_authors,
            )
            .await;
        });
    });

    let Some(board_data) = board.read().clone() else {
        return rsx! {};
    };
    let owner = board_data.owner_vk;
    let mode = board_data.notification_mode;
    let mode_value = mode.as_str();

    let mut unread: Vec<_> = if mode == crate::board_data::NotificationMode::Muted {
        Vec::new()
    } else {
        board_data
            .board_state
            .topics
            .entries
            .iter()
            .filter(|entry| {
                !board_data.board_state.topics.is_hidden(&entry.entry.topic_id)
                    && board_data
                        .board_state
                        .topics
                        .merged_into(&entry.entry.topic_id)
                        .is_none()
            })
            .filter_map(|entry| {
                let topic_id = entry.entry.topic_id;
                let activity = board_data.board_state.topics.activity_for(&topic_id);
                let last_at = activity
                    .map(|activity| activity.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                let reply_count = activity.map(|a| a.activity.reply_count).unwrap_or(0);
                let last_read = board_data.topic_last_read(&topic_id);
                let unread_msgs = crate::util::notifications::unread_messages_for_topic(
                    last_read,
                    board_data.topic_last_read_replies(&topic_id),
                    last_at,
                    reply_count,
                );
                if unread_msgs == 0
                    || !crate::util::notifications::topic_matches_notification_mode(&board_data, entry)
                {
                    return None;
                }
                let is_brand_new = last_read == 0;
                let title = crate::components::app::topic_contract::read_text(
                    &board_data,
                    &entry.entry.title,
                )
                .unwrap_or_else(|| t("Untitled"));
                let author = board_data
                    .display_nickname(entry.entry.author)
                    .unwrap_or_else(|| entry.entry.author.to_string());
                let (section, _) = board_data.board_state.topics.section_of(&topic_id);
                let section = section.and_then(|id| {
                    crate::components::app::topic_contract::section_name(&board_data, &id)
                });
                Some((
                    topic_id,
                    title,
                    author,
                    last_at,
                    section,
                    entry.entry.author,
                    unread_msgs,
                    is_brand_new,
                ))
            })
            .collect()
    };
    unread.compact_sort_by_key(|entry| std::cmp::Reverse(entry.3));
    let total_unread_messages: usize = unread
        .iter()
        .fold(0usize, |acc, entry| acc.saturating_add(entry.6));

    let has_more_pages = crate::components::app::section_contract::has_more_pages(owner);
    let board_id = bs58::encode(board_data.owner_vk.as_bytes()).into_string();
    let result_board = board_id.clone();
    let mark_all = {
        let marks: Vec<(fora_core::board_state::message::MessageId, i64, u32)> = board_data
            .board_state
            .topics
            .entries
            .iter()
            .map(|entry| {
                let activity = board_data.board_state.topics.activity_for(&entry.entry.topic_id);
                let last_at = activity
                    .map(|activity| activity.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                let reply_count = activity.map(|a| a.activity.reply_count).unwrap_or(0);
                (entry.entry.topic_id, last_at, reply_count)
            })
            .collect();
        move |_| {
            let now_ms = fora_core::board_state::rate_limit::system_time_ms(
                crate::util::get_current_system_time(),
            );
            let mut max_ts = now_ms;
            let mut sync_vault = false;
            BOARDS.with_mut(|boards| {
                if let Some(board) = boards.map.get_mut(&owner) {
                    for &(topic_id, last_at, reply_count) in &marks {
                        max_ts = max_ts.max(last_at);
                        board.mark_topic_read_with_replies(topic_id, last_at, reply_count);
                    }
                    board.mark_all_read_at(max_ts);
                    sync_vault = !board.spectator;
                }
            });
            crate::util::safe_spawn_local(async {
                let _ = save_boards_to_delegate().await;
            });
            if sync_vault {
                crate::components::app::vault_contract::schedule_vault_publish();
            }
        }
    };

    let width_class = crate::components::app::READING_WIDTH.read().container_class();

    rsx! {
        div { class: "flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden bg-bg",
            div { class: "border-b border-border flex-shrink-0",
                div { class: "{width_class} py-3 flex flex-wrap items-center gap-2",
                button {
                    r#type: "button",
                    class: "inline-flex md:hidden items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-accent text-xs sm:text-sm font-medium transition-colors",
                    title: t("Back to forum"),
                    aria_label: t("Back to forum"),
                    onclick: move |_| {
                        let target = format!("/forum/{board_id}");
                        if let Some(window) = web_sys::window() {
                            let _ = window.location().set_hash(&target);
                        }
                    },
                    crate::components::icons::BackHomeIcons { size: 14 }
                    span { {t("Forum")} }
                }
                h1 { class: "text-lg font-semibold text-text ml-1 md:ml-0 inline-flex items-center gap-2",
                    crate::components::icons::Ld {
                        icon: dioxus_free_icons::icons::ld_icons::LdBell,
                        size: 18,
                        class: "text-accent",
                    }
                    span { {t("Notifications")} }
                }
                div { class: "ml-auto flex flex-wrap items-center gap-2",
                    label { class: "text-xs text-text-muted", r#for: "notification-mode",
                        {t("Notify")}
                    }
                    select {
                        id: "notification-mode",
                        class: "px-2 py-1.5 bg-surface border border-border text-text text-xs rounded-lg",
                        value: "{mode_value}",
                        onchange: move |event| {
                            let mode = crate::board_data::NotificationMode::from_str(&event.value());
                            let now_ms = fora_core::board_state::rate_limit::system_time_ms(
                                crate::util::get_current_system_time(),
                            );
                            let mut sync_vault = false;
                            BOARDS.with_mut(|boards| {
                                if let Some(board) = boards.map.get_mut(&owner) {
                                    board.set_notification_mode(mode, now_ms);
                                    sync_vault = !board.spectator;
                                }
                            });
                            crate::util::safe_spawn_local(async {
                                let _ = save_boards_to_delegate().await;
                            });
                            if sync_vault {
                                crate::components::app::vault_contract::schedule_vault_publish();
                            }
                        },
                        option { value: "all", {t("All activity")} }
                        option { value: "mentions", {t("Mentions & replies")} }
                        option { value: "muted", {t("Muted")} }
                    }
                    NotificationPermissionStatus {}
                    if has_more_pages {
                        button {
                            r#type: "button",
                            disabled: *loading_pages.read(),
                            class: "px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-accent hover:border-accent/50 disabled:opacity-50",
                            onclick: move |_| {
                                loading_pages.set(true);
                                spawn(async move {
                                    let _ = crate::components::app::section_contract::load_next_pages(
                                        owner, 4,
                                    )
                                    .await;
                                    loading_pages.set(false);
                                });
                            },
                            {if *loading_pages.read() {
                                t("Loading older pages…")
                            } else {
                                t("Check older pages")
                            }}
                        }
                    }
                    if !unread.is_empty() {
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-text",
                            onclick: mark_all,
                            {t("Mark all read")}
                        }
                    }
                }
                }
            }
            div { class: "flex-1 min-h-0 overflow-y-auto flex flex-col",
                div { class: "{width_class} py-4 sm:py-6 flex-1",
                    if mode == crate::board_data::NotificationMode::Muted {
                        p { class: "text-text-muted text-sm", {t("Notifications are muted for this forum.")} }
                    } else if unread.is_empty() {
                        p { class: "text-text-muted text-sm", {t("No unread topics.")} }
                    } else {
                        p { class: "text-xs text-text-muted mb-2",
                            {crate::util::notifications::format_unread_summary(
                                crate::util::notifications::UnreadCounts {
                                    topics: unread.len(),
                                    messages: total_unread_messages,
                                },
                            )}
                        }
                        div { class: "space-y-2",
                            for (topic_id, title, author, last_at, section, _, unread_msgs, is_brand_new) in unread {
                                {
                                    let topic = bs58::encode(topic_id.as_bytes()).into_string();
                                    let nav = navigator;
                                    let nav_board = result_board.clone();
                                    rsx! {
                                        button {
                                            key: "{topic}",
                                            r#type: "button",
                                            class: "w-full text-left bg-panel border border-border rounded-lg px-4 py-3 hover:border-accent/50 transition-colors",
                                            onclick: move |_| {
                                                nav.push(Route::Topic {
                                                    board_id: nav_board.clone(),
                                                    topic_id: topic.clone(),
                                                });
                                            },
                                            div { class: "flex items-center justify-between gap-2",
                                                div { class: "flex items-baseline gap-2 flex-wrap min-w-0",
                                                    span { class: "text-base font-semibold text-text break-words", "{title}" }
                                                    span { class: "text-xs text-text-muted", {tf("by {author}", &[("author", &author)])} }
                                                    span { class: "text-xs text-text-muted", "· {format_utc_as_local_time(last_at)}" }
                                                    if let Some(section) = section {
                                                        span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-surface border border-border text-text-muted", "{section}" }
                                                    }
                                                }
                                                div { class: "flex items-center gap-1 flex-shrink-0",
                                                    if is_brand_new {
                                                        span { class: "px-1.5 py-0.5 rounded-full bg-accent/15 border border-accent/40 text-accent text-[10px] font-semibold",
                                                            {t("New")}
                                                        }
                                                    }
                                                    if !is_brand_new || unread_msgs > 1 {
                                                        span { class: "px-2 py-0.5 rounded-full bg-accent text-white text-[11px] font-semibold font-mono",
                                                            "+{unread_msgs}"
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
                crate::components::app::AppFooter {}
            }
        }
    }
}
