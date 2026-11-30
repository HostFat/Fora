//! Browser/system notifications for new topic activity.
//!
//! Shows OS notifications when the tab is hidden, honours the per-board
//! notification mode, and marks existing topics as seen on the first run so a
//! reload does not replay the whole list.

use crate::board_data::NotificationMode;
use crate::components::app::{BOARDS, BOARDS_LOADED, CURRENT_BOARD};
use crate::util::notifications::{self, NoticeKind};
use dioxus::prelude::*;
use plaza_core::board_state::member::MemberId;
use plaza_core::board_state::message::MessageId;
use std::collections::HashSet;

#[component]
pub fn SystemNotificationsBridge() -> Element {
    let mut seen = use_signal(HashSet::<MessageId>::new);
    let mut initialized = use_signal(|| false);

    use_effect(move || {
        if !*BOARDS_LOADED.read() {
            return;
        }
        let Some(key) = CURRENT_BOARD.read().owner_key else {
            return;
        };
        let board = BOARDS
            .read()
            .map
            .get(&key)
            .cloned()
            .map(|board| board.with_merged_topics());
        let Some(board) = board else {
            return;
        };
        let self_id = MemberId::from(&board.self_sk.verifying_key());

        let first_run = !*initialized.peek();
        if first_run {
            *initialized.write() = true;
        }
        let mut known = seen.peek().clone();
        let mut pending: Vec<(String, String, MessageId)> = Vec::new();
        for entry in &board.board_state.topics.entries {
            let topic_id = entry.entry.topic_id;
            if entry.entry.author == self_id
                || board.board_state.topics.is_hidden(&topic_id)
                || board.board_state.topics.merged_into(&topic_id).is_some()
            {
                continue;
            }
            let last_at = board
                .board_state
                .topics
                .activity_for(&topic_id)
                .map(|activity| activity.activity.last_activity)
                .unwrap_or(entry.entry.created_at);
            if last_at <= board.topic_last_read(&topic_id) {
                continue;
            }
            if !known.insert(topic_id) {
                continue;
            }
            let notify = !first_run
                && board.notification_mode != NotificationMode::Muted
                && notifications::mode_allows(board.notification_mode, NoticeKind::Section);
            if notify {
                let author = board
                    .display_nickname(entry.entry.author)
                    .unwrap_or_else(|| entry.entry.author.to_string());
                let title_text = crate::components::app::topic_contract::read_text(
                    &board,
                    &entry.entry.title,
                )
                .unwrap_or_else(|| "Untitled".to_string());
                pending.push((format!("New topic from {author}"), title_text, topic_id));
            }
        }
        *seen.write() = known;

        #[cfg(target_arch = "wasm32")]
        {
            let Some(window) = web_sys::window() else {
                return;
            };
            let hidden = window
                .document()
                .map(|document| {
                    document.visibility_state() == web_sys::VisibilityState::Hidden
                })
                .unwrap_or(false);
            if !hidden {
                return;
            }
            let board_id = bs58::encode(key.as_bytes()).into_string();
            for (title, body, id) in pending {
                let topic_b58 = bs58::encode(id.as_bytes()).into_string();
                show_notification(&title, &body, &topic_b58, &board_id, &topic_b58);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = pending;
        }
    });

    rsx! {}
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn show_notification(
    title: &str,
    body: &str,
    tag: &str,
    board_id: &str,
    post_id: &str,
) {
    use wasm_bindgen::JsCast;

    let has_notification_api = web_sys::window()
        .and_then(|win| js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("Notification")).ok())
        .map(|val| !val.is_undefined() && !val.is_null())
        .unwrap_or(false);
    if !has_notification_api {
        return;
    }

    if web_sys::Notification::permission() != web_sys::NotificationPermission::Granted {
        return;
    }
    let options = web_sys::NotificationOptions::new();
    options.set_body(body);
    options.set_tag(tag);
    let Ok(notification) = web_sys::Notification::new_with_options(title, &options) else {
        return;
    };
    let board_id = board_id.to_string();
    let post_id = post_id.to_string();
    let callback = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
        let Some(window) = web_sys::window() else {
            return;
        };
        let base = window
            .location()
            .href()
            .ok()
            .and_then(|href| href.split('#').next().map(str::to_string))
            .unwrap_or_default();
        if base.is_empty() {
            return;
        }
        let href = format!("{base}#/board/{board_id}/post/{post_id}");
        if !crate::util::navigate_in_shell(&href) {
            let location = window.location();
            let _ = location.set_hash(&format!("/board/{board_id}/post/{post_id}"));
            let _ = location.reload();
        }
        let _ = window.focus();
    }) as Box<dyn FnMut()>);
    notification.set_onclick(Some(callback.as_ref().unchecked_ref()));
    callback.forget();
}
