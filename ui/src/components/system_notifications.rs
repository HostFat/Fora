//! Browser/system notifications for new topic activity across ALL joined
//! non-muted forums and incoming Direct Messages.
//!
//! Shows OS notifications when the tab is hidden, honours per-board
//! notification modes, and marks existing topics/DMs as seen on first run so a
//! reload never replays old activity.

use crate::board_data::NotificationMode;
use crate::components::app::imageboard_contract::{
    effective_ib_board_notify_mode, ensure_owned_and_watched_ib_boards_synced,
    is_ib_report_active, is_local_author_of_ib_post, mark_ib_board_seen,
    resolve_current_board_instance, resolve_presidio_role, IbBoardNotificationMode, IB_BOARDS,
    IB_PREFS, IB_PREFS_LOADED_SIGNAL,
};
use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerStatus;
use crate::components::app::{dm_inbox_contract, BOARDS, BOARDS_LOADED, SYNC_STATUS, WEB_API};
use crate::i18n::{t, tf};
use crate::util::notifications;
use dioxus::prelude::*;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::KeySetId;
use std::collections::{HashMap, HashSet};

fn short_ib_preview(subject: &str, body: &str) -> String {
    let raw = if !subject.trim().is_empty() {
        subject.trim()
    } else {
        body.trim()
    };
    let clean: String = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect();
    clean
}

#[component]
pub fn SystemNotificationsBridge() -> Element {
    let mut seen = use_signal(HashMap::<(KeySetId, MessageId), i64>::new);
    let mut initialized_boards = use_signal(HashSet::<KeySetId>::new);
    let mut last_dm_unread = use_signal(|| None::<usize>);
    let mut ib_bg_synced = use_signal(|| false);
    let mut initialized_ib_boards = use_signal(HashSet::<[u8; 32]>::new);
    let mut seen_ib_reports = use_signal(HashSet::<[u8; 32]>::new);
    let mut seen_ib_threads = use_signal(HashMap::<([u8; 32], [u8; 32]), (u64, u32)>::new);

    // Lightweight background subscription for owned/modded Imageboards and active
    // Watched Threads (capped at 8 boards, honors show_nsfw zero-fetch privacy).
    use_effect(move || {
        let ready = cfg!(feature = "no-sync")
            || (*SYNC_STATUS.read() == SynchronizerStatus::Connected
                && WEB_API.read().is_some());
        let prefs_ready = cfg!(feature = "no-sync") || *IB_PREFS_LOADED_SIGNAL.read();
        if !ready {
            if *ib_bg_synced.peek() {
                ib_bg_synced.set(false);
            }
            return;
        }
        if prefs_ready && !*ib_bg_synced.peek() {
            ib_bg_synced.set(true);
            ensure_owned_and_watched_ib_boards_synced();
        }
    });

    // Live Imageboards notifications (Presidio reports, Watched Threads, AllPosts boards).
    use_effect(move || {
        let prefs_ready = cfg!(feature = "no-sync") || *IB_PREFS_LOADED_SIGNAL.read();
        if !prefs_ready {
            return;
        }
        let prefs = IB_PREFS.read().clone();
        let boards_snapshot: Vec<([u8; 32], fora_imageboard_core::IbBoardStateV1)> = IB_BOARDS
            .read()
            .iter()
            .map(|(k, b)| (*k, b.clone()))
            .collect();

        let mut known_reports = seen_ib_reports.peek().clone();
        let mut known_threads = seen_ib_threads.peek().clone();
        let mut boards_to_baseline: Vec<([u8; 32], u64)> = Vec::new();
        let mut pending: Vec<(String, String, String, String, Option<String>)> = Vec::new();

        for (board_inst, board) in boards_snapshot {
            let cur_bid = resolve_current_board_instance(board_inst);
            let b58 = bs58::encode(cur_bid).into_string();
            if prefs.hidden_boards.contains(&b58) {
                continue;
            }
            let is_presidio = resolve_presidio_role(cur_bid, &board).is_some();
            let mode = effective_ib_board_notify_mode(&prefs, cur_bid, is_presidio);
            let is_nsfw_board = matches!(
                board.config.effective_content_rating(),
                fora_imageboard_core::ContentRatingV2::Nsfw
            );
            let first_run = !initialized_ib_boards.peek().contains(&cur_bid);
            if first_run {
                initialized_ib_boards.write().insert(cur_bid);
                for &rid in board.reports.keys() {
                    known_reports.insert(rid);
                }
                for (&tid, thr) in &board.threads {
                    known_threads.insert((cur_bid, tid), (thr.last_bump_ms, thr.reply_count));
                }
                if mode == IbBoardNotificationMode::AllPosts
                    && !prefs.board_last_seen_activity.contains_key(&b58)
                {
                    let latest_bump = board
                        .threads
                        .values()
                        .map(|t| t.last_bump_ms)
                        .max()
                        .unwrap_or(1);
                    boards_to_baseline.push((cur_bid, latest_bump));
                }
                continue;
            }

            let slug = board.config.slug.as_str();

            // 1. New active Presidio reports on owned/modded boards
            if is_presidio && mode != IbBoardNotificationMode::Off {
                for (&rid, rep) in &board.reports {
                    if !known_reports.insert(rid) {
                        continue;
                    }
                    if !is_ib_report_active(&board, rep, &prefs.dismissed_reports) {
                        continue;
                    }
                    let body = board
                        .threads
                        .get(&rep.thread_id)
                        .map(|thr| short_ib_preview(&thr.op.subject, &thr.op.body))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| board.config.title.clone());
                    pending.push((
                        format!("/{slug}/ · {}", t("New Presidio report")),
                        body,
                        format!("ib-report-{}", bs58::encode(rid).into_string()),
                        format!("/ib/{b58}"),
                        None,
                    ));
                }
            }

            // 2. New replies in Watched Threads & new posts on AllPosts boards (deduplicated)
            for (&tid, thr) in &board.threads {
                if board.presidio.removed_threads.contains(&tid) {
                    continue;
                }
                let prev = known_threads.insert((cur_bid, tid), (thr.last_bump_ms, thr.reply_count));
                if prev.is_some_and(|(pb, pr)| thr.last_bump_ms <= pb && thr.reply_count <= pr) {
                    continue;
                }
                let prev_replies = prev.map(|(_, pr)| pr).unwrap_or(0);
                let tid_b58 = bs58::encode(tid).into_string();
                let latest_is_self = thr
                    .last_replies
                    .last()
                    .is_some_and(|r| is_local_author_of_ib_post(&tid, r));
                let thread_route = format!("/ib/{b58}/thread/{tid_b58}");
                let board_route = format!("/ib/{b58}");

                if let Some(w) = prefs.watched_threads.get(&tid_b58) {
                    if !prefs.show_nsfw && (w.is_nsfw || is_nsfw_board) && !is_presidio {
                        continue;
                    }
                    if thr.reply_count > prev_replies && !latest_is_self {
                        pending.push((
                            format!("/{slug}/ · {}", t("New reply in watched thread")),
                            short_ib_preview(&thr.op.subject, &thr.op.body),
                            format!("ib-watch-{tid_b58}"),
                            thread_route,
                            None,
                        ));
                    }
                    continue;
                }

                if mode == IbBoardNotificationMode::AllPosts {
                    if !prefs.show_nsfw && is_nsfw_board && !is_presidio {
                        continue;
                    }
                    if prefs.hidden_threads.contains(&tid_b58) {
                        continue;
                    }
                    if prev.is_none() {
                        if !is_local_author_of_ib_post(&tid, &thr.op) {
                            pending.push((
                                format!("/{slug}/ · {}", t("New thread")),
                                short_ib_preview(&thr.op.subject, &thr.op.body),
                                format!("ib-thread-{tid_b58}"),
                                thread_route,
                                Some(board_route),
                            ));
                        }
                    } else if thr.reply_count > prev_replies && !latest_is_self {
                        pending.push((
                            format!("/{slug}/ · {}", t("New reply")),
                            short_ib_preview(&thr.op.subject, &thr.op.body),
                            format!("ib-reply-{tid_b58}"),
                            thread_route,
                            Some(board_route),
                        ));
                    }
                }
            }
        }

        *seen_ib_reports.write() = known_reports;
        *seen_ib_threads.write() = known_threads;
        for (bid, ts) in boards_to_baseline {
            mark_ib_board_seen(bid, ts);
        }

        #[cfg(target_arch = "wasm32")]
        {
            if pending.is_empty() {
                return;
            }
            let Some(window) = web_sys::window() else {
                return;
            };
            let hidden = window
                .document()
                .map(|document| {
                    document.visibility_state() == web_sys::VisibilityState::Hidden
                })
                .unwrap_or(false);
            if hidden {
                for (title, body, tag, route_hash, _) in pending {
                    show_route_notification(&title, &body, &tag, &route_hash);
                }
            } else {
                let active_route = crate::components::app::CURRENT_HASH
                    .peek()
                    .trim_start_matches('#')
                    .to_string();
                let mut shown = 0usize;
                for (title, body, _tag, route_hash, skip_board_route) in pending {
                    if active_route == route_hash
                        || skip_board_route
                            .as_deref()
                            .is_some_and(|br| active_route == br)
                    {
                        continue;
                    }
                    let summary = if body.trim().is_empty() {
                        title
                    } else {
                        format!("{title}: {body}")
                    };
                    crate::components::app::toasts::show_link(summary, route_hash);
                    shown += 1;
                    if shown >= 2 {
                        break;
                    }
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = pending;
        }
    });

    use_effect(move || {
        if !*BOARDS_LOADED.read() {
            return;
        }
        let boards_snapshot: Vec<(KeySetId, crate::board_data::BoardData)> = {
            let guard = BOARDS.read();
            guard
                .map
                .iter()
                .filter(|(_, b)| !b.spectator)
                .map(|(k, b)| (*k, b.clone().with_merged_topics()))
                .collect()
        };

        let mut known = seen.peek().clone();
        let mut pending: Vec<(String, String, String, String, String)> = Vec::new();

        for (key, board) in boards_snapshot {
            let first_run = !initialized_boards.peek().contains(&key);
            if first_run {
                initialized_boards.write().insert(key);
            }
            let self_id = board.self_sk.member_id();
            let board_id = bs58::encode(key.as_bytes()).into_string();
            let board_label = board
                .board_state
                .configuration
                .configuration
                .display
                .name
                .as_public_bytes()
                .map(|b| String::from_utf8_lossy(b).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| t("Forum"));

            for entry in &board.board_state.topics.entries {
                let topic_id = entry.entry.topic_id;
                if board.board_state.topics.is_hidden(&topic_id)
                    || board.board_state.topics.merged_into(&topic_id).is_some()
                {
                    continue;
                }
                let activity = board.board_state.topics.activity_for(&topic_id);
                let last_at = activity
                    .map(|activity| activity.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                let seen_key = (key, topic_id);
                let prev_seen = known.get(&seen_key).copied();
                let updated_seen = prev_seen.map_or(last_at, |prev| prev.max(last_at));
                known.insert(seen_key, updated_seen);

                if first_run {
                    continue;
                }
                if last_at <= board.topic_last_read(&topic_id) {
                    continue;
                }
                if prev_seen.is_some_and(|prev| last_at <= prev) {
                    continue;
                }
                let reply_count = activity.map(|a| a.activity.reply_count).unwrap_or(0);
                if entry.entry.author == self_id
                    && reply_count == 0
                    && last_at <= entry.entry.created_at
                {
                    continue;
                }
                let notify = board.notification_mode != NotificationMode::Muted
                    && notifications::topic_matches_notification_mode(&board, entry);
                if notify {
                    let author = board
                        .display_nickname(entry.entry.author)
                        .unwrap_or_else(|| entry.entry.author.to_string());
                    let title_text = crate::components::app::topic_contract::read_text(
                        &board,
                        &entry.entry.title,
                    )
                    .unwrap_or_else(|| t("Untitled"));
                    let heading = if prev_seen.is_some() || reply_count > 0 {
                        format!("{board_label} · {}", t("New reply"))
                    } else {
                        format!(
                            "{board_label} · {}",
                            tf("New topic from {author}", &[("author", &author)])
                        )
                    };
                    let topic_b58 = bs58::encode(topic_id.as_bytes()).into_string();
                    pending.push((
                        heading,
                        title_text,
                        format!("topic-{topic_b58}"),
                        format!("/forum/{board_id}/topic/{topic_b58}"),
                        topic_b58,
                    ));
                }
            }
        }
        *seen.write() = known;

        // Also watch incoming Direct Messages across all identities
        let cur_dm_unread = dm_inbox_contract::total_unread_dms();
        let prev_dm = *last_dm_unread.peek();
        last_dm_unread.set(Some(cur_dm_unread));
        if let Some(prev) = prev_dm {
            if cur_dm_unread > prev {
                let delta = cur_dm_unread - prev;
                pending.push((
                    t("New Direct Message"),
                    tf(
                        "You have {count} unread direct message(s).",
                        &[("count", &delta.to_string())],
                    ),
                    "fora-dm-unread".to_string(),
                    "/messages".to_string(),
                    String::new(),
                ));
            }
        }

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
            if hidden {
                for (title, body, tag, route_hash, _) in pending {
                    show_route_notification(&title, &body, &tag, &route_hash);
                }
            } else if !pending.is_empty() {
                let active_route = crate::components::app::CURRENT_HASH
                    .peek()
                    .trim_start_matches('#')
                    .to_string();
                let mut shown = 0usize;
                for (title, body, _tag, route_hash, _) in pending {
                    if active_route == route_hash {
                        continue;
                    }
                    let summary = if body.trim().is_empty() {
                        title
                    } else {
                        format!("{title}: {body}")
                    };
                    crate::components::app::toasts::show_link(summary, route_hash);
                    shown += 1;
                    if shown >= 2 {
                        break;
                    }
                }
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
pub(crate) fn show_route_notification(title: &str, body: &str, tag: &str, route_hash: &str) {
    use wasm_bindgen::JsCast;

    let has_notification_api = web_sys::window()
        .and_then(|win| {
            js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("Notification")).ok()
        })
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
    let route = route_hash.to_string();
    let callback = wasm_bindgen::closure::Closure::wrap(Box::new(move || {
        let Some(window) = web_sys::window() else {
            return;
        };
        crate::util::reload_app(Some(&route));
        let _ = window.focus();
    }) as Box<dyn FnMut()>);
    notification.set_onclick(Some(callback.as_ref().unchecked_ref()));
    callback.forget();
}

#[cfg(target_arch = "wasm32")]
#[allow(dead_code)]
pub(crate) fn show_notification(
    title: &str,
    body: &str,
    tag: &str,
    board_id: &str,
    post_id: &str,
) {
    show_route_notification(
        title,
        body,
        tag,
        &format!("/forum/{board_id}/topic/{post_id}"),
    );
}
