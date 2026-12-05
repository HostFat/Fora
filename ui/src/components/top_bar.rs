//! Top bar component showing user profile, admin controls, and post input.

use crate::board_data::SendMessageError;
use crate::components::app::{
    BOARDS, COMPOSE_REQUEST, CURRENT_BOARD, CURRENT_HASH, QUOTE_COLLECTION,
};
use crate::components::board_sync_chip::BoardSyncChip;
use crate::components::device_drawer::{open as open_device, DeviceTab};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::avatar::get_avatar;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdBell, LdCrown, LdGlobe, LdHome, LdKeyRound, LdMessageSquare, LdQuote, LdSearch, LdSettings,
    LdUsers,
};
use fora_core::board_state::member::MemberId;

/// Top bar component displaying the current user's profile and navigation controls.
#[component]
pub fn TopBar() -> Element {
    // Housekeeping for bans: the owner lifts expired bans, and a member who is
    // no longer banned puts its stored membership back. Both are idempotent.
    use_effect(move || {
        // Dioxus `spawn` has been unreliable for long-running loops in this
        // wasm app; use the browser task scheduler instead.
        wasm_bindgen_futures::spawn_local(async move {
            loop {
                crate::components::members::member_info_modal::ban_button::auto_lift_expired_bans();
                crate::util::membership::restore_self_membership();
                crate::util::pq::housekeeping();
                crate::components::app::flush_pending_sync();
                crate::components::app::SYNC_TICK.with_mut(|tick| *tick += 1);
                crate::util::spectator::fetch_pending_spectator_boards().await;
                futures_timer::Delay::new(std::time::Duration::from_secs(60)).await;
            }
        });
    });

    // Get current board data (with merged profile shards so display_nickname resolves)
    let current_board_data = use_memo(move || {
        CURRENT_BOARD
            .read()
            .owner_key
            .and_then(|key| {
                BOARDS
                    .read()
                    .map
                    .get(&key)
                    .cloned()
                    .map(|board| board.with_merged_topics())
            })
    });

    // Bans, roles, suspensions and the policy are mirrored inside each topic
    // contract. When the board authority changes, push a snapshot to the
    // topics in the index. The hash stops this from running on ordinary board
    // changes such as a new message.
    let authority_stamp = use_memo(move || {
        let board = current_board_data.read().clone()?;
        Some((
            board.owner_vk,
            crate::components::app::topic_contract::authority_hash(&board),
        ))
    });
    use_effect(move || {
        let Some((owner, hash)) = authority_stamp() else {
            return;
        };
        if crate::components::app::topic_contract::mark_authority_seen(owner, hash) {
            spawn(async move {
                let _ =
                    crate::components::app::topic_contract::propagate_authority(owner)
                        .await;
            });
        }
    });

    // Unread notifications for the bell badge.
    let unread_notifications = use_memo(move || {
        let Some(key) = CURRENT_BOARD.read().owner_key else {
            return 0;
        };
        let boards = BOARDS.read();
        let Some(board) = boards.map.get(&key) else {
            return 0;
        };
        let board = board.clone().with_merged_topics();
        crate::util::notifications::count_unread_topics(&board)
    });

    // When no board is selected (e.g. Home or /explore), still expose a compact
    // desktop header with "This device" so identities & backup are always reachable.
    let Some(board_data) = current_board_data.read().clone() else {
        let active_hash = CURRENT_HASH.read().trim_start_matches('#').to_string();
        let on_explore = active_hash.starts_with("/explore");
        return rsx! {
            div { class: "hidden md:block border-b border-border bg-bg/80",
                div { class: "flex items-center justify-between gap-2 px-3 sm:px-4 py-1.5",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs sm:text-sm font-medium transition-colors",
                        title: t("Identities and backup"),
                        aria_label: t("Open identities"),
                        onclick: move |_| open_device(DeviceTab::Identities),
                        Ld { icon: LdKeyRound, size: 15, class: "text-accent" }
                        span { {t("This device")} }
                        span { class: "text-text-muted text-sm", "›" }
                    }
                    div { class: "flex items-center gap-1.5",
                        if on_explore {
                            button {
                                r#type: "button",
                                class: "flex items-center gap-1.5 px-2.5 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs sm:text-sm font-medium rounded-lg transition-colors",
                                title: t("Home"),
                                aria_label: t("Home"),
                                onclick: move |ev: MouseEvent| {
                                    ev.prevent_default();
                                    if let Some(win) = web_sys::window() {
                                        let _ = win.location().set_hash("/");
                                    }
                                },
                                Ld { icon: LdHome, size: 15, class: "text-accent" }
                                span { class: "hidden lg:inline", {t("Home")} }
                            }
                        } else {
                            button {
                                r#type: "button",
                                class: "flex items-center gap-1.5 px-2.5 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs sm:text-sm font-medium rounded-lg transition-colors",
                                title: t("Explore Public Forums"),
                                aria_label: t("Explore Public Forums"),
                                onclick: move |ev: MouseEvent| {
                                    ev.prevent_default();
                                    if let Some(win) = web_sys::window() {
                                        let _ = win.location().set_hash("/explore");
                                    }
                                },
                                Ld { icon: LdGlobe, size: 15, class: "text-accent" }
                                span { class: "hidden lg:inline", {t("Explore")} }
                            }
                        }
                    }
                }
            }
        };
    };

    let self_member_id = MemberId::from(&board_data.self_sk.verifying_key());
    // A spectator has no management surface, whatever the board state says.
    let as_member = crate::components::app::view_as_member();
    let is_owner = !as_member && !board_data.spectator && board_data.is_active_owner();
    let is_admin = !as_member
        && !board_data.spectator
        && board_data
            .board_state
            .admin
            .admins
            .iter()
            .any(|a| a.admin.id() == self_member_id);
    let can_participate = board_data.can_participate();
    let can_open_manage = is_owner || is_admin;

    let self_nickname = if board_data.spectator {
        t("Spectator")
    } else {
        board_data
            .display_nickname(self_member_id)
            .unwrap_or_else(|| t("You"))
    };

    let self_avatar = get_avatar(&self_member_id);
    let suspended_until = board_data
        .board_state
        .suspensions
        .active_until(self_member_id, chrono::Utc::now().timestamp_millis());
    let board_id = bs58::encode(board_data.owner_vk.as_bytes()).into_string();

    // Target hashes for the tab links. The links prevent the browser's default
    // navigation and set the hash instead: inside the Freenet gateway's sandboxed
    // iframe a real anchor navigation reloads the whole app (white flash).
    let nav_posts = format!("/forum/{board_id}");
    let nav_messages = format!("/forum/{board_id}/messages");
    let nav_members = format!("/forum/{board_id}/members");
    let nav_search = format!("/forum/{board_id}/search");
    let nav_notifications = format!("/forum/{board_id}/notifications");
    let nav_admin = format!("/forum/{board_id}/admin");
    let unread_dms = crate::components::app::dm_inbox_contract::total_unread_dms();

    // Highlight the tab matching the current hash route.
    let active_hash = CURRENT_HASH.read().trim_start_matches('#').to_string();
    let board_active = active_hash == nav_posts
        || (active_hash.starts_with(&format!("/forum/{board_id}"))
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
    let tab_class = move |active: bool| {
        if active {
            "flex items-center gap-1.5 px-2.5 py-1.5 bg-accent hover:bg-accent/80 text-white text-xs sm:text-sm font-medium rounded-lg transition-colors"
        } else {
            "flex items-center gap-1.5 px-2.5 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs sm:text-sm font-medium rounded-lg transition-colors"
        }
    };
    let tab_icon_class = |active: bool| {
        if active {
            "".to_string()
        } else {
            "text-accent".to_string()
        }
    };

    rsx! {
        div { class: "hidden md:block border-b border-border bg-bg/80",
            div { class: "flex items-center justify-between gap-2",
                // Profile header. Clicking it opens the identities drawer, the
                // place where profiles are switched and managed.
                button {
                    r#type: "button",
                    class: "flex items-center gap-2 px-3 sm:px-4 py-1.5 cursor-pointer hover:bg-surface/50 transition-colors text-left min-w-0",
                    title: t("Identities and backup"),
                    aria_label: t("Open identities"),
                    onclick: move |_| open_device(DeviceTab::Identities),
                    img {
                        src: "{self_avatar}",
                        alt: t("Your avatar"),
                        class: "w-8 h-8 sm:w-9 sm:h-9 rounded-full flex-shrink-0"
                    }
                    span { class: "text-base sm:text-lg font-medium text-text truncate",
                        "{self_nickname}"
                    }
                    if is_owner {
                        span { class: "flex-shrink-0 inline-flex items-center", title: t("Forum Owner"),
                            Ld { icon: LdCrown, size: 15, class: "text-icon-warn" }
                        }
                    } else if is_admin {
                        span { class: "flex-shrink-0 inline-flex items-center", title: t("Admin"),
                            Ld { icon: LdCrown, size: 15, class: "text-accent" }
                        }
                    }
                    span { class: "text-text-muted text-sm ml-0.5 flex-shrink-0", "›" }
                }

                // Right side: desktop sync chip and navigation buttons
                div { class: "flex items-center gap-2 pr-2 sm:pr-4 py-1 flex-shrink-0",
                    BoardSyncChip { board: board_data.owner_vk }
                    div { class: "flex items-center gap-1.5",
                        // Board button
                        button {
                            r#type: "button",
                            class: tab_class(board_active),
                            title: t("View Forum"),
                            aria_label: t("Forum"),
                            onclick: move |ev: MouseEvent| {
                                ev.prevent_default();
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash(&nav_posts);
                                }
                            },
                            Ld { icon: LdHome, size: 15, class: tab_icon_class(board_active) }
                            span { class: "hidden lg:inline", {t("Forum")} }
                        }
                        // Direct messages
                        button {
                            r#type: "button",
                            title: t("Messages"),
                            aria_label: t("Messages"),
                            class: tab_class(messages_active),
                            onclick: move |ev: MouseEvent| {
                                ev.prevent_default();
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash(&nav_messages);
                                }
                            },
                            span { class: "relative inline-flex items-center",
                                Ld { icon: LdMessageSquare, size: 15, class: tab_icon_class(messages_active) }
                                if unread_dms > 0 {
                                    span {
                                        class: "absolute -top-2 -right-2 min-w-4 h-4 px-1 rounded-full bg-red-500 text-white text-[10px] leading-4 text-center font-semibold",
                                        "{unread_dms}"
                                    }
                                }
                            }
                            span { class: "hidden lg:inline", {t("Messages")} }
                        }
                        // Notifications button
                        button {
                            r#type: "button",
                            title: t("Notifications"),
                            aria_label: t("Notifications"),
                            class: tab_class(notifications_active),
                            onclick: move |ev: MouseEvent| {
                                ev.prevent_default();
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash(&nav_notifications);
                                }
                            },
                            span { class: "relative inline-flex items-center",
                                Ld { icon: LdBell, size: 15, class: tab_icon_class(notifications_active) }
                                if unread_notifications() > 0 {
                                    span {
                                        class: "absolute -top-2 -right-2 min-w-4 h-4 px-1 rounded-full bg-accent text-white text-[10px] leading-4 text-center",
                                        "{unread_notifications()}"
                                    }
                                }
                            }
                            span { class: "hidden lg:inline", {t("Notifications")} }
                        }
                        // Search button
                        button {
                            r#type: "button",
                            title: t("Search this forum"),
                            aria_label: t("Search"),
                            class: tab_class(search_active),
                            onclick: move |ev: MouseEvent| {
                                ev.prevent_default();
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash(&nav_search);
                                }
                            },
                            Ld { icon: LdSearch, size: 15, class: tab_icon_class(search_active) }
                            span { class: "hidden lg:inline", {t("Search")} }
                        }
                        // Members button
                        button {
                            r#type: "button",
                            title: t("View Members"),
                            aria_label: t("Members"),
                            class: tab_class(members_active),
                            onclick: move |ev: MouseEvent| {
                                ev.prevent_default();
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash(&nav_members);
                                }
                            },
                            Ld { icon: LdUsers, size: 15, class: tab_icon_class(members_active) }
                            span { class: "hidden lg:inline", {t("Members")} }
                        }
                        // Manage button for owners, admins and trash managers.
                        if can_open_manage {
                            button {
                                r#type: "button",
                                title: t("Manage"),
                                aria_label: t("Manage"),
                                class: tab_class(admin_active),
                                onclick: move |ev: MouseEvent| {
                                    ev.prevent_default();
                                    if let Some(win) = web_sys::window() {
                                        let _ = win.location().set_hash(&nav_admin);
                                    }
                                },
                                Ld { icon: LdSettings, size: 15, class: tab_icon_class(admin_active) }
                                span { class: "hidden lg:inline", {t("Manage")} }
                            }
                        }
                    }
                }
            }
        }

        // Spectator read-only preview banner + Join Board CTA
        if board_data.spectator {
            {
                let owner_vk = board_data.owner_vk;
                let awaiting_sync = board_data.is_awaiting_initial_sync();
                let is_unavailable = awaiting_sync
                    && crate::util::spectator::is_spectator_unavailable(&owner_vk);
                let cfg = &board_data.board_state.configuration.configuration;
                let is_public =
                    cfg.privacy_mode == fora_core::board_state::privacy::PrivacyMode::Public;
                let open_join = !awaiting_sync && is_public && cfg.open_join_enabled;
                let min_pow = cfg.min_identity_pow_bits;
                let gk_usd = cfg.ghostkey_bypass_min_usd;
                let gk_only = cfg.ghostkey_only_join;
                let req_summary = if gk_only {
                    let usd = gk_usd.unwrap_or(1).max(1);
                    tf("GhostKey required ≥ ${usd}", &[("usd", &usd.to_string())])
                } else if min_pow == 0 {
                    t("Open public join")
                } else if let Some(usd) = gk_usd {
                    tf(
                        "{min_pow}-bit PoW or GhostKey ≥ ${usd}",
                        &[("min_pow", &min_pow.to_string()), ("usd", &usd.to_string())],
                    )
                } else {
                    tf("{min_pow}-bit identity PoW", &[("min_pow", &min_pow.to_string())])
                };
                rsx! {
                    if is_unavailable {
                        div { class: "px-3 sm:px-4 py-2 bg-red-500/10 border-b border-red-500/30 flex items-center justify-between gap-2 flex-wrap text-xs sm:text-sm",
                            div { class: "flex items-center gap-2 min-w-0 flex-wrap",
                                span { class: "px-2 py-0.5 rounded-full bg-red-500/20 text-red-300 text-[11px] font-semibold",
                                    {t("Unavailable")}
                                }
                                span { class: "text-red-200/90 text-xs",
                                    {t("This forum could not be reached on Freenet.")}
                                }
                            }
                            div { class: "flex items-center gap-2 flex-shrink-0",
                                button {
                                    r#type: "button",
                                    class: "px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs font-medium transition-colors",
                                    onclick: move |_| crate::util::spectator::retry_spectator_board(owner_vk),
                                    {t("Retry")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-medium transition-colors",
                                    onclick: move |_| crate::util::spectator::remove_and_hide_unavailable_preview(owner_vk),
                                    {t("Remove & hide from Explore")}
                                }
                            }
                        }
                    } else if awaiting_sync {
                        div { class: "px-3 sm:px-4 py-2 bg-panel border-b border-accent/30 flex items-center gap-2 text-xs sm:text-sm",
                            span { class: "animate-spin w-3.5 h-3.5 border-2 border-accent border-t-transparent rounded-full flex-shrink-0" }
                            span { class: "text-text-muted text-xs",
                                {t("Loading forum from Freenet…")}
                            }
                        }
                    } else {
                        div { class: "px-3 sm:px-4 py-2 bg-panel border-b border-accent/30 flex items-center justify-between gap-2 flex-wrap text-xs sm:text-sm",
                            div { class: "flex items-center gap-2 min-w-0 flex-wrap",
                                span { class: "px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-semibold",
                                    {t("Read-only preview")}
                                }
                                if open_join {
                                    span { class: "text-text-muted text-xs",
                                        {tf("Join this forum to post ({req_summary}).", &[("req_summary", &req_summary)])}
                                    }
                                } else {
                                    span { class: "text-text-muted text-xs",
                                        {t("An invite link from the owner or a member is required to join and post.")}
                                    }
                                }
                            }
                            if open_join {
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors flex-shrink-0",
                                    onclick: move |_| {
                                        crate::components::open_join_modal::open(owner_vk);
                                    },
                                    {t("Join Forum")}
                                }
                            }
                        }
                    }
                }
            }
        }

        // Participation status banner (visible on both desktop and mobile)
        {
            let banner = match can_participate {
                Ok(()) => suspended_until.map(|until| {
                    tf(
                        "You are suspended until {until} and cannot post.",
                        &[("until", &crate::util::format_utc_as_local_time(until))],
                    )
                }),
                Err(SendMessageError::UserNotMember) => None,
                Err(SendMessageError::UserSuspended) => {
                    Some(t("You are suspended and cannot post."))
                }
                Err(SendMessageError::UserBanned) => {
                    Some(t("You have been banned from this forum."))
                }
            };
            banner.map(|msg| rsx! {
                div { class: "px-3 sm:px-4 py-1.5 bg-error-bg border-b border-red-500/30 text-icon-danger text-xs sm:text-sm",
                    "{msg}"
                }
            })
        }

        if board_active && !QUOTE_COLLECTION.read().is_empty() {
            {
                let count = QUOTE_COLLECTION.read().len();
                let in_topic =
                    active_hash.contains("/topic/") || active_hash.contains("/post/");
                let quote_cta = if in_topic {
                    t("Quote in reply")
                } else {
                    t("Quote in new topic")
                };
                rsx! {
                    div { class: "fixed bottom-14 right-3 z-40 flex items-center gap-3 bg-panel border border-border shadow-xl rounded-xl px-4 py-3",
                        span { class: "inline-flex items-center gap-1.5 text-sm text-text",
                            Ld { icon: LdQuote, size: 15, class: "text-accent" }
                            span { {tf("{count} quoted", &[("count", &count.to_string())])} }
                        }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 bg-accent hover:bg-accent-hover text-white text-xs font-medium rounded-lg transition-colors",
                            onclick: move |_| {
                                *COMPOSE_REQUEST.write() += 1;
                            },
                            "{quote_cta}"
                        }
                        button {
                            r#type: "button",
                            class: "px-2 py-1.5 text-text-muted hover:text-text text-xs transition-colors",
                            onclick: move |_| {
                                QUOTE_COLLECTION.write().clear();
                            },
                            {t("Clear")}
                        }
                    }
                }
            }
        }
    }
}
