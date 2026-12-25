//! Top bar component showing user profile, admin controls, and post input.

use crate::board_data::SendMessageError;
use crate::components::app::{
    directory_contract::DIRECTORY_STATE, toggle_starred_forum, BoardSwitcherLayout, BOARDS,
    BOARD_SWITCHER_LAYOUT, COMPOSE_REQUEST, CURRENT_BOARD, CURRENT_HASH, EXPLORE_INFO_MODAL,
    QUOTE_COLLECTION, STARRED_FORUMS,
};
use crate::components::board_list::{active_ib_header_title, ForumsImageboardsToggle};
use crate::components::board_sync_chip::BoardSyncChip;
use crate::components::device_drawer::{open as open_device, DeviceTab};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::avatar::member_avatar_url;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdBell, LdCrown, LdHome, LdInfo, LdKeyRound, LdMessageSquare, LdMessagesSquare, LdQuote,
    LdSearch, LdSlidersHorizontal, LdStar, LdUsers,
};
use fora_core::board_state::member::MemberId;

/// Top bar component displaying the current user's profile and navigation controls.
#[component]
pub fn TopBar() -> Element {
    // Housekeeping for bans: the owner lifts expired bans, and a member who is
    // no longer banned puts its stored membership back. Both are idempotent.
    // Guard with a process-wide AtomicBool so remounting TopBar across routes
    // never spawns duplicate immortal background loops.
    use_effect(move || {
        use std::sync::atomic::{AtomicBool, Ordering};
        static HOUSEKEEPING_STARTED: AtomicBool = AtomicBool::new(false);
        if HOUSEKEEPING_STARTED.swap(true, Ordering::SeqCst) {
            return;
        }
        // Dioxus `spawn` has been unreliable for long-running loops in this
        // wasm app; use the browser task scheduler instead.
        wasm_bindgen_futures::spawn_local(async move {
            let mut sub_tick: u64 = 0;
            loop {
                if sub_tick.is_multiple_of(6) {
                    crate::components::members::member_info_modal::ban_button::auto_lift_expired_bans();
                    crate::util::membership::restore_self_membership();
                    crate::util::pq::housekeeping();
                    crate::components::app::flush_pending_sync();
                    crate::util::spectator::fetch_pending_spectator_boards().await;
                }
                crate::components::app::SYNC_TICK.with_mut(|tick| *tick += 1);
                sub_tick = sub_tick.wrapping_add(1);
                futures_timer::Delay::new(std::time::Duration::from_secs(10)).await;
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

    // Unread notifications for the bell badge (live message & topic counts).
    let unread_notifications = use_memo(move || {
        current_board_data
            .read()
            .as_ref()
            .map(crate::util::notifications::count_unread_live)
            .unwrap_or_default()
    });

    let active_hash = CURRENT_HASH.read().trim_start_matches('#').to_string();
    let on_explore =
        active_hash.is_empty() || active_hash == "/" || active_hash.starts_with("/explore");
    let on_imageboards = active_hash == "/ib" || active_hash.starts_with("/ib/");
    let on_media = active_hash == "/media" || active_hash.starts_with("/media/");
    let sidebar_mode_on_desktop =
        *BOARD_SWITCHER_LAYOUT.read() == BoardSwitcherLayout::Sidebar;

    // Outside a forum (Home, /explore, /ib*, or /media):
    // - In standard TopBar layout, `BoardList` already renders the full header
    //   (Forums | Imageboards | Media on left, switcher in center, "This device" on right),
    //   so hide this secondary bar (and never leak spectator/forum controls onto
    //   Explore, Imageboards, or Media).
    // - In desktop Sidebar layout (`BoardList` is hidden on desktop), render one
    //   unified header bar: [Forums | Imageboards | Media] | [Title] | [This device ›].
    let current_board_opt = if on_explore || on_imageboards || on_media {
        None
    } else {
        current_board_data.read().clone()
    };
    let Some(board_data) = current_board_opt else {
        if !sidebar_mode_on_desktop {
            return rsx! {};
        }
        let ib_title = if on_imageboards {
            active_ib_header_title(&active_hash)
        } else {
            String::new()
        };
        let total_listed = if on_explore {
            DIRECTORY_STATE.read().entries.len()
        } else {
            0
        };
        return rsx! {
            div { class: "hidden md:block border-b border-border bg-panel",
                div { class: "w-full px-3 sm:px-5 lg:px-6 grid grid-cols-[1fr_auto_1fr] items-center gap-2 py-1.5 min-w-0",
                    ForumsImageboardsToggle { on_explore, on_imageboards, on_media }
                    div { class: "flex items-center justify-center gap-2 min-w-0 justify-self-center",
                        if on_explore {
                            span { class: "text-base lg:text-lg font-semibold text-text truncate",
                                {t("Explore Public Forums")}
                            }
                            button {
                                r#type: "button",
                                class: "p-1 rounded-md text-accent hover:bg-surface transition-colors inline-flex items-center justify-center flex-shrink-0",
                                title: t("How Explore works"),
                                aria_label: t("How Explore works"),
                                onclick: move |_| *EXPLORE_INFO_MODAL.write() = true,
                                Ld { icon: LdInfo, size: 16, class: "text-accent" }
                            }
                            if total_listed > 0 {
                                span { class: "inline-flex px-2 py-0.5 rounded-full bg-surface border border-border text-xs text-text-muted",
                                    "{total_listed}"
                                }
                            }
                        } else if on_imageboards {
                            span { class: "text-base lg:text-lg font-semibold text-text truncate",
                                "{ib_title}"
                            }
                        } else if on_media {
                            span { class: "text-base lg:text-lg font-semibold text-text truncate",
                                {t("Media")}
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "justify-self-end inline-flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
                        title: t("Identities and backup"),
                        aria_label: t("Open identities"),
                        onclick: move |_| open_device(DeviceTab::Identities),
                        Ld { icon: LdKeyRound, size: 15, class: "text-accent" }
                        span { {t("This device")} }
                        span { class: "text-text-muted text-sm", "›" }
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

    let self_avatar = member_avatar_url(&board_data, self_member_id);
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
            "inline-flex items-center justify-center p-2 bg-accent hover:bg-accent/80 text-white rounded-lg transition-colors"
        } else {
            "inline-flex items-center justify-center p-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors"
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
        // In standard TopBar layout, `BoardList` already renders the unified
        // single desktop bar (user avatar left, forum switcher center, icon-only
        // nav tabs right). Keep this bar only in desktop Sidebar layout where
        // `BoardList` is hidden on desktop.
        if sidebar_mode_on_desktop {
        div { class: "hidden md:block border-b border-border bg-bg/80",
            div { class: "w-full px-3 sm:px-5 lg:px-6 flex items-center justify-between gap-2",
                // Left side: Forums | Imageboards | Media switcher + profile trigger
                div { class: "flex items-center gap-2 min-w-0",
                    ForumsImageboardsToggle {
                        on_explore: false,
                        on_imageboards: false,
                        on_media: false,
                        desktop_label_class: "hidden lg:inline",
                    }
                    div { class: "h-5 w-px bg-border/80 flex-shrink-0" }
                    // Profile header. Clicking it opens the identities drawer, the
                    // place where profiles are switched and managed.
                    button {
                        r#type: "button",
                        class: "flex items-center gap-2 px-2 py-1.5 rounded-lg cursor-pointer hover:bg-surface/50 transition-colors text-left min-w-0",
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
                }

                // Right side: desktop sync chip and icon-only navigation buttons
                div { class: "flex items-center gap-2 py-1 flex-shrink-0",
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
                            Ld { icon: LdHome, size: 16, class: tab_icon_class(board_active) }
                        }
                        // Direct messages (hidden in read-only spectator mode)
                        if !board_data.spectator {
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
                        if let Some(chat_href) = board_data
                            .board_chat_url()
                            .and_then(|url| crate::util::links::resolve_board_link_href(&url))
                        {
                            a {
                                href: "{chat_href}",
                                target: "_blank",
                                rel: "noopener noreferrer",
                                title: t("Official Chat"),
                                aria_label: t("Official Chat"),
                                class: format!("{} border border-border hover:border-border-hover", tab_class(false)),
                                Ld { icon: LdMessagesSquare, size: 16, class: tab_icon_class(false) }
                            }
                        }
                        // Notifications button
                        button {
                            r#type: "button",
                            title: {
                                let counts = unread_notifications();
                                if counts.messages > 0 {
                                    format!(
                                        "{} · {}",
                                        t("Notifications"),
                                        crate::util::notifications::format_unread_summary(counts)
                                    )
                                } else {
                                    t("Notifications")
                                }
                            },
                            aria_label: t("Notifications"),
                            class: tab_class(notifications_active),
                            onclick: move |ev: MouseEvent| {
                                ev.prevent_default();
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash(&nav_notifications);
                                }
                            },
                            span { class: "relative inline-flex items-center",
                                Ld { icon: LdBell, size: 16, class: tab_icon_class(notifications_active) }
                                if unread_notifications().messages > 0 {
                                    span {
                                        class: "absolute -top-2 -right-2 min-w-4 h-4 px-1 rounded-full bg-accent text-white text-[10px] leading-4 text-center font-semibold",
                                        "{unread_notifications().messages}"
                                    }
                                }
                            }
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
                            Ld { icon: LdSearch, size: 16, class: tab_icon_class(search_active) }
                        }
                        // Unified Feed button (across all joined non-muted forums)
                        button {
                            r#type: "button",
                            title: t("Unified Feed"),
                            aria_label: t("Feed"),
                            class: "inline-flex items-center justify-center p-1.5 rounded-lg text-text-muted hover:text-text hover:bg-surface-hover transition-colors",
                            onclick: move |ev: MouseEvent| {
                                ev.prevent_default();
                                if let Some(win) = web_sys::window() {
                                    let _ = win.location().set_hash("/feed");
                                }
                            },
                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdRss, size: 16 }
                        }
                        // Bookmarks button (device-local private bookmarks)
                        {
                            let bm_count = crate::components::bookmarks_modal::BOOKMARKS.read().len();
                            rsx! {
                                button {
                                    r#type: "button",
                                    title: t("Bookmarks"),
                                    aria_label: t("Bookmarks"),
                                    class: "relative inline-flex items-center justify-center p-1.5 rounded-lg text-text-muted hover:text-text hover:bg-surface-hover transition-colors",
                                    onclick: move |ev: MouseEvent| {
                                        ev.prevent_default();
                                        crate::components::bookmarks_modal::open_bookmarks();
                                    },
                                    Ld { icon: dioxus_free_icons::icons::ld_icons::LdBookmark, size: 16 }
                                    if bm_count > 0 {
                                        span { class: "absolute -top-0.5 -right-0.5 min-w-[14px] h-[14px] px-0.5 rounded-full bg-accent text-white text-[9px] font-bold flex items-center justify-center leading-none",
                                            "{bm_count}"
                                        }
                                    }
                                }
                            }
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
                            Ld { icon: LdUsers, size: 16, class: tab_icon_class(members_active) }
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
                                Ld { icon: LdSlidersHorizontal, size: 16, class: tab_icon_class(admin_active) }
                            }
                        }
                    }
                }
            }
        }
        }

        // Spectator read-only preview banner + Join Board CTA (only shown once
        // the forum configuration has actually synced; loading/unavailable
        // states are rendered cleanly inside the main view without duplicating).
        if board_data.spectator && !board_data.is_awaiting_initial_sync() {
            {
                let owner_vk = board_data.owner_vk;
                let cfg = &board_data.board_state.configuration.configuration;
                let is_public =
                    cfg.privacy_mode == fora_core::board_state::privacy::PrivacyMode::Public;
                let open_join = is_public && cfg.open_join_enabled;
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
                        "free {min_pow}-bit anti-spam PoW or GhostKey ≥ ${usd}",
                        &[("min_pow", &min_pow.to_string()), ("usd", &usd.to_string())],
                    )
                } else {
                    tf("free {min_pow}-bit anti-spam PoW", &[("min_pow", &min_pow.to_string())])
                };
                let join_note = tf(
                    "Join this forum to post ({req_summary}).",
                    &[("req_summary", &req_summary)],
                );
                let owner_b58 = bs58::encode(owner_vk.as_bytes()).into_string();
                let is_starred = STARRED_FORUMS.read().contains_key(&owner_b58);
                let preview_board_name = board_data.display_name();
                rsx! {
                    if open_join {
                        div { class: "px-3 sm:px-4 py-2 bg-panel border-b border-accent/30 flex items-center gap-2 flex-nowrap overflow-x-auto text-xs sm:text-sm",
                            span { class: "px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-semibold whitespace-nowrap flex-shrink-0",
                                {t("Read-only preview")}
                            }
                            button {
                                r#type: "button",
                                class: "px-2.5 sm:px-3 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-[11px] sm:text-xs font-medium transition-colors whitespace-nowrap flex-shrink-0",
                                onclick: move |_| {
                                    crate::components::open_join_modal::open(owner_vk);
                                },
                                {t("Join Forum")}
                            }
                            button {
                                r#type: "button",
                                class: if is_starred {
                                    "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/45 text-amber-400 text-[11px] sm:text-xs font-medium transition-colors whitespace-nowrap flex-shrink-0 cursor-pointer"
                                } else {
                                    "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-amber-400 text-[11px] sm:text-xs font-medium transition-colors whitespace-nowrap flex-shrink-0 cursor-pointer"
                                },
                                title: if is_starred { t("Remove from saved forums") } else { t("Save forum to favorites") },
                                aria_label: if is_starred { t("Remove from saved forums") } else { t("Save forum to favorites") },
                                onclick: {
                                    let b58 = owner_b58.clone();
                                    let bname = preview_board_name.clone();
                                    move |_| {
                                        let saved = toggle_starred_forum(b58.clone(), bname.clone());
                                        crate::components::app::toasts::show(if saved {
                                            t("Forum saved to favorites.")
                                        } else {
                                            t("Forum removed from favorites.")
                                        });
                                    }
                                },
                                Ld { icon: LdStar, size: 12 }
                                span { {if is_starred { t("Saved") } else { t("Save") }} }
                            }
                            button {
                                r#type: "button",
                                class: "text-[11px] sm:text-xs text-accent hover:underline whitespace-nowrap flex-shrink-0",
                                onclick: move |_| {
                                    crate::components::identity_guide_modal::open_with_context(
                                        join_note.clone(),
                                    );
                                },
                                {t("How it works?")}
                            }
                        }
                    } else {
                        div { class: "px-3 sm:px-4 py-2 bg-panel border-b border-accent/30 flex items-center gap-2 flex-wrap text-xs sm:text-sm",
                            span { class: "px-2 py-0.5 rounded-full bg-accent/15 text-accent text-[11px] font-semibold whitespace-nowrap flex-shrink-0",
                                {t("Read-only preview")}
                            }
                            button {
                                r#type: "button",
                                class: if is_starred {
                                    "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/45 text-amber-400 text-[11px] sm:text-xs font-medium transition-colors whitespace-nowrap flex-shrink-0 cursor-pointer"
                                } else {
                                    "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-amber-400 text-[11px] sm:text-xs font-medium transition-colors whitespace-nowrap flex-shrink-0 cursor-pointer"
                                },
                                title: if is_starred { t("Remove from saved forums") } else { t("Save forum to favorites") },
                                aria_label: if is_starred { t("Remove from saved forums") } else { t("Save forum to favorites") },
                                onclick: {
                                    let b58 = owner_b58.clone();
                                    let bname = preview_board_name.clone();
                                    move |_| {
                                        let saved = toggle_starred_forum(b58.clone(), bname.clone());
                                        crate::components::app::toasts::show(if saved {
                                            t("Forum saved to favorites.")
                                        } else {
                                            t("Forum removed from favorites.")
                                        });
                                    }
                                },
                                Ld { icon: LdStar, size: 12 }
                                span { {if is_starred { t("Saved") } else { t("Save") }} }
                            }
                            span { class: "text-text-muted text-xs",
                                {t("An invite link from the owner or a member is required to join and post.")}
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
                Err(SendMessageError::NotMember) => None,
                Err(SendMessageError::Suspended) => {
                    Some(t("You are suspended and cannot post."))
                }
                Err(SendMessageError::Banned) => {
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
