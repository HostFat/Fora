//! Admin management view for viewing and adding admins.

mod add_admin_modal;
mod ownership_view;

use add_admin_modal::AddAdminModal;
pub(crate) use ownership_view::OwnershipView;

use crate::board_data::BoardData;
use crate::components::access_section::{InviteLinksSection, RolesSection};
use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::components::board_list::edit_board_modal::BoardSettingsContent;
use crate::components::moderation_view::ModerationView;
use crate::i18n::{t, tf};
use crate::util::format_short_member_id;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;

#[component]
pub fn AdminView(tab: ReadSignal<String>) -> Element {
    /// Tabs live in the URL so a refresh lands on the same one.
    fn navigate_admin_tab(board_id: &str, tab: &str) {
        let path = match tab {
            "bans" => format!("/forum/{board_id}/admin/banned"),
            "roles" => format!("/forum/{board_id}/admin/roles"),
            "links" => format!("/forum/{board_id}/admin/links"),
            "ownership" => format!("/forum/{board_id}/admin/ownership"),
            "settings" => format!("/forum/{board_id}/admin/settings"),
            "moderation" => format!("/forum/{board_id}/admin/moderation"),
            "structure" => format!("/forum/{board_id}/admin/structure"),
            "audit" => format!("/forum/{board_id}/admin/audit"),
            _ => format!("/forum/{board_id}/admin"),
        };
        if let Some(win) = web_sys::window() {
            let _ = win.location().set_hash(&path);
        }
    }
    use_effect(move || {
        let current_tab = tab.read();
        // Only tabs that enumerate/search the full member directory need a
        // full shard scan. Moderation loads targeted shards for reporters/bans,
        // and OwnershipView triggers its own shard load on mount.
        if matches!(current_tab.as_str(), "admins" | "roles") {
            if let Some(owner) = CURRENT_BOARD.read().owner_key {
                crate::util::safe_spawn_local(async move {
                    crate::components::app::member_contract::load_all_member_shards(owner).await;
                    crate::components::app::profile_contract::load_all_profile_shards(owner).await;
                });
            }
        }
    });

    let current_board_data: Memo<Option<BoardData>> = use_memo(move || {
        CURRENT_BOARD
            .read()
            .owner_key
            .as_ref()
            .and_then(|key| {
                BOARDS
                    .read()
                    .map
                    .get(key)
                    .cloned()
                    .map(|board| board.with_merged_topics())
            })
    });

    let tab_val = tab.read().clone();
    let active = if tab_val.is_empty() {
        "moderation".to_string()
    } else {
        tab_val
    };
    let board_id_for_tabs = CURRENT_BOARD
        .read()
        .owner_key
        .map(|key| bs58::encode(key.as_bytes()).into_string())
        .unwrap_or_default();

    let mut show_add_admin_modal = use_signal(|| false);
    let mut admin_error = use_signal(|| None::<String>);

    // Check if current user is the owner (respecting view-as-member toggle)
    let is_owner = use_memo(move || {
        !crate::components::app::view_as_member()
            && current_board_data
                .read()
                .as_ref()
                .is_some_and(|board_data| {
                    !board_data.spectator && board_data.is_active_owner()
                })
    });

    let is_admin = use_memo(move || {
        !crate::components::app::view_as_member()
            && current_board_data
                .read()
                .as_ref()
                .map(|board_data| !board_data.spectator && board_data.is_active_admin())
                .unwrap_or(false)
    });
    let can_edit_news = use_memo(move || {
        !crate::components::app::view_as_member()
            && current_board_data
                .read()
                .as_ref()
                .is_some_and(|board_data| board_data.can_edit_news())
    });
    let show_all = move || *is_owner.read() || *is_admin.read();

    // Get list of current admins
    let admins = use_memo(move || {
        current_board_data
            .read()
            .as_ref()
            .map(|board_data| {
                // The current owner has every power implicitly; never show a
                // redundant admin row for it.
                let owner = board_data.current_owner_id();
                board_data
                    .board_state
                    .admin
                    .admins
                    .iter()
                    .filter(|admin| admin.admin.id() != owner)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    });

    // Helper to get nickname for a member
    let get_nickname = move |member_id: MemberId| -> String {
        current_board_data
            .read()
            .as_ref()
            .and_then(|board_data| board_data.display_nickname(member_id))
            .unwrap_or_else(|| format_short_member_id(&member_id.to_string()))
    };

    // If no board selected, show message
    if current_board_data.read().is_none() {
        return rsx! {
            div { class: "flex-1 flex items-center justify-center p-4",
                p { class: "text-text-muted", {t("Select a forum to manage")} }
            }
        };
    }

    if !show_all() {
        return rsx! {
            div { class: "flex-1 flex items-center justify-center p-4",
                p { class: "text-text-muted", {t("Only the forum owner and admins can open this page.")} }
            }
        };
    }

    let tab_board_moderation = board_id_for_tabs.clone();
    let tab_board_roles = board_id_for_tabs.clone();
    let tab_board_links = board_id_for_tabs.clone();
    let tab_board_settings = board_id_for_tabs.clone();
    let back_board_id = board_id_for_tabs.clone();
    let is_mod_tab = matches!(active.as_str(), "moderation" | "bans" | "audit" | "structure");
    let is_roles_tab = matches!(active.as_str(), "roles" | "admins");
    let is_settings_tab = active == "settings";
    let current_owner_vk = CURRENT_BOARD.read().owner_key;
    let width_class = crate::components::app::READING_WIDTH.read().container_class();
    rsx! {
        div { class: "flex-1 flex flex-col overflow-y-auto",
        div { class: "{width_class} flex-1 flex flex-col py-3 sm:py-6",
            // Header with Back to Board button
            div { class: "flex items-center gap-2.5 mb-3 sm:mb-4",
                button {
                    r#type: "button",
                    class: "md:hidden inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-accent text-xs sm:text-sm font-medium transition-colors",
                    title: t("Back to forum"),
                    aria_label: t("Back to forum"),
                    onclick: move |_| {
                        let target = format!("/forum/{back_board_id}");
                        if let Some(window) = web_sys::window() {
                            let _ = window.location().set_hash(&target);
                        }
                    },
                    crate::components::icons::BackHomeIcons { size: 14 }
                    span { {t("Forum")} }
                }
                h1 { class: "text-xl sm:text-2xl font-bold text-text inline-flex items-center gap-2",
                    crate::components::icons::Ld {
                        icon: dioxus_free_icons::icons::ld_icons::LdSettings,
                        size: 20,
                        class: "text-accent",
                    }
                    span { {t("Manage")} }
                }
            }

            // Streamlined 4-tab bar: Moderation | Roles & Admins | Invite links | Board Settings
            div { class: "flex flex-wrap items-center gap-1.5 mb-5 sm:mb-6",
                div { class: "flex flex-wrap gap-1 bg-surface rounded-lg p-1 w-full sm:w-fit",
                    button {
                        r#type: "button",
                        class: if is_mod_tab {
                            "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm bg-accent text-white font-medium"
                        } else {
                            "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm text-text-muted hover:text-text"
                        },
                        onclick: move |_| navigate_admin_tab(&tab_board_moderation, "moderation"),
                        {t("Moderation")}
                    }
                    button {
                        r#type: "button",
                        class: if is_roles_tab {
                            "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm bg-accent text-white font-medium"
                        } else {
                            "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm text-text-muted hover:text-text"
                        },
                        onclick: move |_| navigate_admin_tab(&tab_board_roles, "roles"),
                        {t("Roles & Admins")}
                    }
                    button {
                        r#type: "button",
                        class: if active == "links" {
                            "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm bg-accent text-white font-medium"
                        } else {
                            "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm text-text-muted hover:text-text"
                        },
                        onclick: move |_| navigate_admin_tab(&tab_board_links, "links"),
                        {t("Invite links")}
                    }
                    if *is_owner.read() || *can_edit_news.read() {
                        button {
                            r#type: "button",
                            title: t("Forum Settings"),
                            aria_label: t("Forum Settings"),
                            class: if is_settings_tab {
                                "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm bg-accent text-white font-medium inline-flex items-center gap-1.5 justify-center transition-colors"
                            } else {
                                "px-3 sm:px-4 py-1.5 sm:py-2 rounded-md text-xs sm:text-sm text-text-muted hover:text-text inline-flex items-center gap-1.5 justify-center transition-colors"
                            },
                            onclick: move |_| navigate_admin_tab(&tab_board_settings, "settings"),
                            crate::components::icons::Ld {
                                icon: dioxus_free_icons::icons::ld_icons::LdSettings,
                                size: 15,
                            }
                            span { {t("Settings")} }
                        }
                    }
                }
            }

            if is_mod_tab {
                {
                    let initial = match active.as_str() {
                        "bans" => "bans",
                        "audit" => "audit",
                        _ => "queue",
                    };
                    rsx! {
                        for mod_key in [initial] {
                            div {
                                key: "{mod_key}",
                                class: "contents",
                                ModerationView { initial_tab: initial.to_string() }
                            }
                        }
                    }
                }
            } else if is_roles_tab {
                // Unified Roles & Admins tab
                div { class: "mb-6",
                    div { class: "flex items-center justify-between gap-3 mb-3 flex-wrap",
                        h2 { class: "text-lg font-semibold text-text", {t("Admins")} }
                        if *is_owner.read() {
                            button {
                                r#type: "button",
                                class: "px-3.5 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors flex items-center gap-1.5",
                                onclick: move |_| show_add_admin_modal.set(true),
                                span { "+" }
                                span { {t("Add Admin")} }
                            }
                        }
                    }

                    if let Some(err) = admin_error.read().as_ref() {
                        div { class: "bg-red-500/10 border border-red-500/30 rounded-lg p-3 mb-3 text-icon-danger text-sm",
                            "{err}"
                        }
                    }

                    if admins.read().is_empty() {
                        div { class: "bg-surface rounded-lg p-4 text-text-muted text-sm",
                            {t("No admins have been added yet. The forum owner has full admin privileges by default.")}
                        }
                    } else {
                        div { class: "space-y-2",
                            for admin in admins.read().iter() {
                                {
                                    let member_id = admin.admin.member_id;
                                    let can_news = admin.admin.can_edit_news;
                                    let nickname = get_nickname(member_id);
                                    let initial = nickname.chars().next().unwrap_or('?').to_string();
                                    let full_id = member_id.to_string();
                                    let short_id = format_short_member_id(&full_id);
                                    let is_owner_row = current_board_data.read().as_ref().is_some_and(|b| {
                                        let founding = MemberId::from(&b.owner_vk);
                                        let current = b.current_owner_id();
                                        let self_id = MemberId::from(&b.self_sk.verifying_key());
                                        member_id == founding
                                            || member_id == current
                                            || (b.is_active_owner() && member_id == self_id)
                                    });
                                    rsx! {
                                        div { class: "bg-surface rounded-lg p-3 flex flex-wrap items-center gap-3 min-w-0",
                                            div { class: "w-8 h-8 bg-accent/20 rounded-full flex items-center justify-center text-accent text-sm flex-shrink-0",
                                                "{initial}"
                                            }
                                            div { class: "flex-1 min-w-0",
                                                div { class: "flex items-center gap-1.5 min-w-0 flex-wrap",
                                                    p { class: "text-text font-medium truncate", "{nickname}" }
                                                    if is_owner_row {
                                                        span { class: "px-1.5 py-0.5 text-[10px] uppercase tracking-wide rounded bg-accent/15 text-accent flex-shrink-0",
                                                            {t("Owner")}
                                                        }
                                                    } else if can_news {
                                                        span {
                                                            class: "px-1.5 py-0.5 text-[10px] uppercase tracking-wide rounded bg-accent/15 text-accent flex-shrink-0",
                                                            title: t("Authorized to edit the forum news banner"),
                                                            {t("News")}
                                                        }
                                                    }
                                                }
                                                div { class: "flex items-center gap-1.5 mt-0.5",
                                                    span {
                                                        class: "text-text-muted text-xs font-mono",
                                                        title: "{full_id}",
                                                        "{short_id}"
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-1.5 py-0.5 text-[11px] rounded bg-panel hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                                                        title: t("Copy member ID"),
                                                        onclick: {
                                                            let copy_id = full_id.clone();
                                                            move |_| {
                                                                crate::util::copy_to_clipboard(&copy_id);
                                                                crate::components::app::toasts::show(t("Member ID copied."));
                                                            }
                                                        },
                                                        {t("Copy")}
                                                    }
                                                }
                                            }
                                            if *is_owner.read() && !is_owner_row {
                                                {
                                                    let target_name = nickname.clone();
                                                    let next_can_news = !can_news;
                                                    rsx! {
                                                        div { class: "flex items-center gap-1.5 flex-shrink-0",
                                                            button {
                                                                r#type: "button",
                                                                class: if can_news {
                                                                    "px-2.5 py-1.5 text-xs rounded-lg border border-accent/50 bg-accent/15 text-accent hover:bg-accent/25 transition-colors flex-shrink-0"
                                                                } else {
                                                                    "px-2.5 py-1.5 text-xs rounded-lg border border-border bg-panel text-text-muted hover:text-text hover:bg-surface-hover transition-colors flex-shrink-0"
                                                                },
                                                                title: t("Allow or revoke editing the forum news banner"),
                                                                onclick: move |_| {
                                                                    match crate::util::messaging::set_admin_can_edit_news(member_id, next_can_news) {
                                                                        Ok(()) => {
                                                                            if let Ok(mut err) = admin_error.try_write() {
                                                                                *err = None;
                                                                            }
                                                                            crate::components::app::toasts::show(
                                                                                if next_can_news {
                                                                                    t("Admin can now edit the news banner.")
                                                                                } else {
                                                                                    t("News banner edit permission removed.")
                                                                                },
                                                                            );
                                                                        }
                                                                        Err(e) => {
                                                                            crate::components::app::toasts::show_error(tf(
                                                                                "Could not update admin permission: {error}",
                                                                                &[("error", &e)],
                                                                            ));
                                                                            if let Ok(mut err) = admin_error.try_write() {
                                                                                *err = Some(e);
                                                                            }
                                                                        }
                                                                    }
                                                                },
                                                                {if can_news { t("Can edit news: On") } else { t("Can edit news: Off") }}
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "px-3 py-1.5 text-xs text-red-400 hover:bg-red-500/10 rounded-lg transition-colors flex-shrink-0",
                                                                onclick: move |_| {
                                                                    let target_name = target_name.clone();
                                                                    crate::components::confirm_modal::ask_confirm(
                                                                        t("Remove administrator?"),
                                                                        tf(
                                                                            "Remove {name} from forum administrators? They will lose admin privileges across this forum.",
                                                                            &[("name", &target_name)],
                                                                        ),
                                                                        t("Remove admin"),
                                                                        move || {
                                                                            match crate::util::messaging::revoke_admin(member_id) {
                                                                                Ok(()) => {
                                                                                    if let Ok(mut err) = admin_error.try_write() {
                                                                                        *err = None;
                                                                                    }
                                                                                    crate::components::app::toasts::show(
                                                                                        t("Admin removed. Syncing with the network…"),
                                                                                    );
                                                                                }
                                                                                Err(e) => {
                                                                                    crate::components::app::toasts::show_error(
                                                                                        tf("Could not remove the admin: {error}", &[("error", &e)]),
                                                                                    );
                                                                                    if let Ok(mut err) = admin_error.try_write() {
                                                                                        *err = Some(e);
                                                                                    }
                                                                                }
                                                                            }
                                                                        },
                                                                    );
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
                        }
                    }
                }
                RolesSection {}
            } else if is_settings_tab {
                if let Some(board_vk) = current_owner_vk {
                    {
                        let board_key_str = bs58::encode(board_vk.as_bytes()).into_string();
                        rsx! {
                            for bk in [board_key_str.clone()] {
                                div {
                                    key: "{bk}",
                                    class: "contents",
                                    BoardSettingsContent {
                                        board_vk,
                                        is_modal: false,
                                    }
                                }
                            }
                        }
                    }
                }
            } else if active == "ownership" {
                OwnershipView {}
            } else {
                InviteLinksSection {}
            }
        }
        crate::components::app::AppFooter {}
        }

        // Add Admin Modal
        if *show_add_admin_modal.read() {
            AddAdminModal {
                on_close: move |_| show_add_admin_modal.set(false)
            }
        }
    }
}
