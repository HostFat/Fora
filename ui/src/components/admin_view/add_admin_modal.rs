use crate::board_data::BoardData;
use crate::components::app::{mark_needs_sync, BOARDS, CURRENT_BOARD};
use crate::i18n::{t, tf};
use crate::util::get_current_system_time;
use dioxus::logger::tracing::{error, info};
use dioxus::prelude::*;
use freenet_scaffold::ComposableState;
use fora_core::board_state::admin::{Admin, AdminsDelta, AuthorizedAdmin};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};

#[component]
pub fn AddAdminModal(on_close: EventHandler<()>) -> Element {
    use_effect(move || {
        if let Some(owner) = CURRENT_BOARD.read().owner_key {
            crate::util::safe_spawn_local(async move {
                crate::components::app::member_contract::load_all_member_shards(owner).await;
                crate::components::app::profile_contract::load_all_profile_shards(owner).await;
            });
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

    let mut selected_member = use_signal(|| None::<MemberId>);
    let mut can_edit_news = use_signal(|| false);

    // Get list of members who can be made admin (not already admin, not owner)
    let available_members = use_memo(move || {
        current_board_data
            .read()
            .as_ref()
            .map_or(vec![], |board_data| {
                let owner_id = board_data.current_owner_id();
                let admin_ids: std::collections::HashSet<_> = board_data
                    .board_state
                    .admin
                    .admins
                    .iter()
                    .map(|a| a.admin.member_id)
                    .collect();

                board_data
                    .board_state
                    .members
                    .members
                    .iter()
                    .filter(|m| {
                        let member_id = m.member.id();
                        member_id != owner_id && !admin_ids.contains(&member_id)
                    })
                    .map(|m| m.member.id())
                    .collect::<Vec<_>>()
            })
    });

    // Helper to get nickname for a member (decrypting private boards and reading profile shards)
    let get_nickname = move |member_id: MemberId| -> String {
        current_board_data
            .read()
            .as_ref()
            .and_then(|board_data| board_data.display_nickname(member_id))
            .unwrap_or_else(|| format!("{}", member_id))
    };

    let add_admin = move |_| {
        let Some(member_id) = *selected_member.read() else {
            return;
        };

        let Some(board_data) = current_board_data.read().as_ref().cloned() else {
            return;
        };

        let current_board = board_data.owner_vk;
        let owner_sk = board_data.owner_key().clone();
        let board_state_clone = board_data.board_state.clone();

        let admin = Admin {
            member_id,
            // A generation higher than any previous grant or revocation, so a
            // re-added member gets their rights back.
            generation: board_data.board_state.admin.next_generation(&member_id),
            signed_at: get_current_system_time(),
            appointed_at: None,
            can_edit_news: *can_edit_news.read(),
        };

        // Close modal and reset selection
        on_close.call(());
        selected_member.set(None);
        can_edit_news.set(false);

        // The owner key is in memory: sign locally. The delegate may hold the
        // profile key on a board with a separate owner, and its signature
        // would not verify against the owner key.
        let authorized_admin = AuthorizedAdmin::new(admin, &owner_sk);
        let materialized = crate::components::app::member_contract::records_for_parent_board(
            current_board,
            &board_state_clone,
            member_id,
        );
        let delta = ChatBoardStateV1Delta {
            admin: Some(AdminsDelta::new(vec![authorized_admin])),
            members: if materialized.is_empty() {
                None
            } else {
                Some(fora_core::board_state::member::MembersDelta::new(
                    materialized,
                ))
            },
            ..Default::default()
        };

        BOARDS.with_mut(|boards| {
            if let Some(board_data_mut) = boards.map.get_mut(&current_board) {
                if let Err(e) = board_data_mut.board_state.apply_delta(
                    &board_state_clone,
                    &ChatBoardParametersV1 {
                        owner: current_board,
                    },
                    &Some(delta),
                ) {
                    error!("Failed to apply admin delta: {:?}", e);
                    crate::components::app::toasts::show_error(tf(
                        "Could not add the admin: {error}",
                        &[("error", &e.to_string())],
                    ));
                } else {
                    info!("Successfully added admin {:?}", member_id);
                    crate::components::app::toasts::show(t("Admin added. Syncing with the network…"));
                    mark_needs_sync(current_board);
                }
            }
        });
    };

    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    on_close.call(());
                }
            },
            // Overlay
            div {
                class: "absolute inset-0 bg-black/50",
                onclick: move |_| on_close.call(())
            }
            // Modal content
            div {
                class: "relative z-10 w-full max-w-md mx-4 bg-panel rounded-xl shadow-xl border border-border",
                div {
                    class: "p-6",
                    h1 { class: "text-xl font-semibold text-text mb-4", {t("Add Admin")} }

                    // Warning banner
                    div { class: "bg-amber-500/20 border border-amber-500/50 rounded-lg p-4 mb-4",
                        div { class: "flex items-start gap-3",
                            span { class: "inline-flex items-center flex-shrink-0 mt-0.5",
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdTriangleAlert,
                                    size: 20,
                                    class: "text-icon-warn",
                                }
                            }
                            div {
                                p { class: "text-icon-warn font-semibold", {t("Admins get forum-wide powers")} }
                                p { class: "text-text-muted text-sm mt-1",
                                    {t("Admins can create and edit categories, moderate posts and manage bans. The owner can remove an admin at any time (and re-add them later if needed).")}
                                }
                            }
                        }
                    }

                    if available_members.read().is_empty() {
                        p { class: "text-text-muted mb-4",
                            {t("No members available to add as admin. All members are either already admins or the owner.")}
                        }
                    } else {
                        // Member selection dropdown
                        div { class: "mb-4",
                            label {
                                r#for: "add-admin-member-select",
                                class: "block text-sm text-text-muted mb-2",
                                {t("Select Member")}
                            }
                            select {
                                id: "add-admin-member-select",
                                name: "member_id",
                                class: "w-full bg-surface border border-border rounded-lg px-3 py-2 text-text focus:outline-none focus:ring-2 focus:ring-accent",
                                onchange: move |evt| {
                                    // `MemberId`'s Display and FromStr use
                                    // different encodings; match the printed id.
                                    let value = evt.value();
                                    let found = available_members
                                        .read()
                                        .iter()
                                        .copied()
                                        .find(|member_id| member_id.to_string() == value);
                                    selected_member.set(found);
                                },
                                option { key: "__none__", value: "", {t("-- Select a member --")} }
                                for member_id in available_members.read().iter() {
                                    option {
                                        key: "{member_id}",
                                        value: "{member_id}",
                                        "{get_nickname(*member_id)} ({member_id})"
                                    }
                                }
                            }
                        }
                        label {
                            r#for: "add-admin-can-edit-news",
                            class: "flex items-center gap-2.5 mb-4 cursor-pointer text-sm text-text",
                            input {
                                id: "add-admin-can-edit-news",
                                name: "can_edit_news",
                                r#type: "checkbox",
                                class: "w-4 h-4 rounded border-border accent-accent",
                                checked: *can_edit_news.read(),
                                onchange: move |evt| can_edit_news.set(evt.checked()),
                            }
                            span { {t("Allow editing the forum news banner")} }
                        }
                    }

                    // Action buttons (always shown)
                    div { class: "flex gap-3 justify-end",
                        button {
                            class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors",
                            onclick: move |_| on_close.call(()),
                            {t("Cancel")}
                        }
                        if !available_members.read().is_empty() {
                            button {
                                class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed",
                                disabled: selected_member.read().is_none(),
                                onclick: add_admin,
                                {t("Add as Admin")}
                            }
                        }
                    }
                }
                // Close button
                button {
                    r#type: "button",
                    title: t("Close"),
                    aria_label: t("Close"),
                    class: "absolute top-3 right-3 p-1 text-text-muted hover:text-text transition-colors",
                    onclick: move |_| on_close.call(()),
                    crate::components::icons::Ld {
                        icon: dioxus_free_icons::icons::ld_icons::LdX,
                        size: 16,
                    }
                }
            }
        }
    }
}
