use fora_core::sort::CompactSort;
pub mod ban_button;
mod invited_by_field;
mod nickname_field;

use crate::components::app::{BOARDS, CURRENT_BOARD, MEMBER_INFO_MODAL};
use crate::components::icons::Ld;
use crate::components::members::member_info_modal::ban_button::BanButton;
use crate::components::members::member_info_modal::invited_by_field::InvitedByField;
use crate::components::members::member_info_modal::nickname_field::NicknameField;
use crate::i18n::{t, tf};
use crate::util::ecies::unseal_bytes_with_secrets;
use crate::util::format_utc_as_local_time;
use crate::util::member_moderation as member_actions;
use crate::util::message_actions::ActionContext;
use dioxus::logger::tracing::*;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdAward, LdCrown, LdInfo, LdKeyRound, LdMessageSquare, LdUserCheck, LdX,
};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::reports::ReportReason;
use fora_core::board_state::ChatBoardParametersV1;

#[component]
pub fn MemberInfoModal() -> Element {
    // Memos — short-circuit while closed so this always-mounted modal never
    // subscribes to `BOARDS` or merges topic/profile shards on idle renders.
    let current_board_data_signal = use_memo(move || {
        MEMBER_INFO_MODAL.read().member?;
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

    // Memoized values
    let owner_key_signal = use_memo(move || CURRENT_BOARD.read().owner_key);
    let mut show_sponsor_panel = use_signal(|| false);
    let mut show_sponsor_info = use_signal(|| false);
    let mut sponsoring = use_signal(|| false);

    // This component is mounted unconditionally in app.rs, so anything returned
    // while the modal is closed becomes part of the page layout. Every other
    // modal returns an empty tree when idle; do the same here. All hooks above
    // have run, so the hook order stays stable.
    if MEMBER_INFO_MODAL.read().member.is_none() {
        return rsx! {};
    }

    // Event handlers
    let handle_close_modal = {
        move |_| {
            show_sponsor_panel.set(false);
            show_sponsor_info.set(false);
            MEMBER_INFO_MODAL.with_mut(|signal| {
                signal.member = None;
            });
        }
    };

    // Board state - create a longer-lived binding
    let current_board_data = current_board_data_signal.read();
    let board_state = match current_board_data.as_ref() {
        Some(state) => state,
        None => {
            // The modal is open but the board state is not in memory yet: show
            // the message inside a real dialog instead of dumping a bare div
            // into the page flow.
            return rsx! {
                div {
                    class: "fixed inset-0 z-50 flex items-center justify-center",
                    role: "dialog",
                    aria_modal: "true",
                    tabindex: "-1",
                    onkeydown: move |evt: KeyboardEvent| {
                        if evt.key() == Key::Escape {
                            evt.prevent_default();
                            MEMBER_INFO_MODAL.with_mut(|signal| signal.member = None);
                        }
                    },
                    div { class: "absolute inset-0 bg-black/50", onclick: handle_close_modal }
                    div { class: "relative bg-surface border border-border rounded-lg p-4 text-text-muted",
                        {t("Forum state not available")}
                    }
                }
            };
        }
    };

    // Extract member info and members list
    let member_info_list = &board_state.board_state.member_info.member_info;
    let members_list = &board_state.board_state.members.members;

    let modal_content = if let Some(member_id) = MEMBER_INFO_MODAL.read().member {
        // Find the AuthorizedMemberInfo for the given member_id
        let member_info = match member_info_list
            .iter()
            .find(|mi| mi.member_info.member_id == member_id)
        {
            Some(mi) => mi,
            None => {
                error!("Member info not found for member {member_id}");
                return rsx! {
                    div {
                        class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                        role: "dialog",
                        aria_modal: "true",
                        tabindex: "-1",
                        onkeydown: move |evt: KeyboardEvent| {
                            if evt.key() == Key::Escape {
                                evt.prevent_default();
                                MEMBER_INFO_MODAL.with_mut(|signal| signal.member = None);
                            }
                        },
                        div { class: "absolute inset-0 bg-black/50", onclick: handle_close_modal }
                        div { class: "relative z-10 w-full max-w-sm bg-panel border border-border rounded-xl shadow-xl p-5 space-y-3",
                            p { class: "text-sm text-icon-danger", {t("Member information is missing or unavailable.")} }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover text-xs text-text",
                                onclick: handle_close_modal,
                                {t("Close")}
                            }
                        }
                    }
                };
            }
        };

        // Try to find the AuthorizedMember for the given member_id
        let member = members_list.iter().find(|m| m.member.id() == member_id);

        // Determine if the member is the board owner (root key or designated split-owner profile)
        let is_owner = board_state.is_public_owner_member(member_id);

        // Determine if the member is an admin
        let is_admin = board_state
            .board_state
            .admin
            .admins
            .iter()
            .any(|a| a.admin.id() == member_id);

        // Only show error if member isn't found AND isn't the owner or an active admin
        if member.is_none() && !is_owner && !is_admin {
            error!("Member {member_id} not found in members list and is not owner");
            return rsx! {
                div {
                    class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                    role: "dialog",
                    aria_modal: "true",
                    tabindex: "-1",
                    onkeydown: move |evt: KeyboardEvent| {
                        if evt.key() == Key::Escape {
                            evt.prevent_default();
                            MEMBER_INFO_MODAL.with_mut(|signal| signal.member = None);
                        }
                    },
                    div { class: "absolute inset-0 bg-black/50", onclick: handle_close_modal }
                    div { class: "relative z-10 w-full max-w-sm bg-panel border border-border rounded-xl shadow-xl p-5 space-y-3",
                        p { class: "text-sm text-icon-danger", {t("Member not found in forum members list.")} }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover text-xs text-text",
                            onclick: handle_close_modal,
                            {t("Close")}
                        }
                    }
                }
            };
        }

        // Determine if the current user can ban this member. The owner and
        // admins can ban anyone, including token-joined members, whose
        // self-invite leaves no chain back to the viewer.
        let viewer_id = MemberId::from(&board_state.self_sk.verifying_key());
        let viewing_as_member = crate::components::app::view_as_member();
        let viewer_is_owner =
            !viewing_as_member && !board_state.spectator && board_state.is_active_owner();
        let viewer_is_admin =
            !viewing_as_member && !board_state.spectator && board_state.is_active_admin();
        let is_downstream = member
            .and_then(|m| {
                owner_key_signal.as_ref().map(|owner| {
                    let params = ChatBoardParametersV1 { owner: *owner };
                    let invite_chain = board_state.board_state.members.get_invite_chain(
                        m,
                        &board_state.board_state,
                        &params,
                    );
                    invite_chain
                        .is_ok_and(|chain| chain.iter().any(|entry| entry.member.id() == viewer_id))
                })
            })
            .unwrap_or(false);
        let viewer_can_ban =
            !board_state.spectator && (viewer_is_owner || viewer_is_admin || is_downstream);
        let target_is_open_join = member.is_some_and(|m| {
            m.member.invited_by == member_id
                && m.member.join_proof.is_none()
                && m.member.open_join.is_some()
        });
        let viewer_can_promote = !is_owner
            && member_id != viewer_id
            && target_is_open_join
            && crate::util::open_join::can_viewer_promote_open_join(
                board_state,
                viewing_as_member,
            );
        let viewer_is_sponsor_member = !(viewer_is_owner || viewer_is_admin);
        let viewer_can_assign_roles = !viewing_as_member
            && !board_state.spectator
            && (viewer_is_owner
                || crate::board_data::can_manage_access(&board_state.board_state, viewer_id));
        let viewer_can_see_invite_tree =
            viewer_is_owner || viewer_is_admin || viewer_can_assign_roles;
        let (how_joined, invited_by_target) =
            crate::util::invite_provenance_summary(board_state, member_id);
        let board_roles: Vec<_> = board_state
            .board_state
            .roles
            .roles
            .iter()
            .filter(|r| !r.role.deleted)
            .cloned()
            .collect();
        let can_edit_target_roles = viewer_can_assign_roles
            && !is_owner
            && (!viewer_is_owner || member_id != viewer_id)
            && !board_roles.is_empty();

        info!(
            "Rendering MemberInfoModal for member_id: {:?} is_owner: {:?} is_downstream: {:?}",
            member_id, is_owner, is_downstream
        );

        // Get the inviter's nickname and ID.
        // For token-joined members (`join_proof` present, where `invited_by` is
        // the joiner itself), resolve the invite-link creator (e.g. Owner/Admin)
        // from the board's invite tokens instead of showing the member's own name.
        let (invited_by, inviter_id) = match (member, is_owner) {
            (_, true) => (t("N/A (Forum Owner)"), None),
            (Some(m), false) => {
                let resolved_inviter_id = if m.member.invited_by == member_id {
                    if let (Some(proof), Some(owner_vk)) =
                        (m.member.join_proof.as_ref(), owner_key_signal.as_ref())
                    {
                        let params = ChatBoardParametersV1 { owner: *owner_vk };
                        board_state
                            .board_state
                            .invites
                            .tokens
                            .iter()
                            .find(|t| t.token.id == proof.token_id)
                            .map(|t| t.signer_id(&params))
                            .unwrap_or_else(|| {
                                board_state.board_state.ownership.current_owner(&params)
                            })
                    } else {
                        m.member.invited_by
                    }
                } else {
                    m.member.invited_by
                };
                let nickname = board_state
                    .display_nickname(resolved_inviter_id)
                    .or_else(|| {
                        member_info_list
                            .iter()
                            .find(|mi| mi.member_info.member_id == resolved_inviter_id)
                            .map(|mi| {
                                match unseal_bytes_with_secrets(
                                    &mi.member_info.preferred_nickname,
                                    &board_state.secrets,
                                ) {
                                    Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                                    Err(_) => mi.member_info.preferred_nickname.to_string_lossy(),
                                }
                            })
                    })
                    .unwrap_or_else(|| {
                        if owner_key_signal.as_ref().is_some_and(|k| {
                            board_state
                                .board_state
                                .ownership
                                .current_owner(&ChatBoardParametersV1 { owner: *k })
                                == resolved_inviter_id
                        }) {
                            t("Forum Owner")
                        } else {
                            t("Unknown")
                        }
                    });
                (nickname, Some(resolved_inviter_id))
            }
            _ => (t("Unknown"), None),
        };

        // Get the member ID string to display
        let member_id_str = member_id.to_string();
        let member_id_key = member_id_str.clone();
        let member_id_copy = member_id_str.clone();
        let mail_address = board_state.mail_address_for(member_id);
        let target_nickname = board_state
            .display_nickname(member_id)
            .unwrap_or_else(|| {
                match unseal_bytes_with_secrets(
                    &member_info.member_info.preferred_nickname,
                    &board_state.secrets,
                ) {
                    Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                    Err(_) => member_info.member_info.preferred_nickname.to_string_lossy(),
                }
            });
        let target_role_names: Vec<String> = board_roles
            .iter()
            .filter(|r| {
                board_state
                    .board_state
                    .roles
                    .members_of_role(&r.role.id)
                    .contains(&member_id)
            })
            .map(|r| r.role.name.clone())
            .collect();
        let mut authored_topics: Vec<(String, String, i64)> = board_state
            .board_state
            .topics
            .entries
            .iter()
            .filter(|entry| {
                entry.entry.author == member_id
                    && !board_state.board_state.topics.is_hidden(&entry.entry.topic_id)
                    && board_state
                        .board_state
                        .topics
                        .merged_into(&entry.entry.topic_id)
                        .is_none()
            })
            .map(|entry| {
                let id = bs58::encode(entry.entry.topic_id.as_bytes()).into_string();
                let title = crate::components::app::topic_contract::read_text(
                    board_state,
                    &entry.entry.title,
                )
                .unwrap_or_else(|| t("Untitled"));
                (id, title, entry.entry.created_at)
            })
            .collect();
        authored_topics.compact_sort_by_key(|entry| std::cmp::Reverse(entry.2));
        let topic_count = authored_topics.len();
        authored_topics.truncate(30);
        let board_id_b58 = owner_key_signal
            .as_ref()
            .map(|k| bs58::encode(k.as_bytes()).into_string())
            .unwrap_or_default();
        let dm_nickname = target_nickname.clone();
        let viewer_is_spectator = board_state.spectator;
        let avatars_enabled = board_state.board_state.configuration.configuration.avatars_enabled;
        let target_avatar_url = crate::util::avatar::member_avatar_url(board_state, member_id);
        let viewer_can_mod_avatar = !viewer_is_spectator
            && !crate::components::app::view_as_member()
            && (board_state.is_active_owner() || board_state.is_active_admin());
        let board_owner_vk = board_state.owner_vk;

        rsx! {
            // Modal backdrop
            div {
                class: "fixed inset-0 z-50 flex items-center justify-center",
                role: "dialog",
                aria_modal: "true",
                tabindex: "0",
                onmounted: move |cx| {
                    let element = cx.data();
                    crate::util::safe_spawn_local(async move {
                        let _ = element.set_focus(true).await;
                    });
                },
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Escape {
                        evt.prevent_default();
                        MEMBER_INFO_MODAL.with_mut(|signal| {
                            signal.member = None;
                        });
                    }
                },
                // Overlay
                div {
                    class: "absolute inset-0 bg-black/50",
                    onclick: handle_close_modal
                }
                // Modal content
                div {
                    class: "relative z-10 w-full max-w-md mx-4 max-h-[90vh] overflow-y-auto bg-panel rounded-xl shadow-xl border border-border",
                    div {
                        class: "p-6",
                        h1 { class: "text-xl font-semibold text-text mb-4", {t("Member Info")} }

                        // Show tags for owner, self, and relationships
                        div { class: "flex flex-wrap gap-2 mb-4",
                            if is_owner {
                                span {
                                    class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-sm font-medium bg-accent-soft text-accent",
                                    Ld { icon: LdCrown, size: 14, class: "text-icon-warn" }
                                    span { {t("Forum Owner")} }
                                }
                            } else if is_admin {
                                span {
                                    class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-sm font-medium bg-accent-soft text-accent",
                                    Ld { icon: LdCrown, size: 14, class: "text-accent" }
                                    span { {t("Admin")} }
                                }
                            }
                            if member_id == viewer_id {
                                span {
                                    class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-sm font-medium bg-accent-soft text-accent",
                                    Ld { icon: LdUserCheck, size: 14, class: "text-accent" }
                                    span { {t("You")} }
                                }
                            }
                            if is_downstream {
                                span {
                                    class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-sm font-medium bg-surface border border-border text-text",
                                    Ld { icon: LdKeyRound, size: 14, class: "text-icon-success" }
                                    span { {t("Invited by You")} }
                                }
                            }
                            // Check if this member invited the current user
                            if let Some(self_member) = members_list.iter().find(|m| m.member.id() == viewer_id) {
                                if self_member.member.invited_by == member_id {
                                    span {
                                        class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-sm font-medium bg-surface border border-border text-text",
                                        Ld { icon: LdAward, size: 14, class: "text-icon-warn" }
                                        span { {t("Invited You")} }
                                    }
                                }
                            }
                            for rname in target_role_names.iter() {
                                span {
                                    class: "inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-surface border border-border text-text-muted",
                                    "{rname}"
                                }
                            }
                        }

                        if member_id != viewer_id && !viewer_is_spectator {
                            div { class: "mb-4 flex flex-wrap gap-2",
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center gap-1.5 px-3 py-1.5 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors",
                                    onclick: move |_| {
                                        let nick = dm_nickname.clone();
                                        MEMBER_INFO_MODAL.with_mut(|signal| signal.member = None);
                                        wasm_bindgen_futures::spawn_local(async move {
                                            crate::components::app::dm_inbox_contract::open_dm_with_member(
                                                member_id,
                                                nick,
                                            )
                                            .await;
                                        });
                                    },
                                    Ld { icon: LdMessageSquare, size: 15 }
                                    span { {t("Send DM")} }
                                }
                            }
                        }

                        NicknameField {
                            key: "nick-{member_id_key}",
                            member_info: member_info.clone()
                        }

                        MemberAvatarControls {
                            owner: board_owner_vk,
                            target_member: member_id,
                            is_self: member_id == viewer_id,
                            can_moderate_avatar: viewer_can_mod_avatar,
                            avatars_enabled,
                            is_spectator: viewer_is_spectator,
                            avatar_url: target_avatar_url,
                            id_prefix: "modal",
                        }

                        MemberStatsSummary {
                            owner: board_owner_vk,
                            target_member: member_id,
                            is_spectator: viewer_is_spectator,
                        }

                        if member_id == viewer_id {
                            div { class: "mb-4",
                                label { class: "flex items-start gap-3 text-sm text-text cursor-pointer",
                                    input {
                                        r#type: "checkbox",
                                        class: "mt-1",
                                        checked: *crate::util::images::AUTO_LOAD_IMAGES.read(),
                                        onchange: move |event| {
                                            let enabled = event.checked();
                                            crate::util::images::AUTO_LOAD_IMAGES
                                                .with_mut(|value| *value = enabled);
                                        },
                                    }
                                    div {
                                        span { class: "block font-medium", {t("Load images automatically")} }
                                        span { class: "block text-xs text-text-muted",
                                            {t("Every discussion shows its images without a click. Off by default; NSFW images always need one.")}
                                        }
                                    }
                                }
                            }
                        }

                        div {
                            class: "mb-4",
                            label { class: "block text-sm font-medium text-text-muted mb-2", {t("Member ID")} }
                            div { class: "flex items-center gap-2",
                                input {
                                    class: "flex-1 min-w-0 px-3 py-2 bg-surface border border-border rounded-lg text-text font-mono text-sm",
                                    value: "{member_id_str}",
                                    readonly: true
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-2 bg-surface hover:bg-surface-hover border border-border text-text text-xs rounded-lg transition-colors flex-shrink-0",
                                    onclick: move |_| {
                                        crate::util::copy_to_clipboard(&member_id_copy);
                                        crate::components::app::toasts::show(t("Member ID copied."));
                                    },
                                    {t("Copy")}
                                }
                            }
                        }

                        if let Some(mail_address) = mail_address {
                            div { class: "mb-4",
                                label { class: "block text-sm font-medium text-text-muted mb-2", "Freenet Mail" }
                                div { class: "flex flex-wrap items-center gap-2",
                                    input {
                                        class: "flex-1 min-w-40 px-3 py-2 bg-surface border border-border rounded-lg text-text font-mono text-sm",
                                        value: "{mail_address}",
                                        readonly: true
                                    }
                                    a {
                                        href: "{crate::util::mail::app_url()}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors",
                                        {t("Open Mail")}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors",
                                        onclick: move |_| {
                                            crate::util::copy_to_clipboard(&mail_address);
                                            crate::components::app::toasts::show(t("Mail address copied."));
                                        },
                                        {t("Copy")}
                                    }
                                }
                                p { class: "text-[11px] text-text-muted mt-1",
                                    {t("Published by this member on this forum. Freenet Mail is a separate app.")}
                                }
                            }
                        }

                        if !is_owner {
                            InvitedByField {
                                invited_by: invited_by.clone(),
                                inviter_id: inviter_id,
                            }
                            if let Some(ref origin) = how_joined {
                                p { class: "text-xs text-text-muted -mt-2 mb-3", "{origin}" }
                            }
                        }

                        if viewer_can_see_invite_tree && !invited_by_target.is_empty() {
                            {
                                let total_invited = invited_by_target.len();
                                let banned_invited = invited_by_target.iter().filter(|(_, _, b, _)| *b).count();
                                let suspended_invited = invited_by_target.iter().filter(|(_, _, _, s)| *s).count();
                                rsx! {
                                    div { class: "mb-4 bg-surface border border-border/70 rounded-lg p-3 space-y-1.5",
                                        details {
                                            summary { class: "cursor-pointer text-xs font-medium text-text flex items-center justify-between gap-2",
                                                span { {tf("Invited {count} member(s)", &[("count", &total_invited.to_string())])} }
                                                if banned_invited > 0 || suspended_invited > 0 {
                                                    span { class: "text-[11px] text-amber-400",
                                                        {tf("{banned} banned · {suspended} suspended", &[("banned", &banned_invited.to_string()), ("suspended", &suspended_invited.to_string())])}
                                                    }
                                                }
                                            }
                                            div { class: "mt-2 max-h-32 overflow-y-auto space-y-1 text-xs",
                                                for (cid, cname, cbanned, csuspended) in invited_by_target.iter() {
                                                    div { key: "{cid}", class: "flex items-center justify-between gap-2 text-text-muted",
                                                        span { class: "truncate text-text", "{cname}" }
                                                        if *cbanned {
                                                            span { class: "px-1.5 py-0.5 rounded bg-red-500/15 text-red-400 text-[10px]", {t("banned")} }
                                                        } else if *csuspended {
                                                            span { class: "px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-400 text-[10px]", {t("suspended")} }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if can_edit_target_roles {
                            div { class: "mb-4 bg-surface border border-border/70 rounded-lg p-3 space-y-2",
                                label { class: "block text-xs font-semibold text-text-muted uppercase tracking-wide",
                                    {t("Roles")}
                                }
                                div { class: "max-h-36 overflow-y-auto space-y-1.5",
                                    for role in board_roles.iter() {
                                        {
                                            let role_id = role.role.id;
                                            let role_name = role.role.name.clone();
                                            let has_role = board_state
                                                .board_state
                                                .roles
                                                .members_of_role(&role_id)
                                                .contains(&member_id);
                                            rsx! {
                                                label {
                                                    key: "{role_id:?}",
                                                    class: "flex items-center gap-2 text-sm text-text cursor-pointer",
                                                    input {
                                                        r#type: "checkbox",
                                                        checked: has_role,
                                                        onchange: move |evt| {
                                                            crate::util::feedback::submit(
                                                                crate::util::access::set_role_member(
                                                                    role_id,
                                                                    member_id,
                                                                    evt.checked(),
                                                                ),
                                                                &t("Role updated"),
                                                            );
                                                        },
                                                    }
                                                    span { "{role_name}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Recent topics (merged from ProfileView)
                        div { class: "mb-4 bg-surface border border-border/70 rounded-lg p-3",
                            details {
                                summary { class: "cursor-pointer text-xs font-semibold text-text flex items-center justify-between gap-2",
                                    span { {t("Recent topics")} }
                                    span { class: "text-text-muted font-normal", {tf("{count} topic(s)", &[("count", &topic_count.to_string())])} }
                                }
                                if authored_topics.is_empty() {
                                    p { class: "mt-2 text-xs text-text-muted", {t("No topics yet.")} }
                                } else {
                                    div { class: "mt-2 max-h-48 overflow-y-auto space-y-1.5",
                                        for (topic_id, title, created_at) in authored_topics.iter() {
                                            {
                                                let tid = topic_id.clone();
                                                let bid = board_id_b58.clone();
                                                let created_at = *created_at;
                                                rsx! {
                                                    button {
                                                        key: "{tid}",
                                                        r#type: "button",
                                                        class: "w-full text-left px-2.5 py-1.5 rounded-md bg-panel hover:bg-surface-hover border border-border/60 transition-colors",
                                                        onclick: move |_| {
                                                            let target = format!("/forum/{bid}/topic/{tid}");
                                                            MEMBER_INFO_MODAL.with_mut(|signal| signal.member = None);
                                                            if let Some(window) = web_sys::window() {
                                                                let _ = window.location().set_hash(&target);
                                                            }
                                                        },
                                                        div { class: "text-xs font-medium text-text truncate", "{title}" }
                                                        div { class: "text-[11px] text-text-muted", "{format_utc_as_local_time(created_at)}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if !is_owner && member_id != viewer_id {
                            if viewer_can_promote {
                                if let Some(board_owner_vk) = owner_key_signal() {
                                    div { class: "mb-3 rounded-lg border border-accent/30 bg-accent/10 p-2.5 sm:p-3 space-y-2",
                                        div { class: "flex items-center justify-between gap-2",
                                            div { class: "flex items-center gap-1.5 min-w-0",
                                                span { class: "text-xs font-medium text-text truncate",
                                                    {t("Open-join newcomer")}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "h-6 w-6 inline-flex items-center justify-center rounded-md text-text-muted hover:text-text hover:bg-surface/80 transition-colors flex-shrink-0",
                                                    title: t("About sponsoring open-join members"),
                                                    aria_label: t("About sponsoring open-join members"),
                                                    onclick: move |_| {
                                                        let cur = *show_sponsor_info.peek();
                                                        show_sponsor_info.set(!cur);
                                                    },
                                                    Ld { icon: LdInfo, size: 13 }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "h-7 w-7 sm:w-auto sm:px-2.5 inline-flex items-center justify-center gap-1.5 rounded-lg bg-accent hover:bg-accent/90 text-white text-xs font-medium transition-colors flex-shrink-0",
                                                title: if viewer_is_sponsor_member {
                                                    t("Sponsor as full member")
                                                } else {
                                                    t("Promote to full member")
                                                },
                                                aria_label: if viewer_is_sponsor_member {
                                                    t("Sponsor as full member")
                                                } else {
                                                    t("Promote to full member")
                                                },
                                                onclick: move |_| {
                                                    let cur = *show_sponsor_panel.peek();
                                                    show_sponsor_panel.set(!cur);
                                                },
                                                Ld { icon: LdUserCheck, size: 13 }
                                                span { class: "hidden sm:inline",
                                                    {if viewer_is_sponsor_member {
                                                        t("Sponsor")
                                                    } else {
                                                        t("Promote")
                                                    }}
                                                }
                                            }
                                        }
                                        if *show_sponsor_info.read() {
                                            p { class: "text-[11px] text-text-muted leading-relaxed bg-panel/70 border border-border/60 rounded-md px-2.5 py-1.5",
                                                {if viewer_is_sponsor_member {
                                                    t("Sponsoring adds this user to your invite tree as a permanent member, protected even if PoW joining closes.")
                                                } else {
                                                    t("Promotes this user to a permanent member so closing PoW joining or anti-spam cleanups never affect them.")
                                                }}
                                            }
                                        }
                                        if *show_sponsor_panel.read() {
                                            div { class: "rounded-md border border-border bg-panel/80 p-2.5 space-y-2 text-[11px]",
                                                p { class: "text-text",
                                                    {if viewer_is_sponsor_member {
                                                        t("Make this user a permanent member in your invite tree?")
                                                    } else {
                                                        t("Promote this newcomer to a permanent full member?")
                                                    }}
                                                }
                                                div { class: "flex items-center justify-end gap-1.5",
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2.5 py-1 rounded-md bg-surface hover:bg-surface-hover border border-border text-text",
                                                        disabled: *sponsoring.read(),
                                                        onclick: move |_| show_sponsor_panel.set(false),
                                                        {t("Cancel")}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2.5 py-1 rounded-md bg-accent hover:bg-accent/90 text-white font-semibold disabled:opacity-50",
                                                        disabled: *sponsoring.read(),
                                                        onclick: move |_| {
                                                            sponsoring.set(true);
                                                            crate::util::safe_spawn_local(async move {
                                                                match crate::util::open_join::promote_open_join_member(
                                                                    board_owner_vk,
                                                                    member_id,
                                                                )
                                                                .await
                                                                {
                                                                    Ok(()) => {
                                                                        show_sponsor_panel.set(false);
                                                                        show_sponsor_info.set(false);
                                                                        crate::components::app::toasts::show(t(
                                                                            "Promoted to permanent full member.",
                                                                        ));
                                                                    }
                                                                    Err(err) => {
                                                                        crate::components::app::toasts::show_error(err);
                                                                    }
                                                                }
                                                                sponsoring.set(false);
                                                            });
                                                        },
                                                        {if *sponsoring.read() {
                                                            t("Sponsoring…")
                                                        } else if viewer_is_sponsor_member {
                                                            t("Confirm sponsor")
                                                        } else {
                                                            t("Confirm promote")
                                                        }}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            for action_key in [member_id_key.clone()] {
                                div {
                                    key: "member-actions-{action_key}",
                                    class: "contents",
                                    BanButton {
                                        member_to_ban: member_id,
                                        show_trigger: viewer_can_ban,
                                        nickname: target_nickname.clone()
                                    }

                                    MemberModerationPanel {
                                        member_id: member_id,
                                        is_owner: is_owner,
                                    }
                                }
                            }
                        }
                    }
                    // Close button
                    button {
                        r#type: "button",
                        aria_label: t("Close"),
                        title: t("Close"),
                        class: "absolute top-3 right-3 p-1 text-text-muted hover:text-text transition-colors",
                        onclick: handle_close_modal,
                        Ld { icon: LdX, size: 16 }
                    }
                }
            }
        }
    } else {
        rsx! {}
    };

    modal_content
}

fn report_reason_label(reason: ReportReason) -> String {
    match reason {
        ReportReason::Spam => t("Spam"),
        ReportReason::Abuse => t("Abuse"),
        ReportReason::OffTopic => t("Off topic"),
        ReportReason::Illegal => t("Illegal content"),
        ReportReason::Other => t("Other"),
    }
}

#[component]
fn MemberModerationPanel(member_id: MemberId, is_owner: bool) -> Element {
    let board = use_memo(move || {
        CURRENT_BOARD
            .read()
            .owner_key
            .and_then(|key| BOARDS.read().map.get(&key).cloned())
    });
    let mut reason_index = use_signal(|| 0usize);
    let mut error = use_signal(|| None::<String>);
    let reasons = [
        ReportReason::Spam,
        ReportReason::Abuse,
        ReportReason::OffTopic,
        ReportReason::Illegal,
        ReportReason::Other,
    ];

    let Some(board) = board.read().clone() else {
        return rsx! {};
    };
    if is_owner {
        return rsx! {};
    }
    let can_moderate = !crate::components::app::view_as_member()
        && !board.spectator
        && (board.is_active_owner() || board.is_active_admin());
    if !can_moderate {
        return rsx! {};
    }

    let now = chrono::Utc::now().timestamp_millis();
    let active_until = board.board_state.suspensions.active_until(member_id, now);
    let warnings = board.board_state.warnings.for_member(member_id);

    rsx! {
        div { class: "mt-3 border-t border-border pt-3 space-y-2",
            div { class: "flex flex-wrap items-center gap-2 text-xs",
                span { class: "text-text-muted", {t("Reason")} }
                select {
                    class: "px-2 py-1 bg-panel border border-border rounded text-text",
                    value: "{*reason_index.read()}",
                    onchange: move |evt| {
                        if let Ok(index) = evt.value().parse::<usize>() {
                            reason_index.set(index);
                        }
                    },
                    for (index, reason) in reasons.iter().enumerate() {
                        option { value: "{index}", "{report_reason_label(*reason)}" }
                    }
                }
                button {
                    r#type: "button",
                    class: "px-2 py-1 bg-surface hover:bg-surface-hover text-text rounded",
                    onclick: move |_| {
                        let reason = reasons
                            .get(*reason_index.read())
                            .copied()
                            .unwrap_or(ReportReason::Other);
                        if let Some(ctx) = ActionContext::from_current_board() {
                            match member_actions::warn_member(&ctx, member_id, reason) {
                                Ok(()) => error.set(None),
                                Err(e) => error.set(Some(e)),
                            }
                        }
                    },
                    {t("Warn")}
                }
                if let Some(until) = active_until {
                    span { class: "text-amber-400",
                        {tf("Suspended until {time}", &[("time", &format_utc_as_local_time(until))])}
                    }
                    button {
                        r#type: "button",
                        class: "px-2 py-1 bg-surface hover:bg-surface-hover text-text rounded",
                        onclick: move |_| {
                            if let Some(ctx) = ActionContext::from_current_board() {
                                match member_actions::lift_suspension(&ctx, member_id) {
                                    Ok(()) => error.set(None),
                                    Err(e) => error.set(Some(e)),
                                }
                            }
                        },
                        {t("Lift")}
                    }
                } else {
                    for days in [1i64, 7, 30] {
                        button {
                            r#type: "button",
                            class: "px-2 py-1 bg-surface hover:bg-surface-hover text-red-400 rounded",
                            onclick: move |_| {
                                let reason = reasons
                                    .get(*reason_index.read())
                                    .copied()
                                    .unwrap_or(ReportReason::Other);
                                if let Some(ctx) = ActionContext::from_current_board() {
                                    match member_actions::suspend_member(&ctx, member_id, reason, days) {
                                        Ok(()) => error.set(None),
                                        Err(e) => error.set(Some(e)),
                                    }
                                }
                            },
                            {tf("Suspend {days}d", &[("days", &days.to_string())])}
                        }
                    }
                }
            }
            if let Some(message) = error.read().as_ref() {
                p { class: "text-xs text-red-400", "{message}" }
            }
            if active_until.is_none() {
                p { class: "text-xs text-text-muted",
                    {t("Suspending also removes this member's roles. Assign them again after lifting the suspension.")}
                }
            }
            if warnings.is_empty() {
                p { class: "text-xs text-text-muted", {t("No warnings.")} }
            } else {
                div { class: "space-y-1",
                    for warning in warnings.iter() {
                        p { class: "text-xs text-text-muted",
                            "{report_reason_label(warning.warning.reason)} · {format_utc_as_local_time(warning.warning.created_at)}"
                        }
                    }
                }
            }
        }
    }
}

/// Reusable per-forum avatar preview + self upload/remove + owner/admin clear.
#[component]
pub(crate) fn MemberAvatarControls(
    owner: fora_core::crypto::KeySetId,
    target_member: MemberId,
    is_self: bool,
    can_moderate_avatar: bool,
    avatars_enabled: bool,
    is_spectator: bool,
    avatar_url: String,
    id_prefix: &'static str,
) -> Element {
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let has_custom_avatar =
        crate::components::app::profile_contract::avatar_ref_for(owner, target_member).is_some();
    let can_upload_own = is_self && !is_spectator && avatars_enabled;
    let can_clear_own = is_self && !is_spectator && has_custom_avatar;
    let can_mod_clear = !is_self && can_moderate_avatar && has_custom_avatar;
    let input_id = format!("{id_prefix}-avatar-upload-{target_member}");
    let input_id_change = input_id.clone();

    rsx! {
        div { class: "mb-4 flex items-start gap-3 rounded-lg border border-border/70 bg-surface/50 p-3",
            img {
                src: "{avatar_url}",
                alt: "",
                class: "w-12 h-12 rounded-full object-cover flex-shrink-0 border border-border",
            }
            div { class: "min-w-0 flex-1 space-y-1.5",
                div { class: "flex items-center gap-2 flex-wrap",
                    span { class: "text-xs font-medium text-text", {t("Forum avatar")} }
                    if can_upload_own {
                        label {
                            r#for: "{input_id}",
                            class: if *busy.read() {
                                "inline-flex items-center px-2.5 py-1 rounded-md bg-accent/60 text-white text-xs font-medium cursor-not-allowed"
                            } else {
                                "inline-flex items-center px-2.5 py-1 rounded-md bg-accent hover:bg-accent-hover text-white text-xs font-medium cursor-pointer transition-colors"
                            },
                            {if *busy.read() {
                                t("Uploading…")
                            } else if has_custom_avatar {
                                t("Change avatar")
                            } else {
                                t("Upload avatar")
                            }}
                        }
                        input {
                            id: "{input_id}",
                            r#type: "file",
                            accept: "image/png,image/jpeg,image/webp,image/gif,image/heic,image/heif,image/avif",
                            disabled: *busy.read(),
                            class: "hidden",
                            onchange: move |_| {
                                if let Some(files) =
                                    crate::components::conversation::image_composer::selected_files_from(
                                        &input_id_change,
                                    )
                                {
                                    if let Some(file) = files.into_iter().next() {
                                        busy.set(true);
                                        error.set(None);
                                        spawn(async move {
                                            match crate::components::app::profile_contract::upload_and_set_own_avatar(
                                                owner,
                                                &file,
                                            )
                                            .await
                                            {
                                                Ok(()) => {
                                                    crate::components::app::toasts::show(t(
                                                        "Avatar updated.",
                                                    ));
                                                }
                                                Err(msg) => error.set(Some(msg)),
                                            }
                                            busy.set(false);
                                        });
                                    }
                                }
                            },
                        }
                    }
                    if can_clear_own {
                        button {
                            r#type: "button",
                            disabled: *busy.read(),
                            class: "px-2.5 py-1 rounded-md border border-border bg-panel hover:bg-surface-hover text-xs text-text-muted hover:text-text cursor-pointer disabled:opacity-50 transition-colors",
                            onclick: move |_| {
                                busy.set(true);
                                error.set(None);
                                spawn(async move {
                                    match crate::components::app::profile_contract::clear_own_avatar(
                                        owner,
                                    )
                                    .await
                                    {
                                        Ok(()) => {
                                            crate::components::app::toasts::show(t(
                                                "Avatar removed.",
                                            ));
                                        }
                                        Err(msg) => error.set(Some(msg)),
                                    }
                                    busy.set(false);
                                });
                            },
                            {t("Remove avatar")}
                        }
                    }
                    if can_mod_clear {
                        button {
                            r#type: "button",
                            disabled: *busy.read(),
                            class: "px-2.5 py-1 rounded-md border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-xs text-icon-danger cursor-pointer disabled:opacity-50 transition-colors",
                            onclick: move |_| {
                                busy.set(true);
                                error.set(None);
                                spawn(async move {
                                    match crate::components::app::profile_contract::moderator_clear_avatar(
                                        owner,
                                        target_member,
                                    )
                                    .await
                                    {
                                        Ok(()) => {
                                            crate::components::app::toasts::show(t(
                                                "Member avatar removed.",
                                            ));
                                        }
                                        Err(msg) => error.set(Some(msg)),
                                    }
                                    busy.set(false);
                                });
                            },
                            {t("Remove avatar")}
                        }
                    }
                }
                p { class: "text-[11px] text-text-muted leading-snug",
                    {if can_upload_own {
                        t("Auto-cropped to 128×128 WebP (max 32 KiB) for this forum. Replacing or removing automatically deletes the old image from Freenet.")
                    } else if is_self && !avatars_enabled {
                        t("Custom avatars are disabled by the forum owner. Default identicons derived from your ID are shown.")
                    } else {
                        t("Avatars are automatically generated identicons derived from each identity's public ID.")
                    }}
                }
                if let Some(msg) = error.read().as_ref() {
                    p { class: "text-[11px] text-icon-danger", "{msg}" }
                }
            }
        }
    }
}

/// Shared member activity summary (`Topics` / `Replies`) plus local
/// mathematical-inconsistency warning and optional manual report button.
#[component]
pub(crate) fn MemberStatsSummary(
    owner: fora_core::crypto::KeySetId,
    target_member: MemberId,
    is_spectator: bool,
) -> Element {
    let mut reporting = use_signal(|| false);
    let mut reported_local = use_signal(|| false);
    let mut report_err = use_signal(|| None::<String>);

    let (topics, replies) =
        crate::components::app::profile_contract::stats_for(owner, target_member);
    let (inconsistency, already_reported, report_topic_id) = {
        let boards = BOARDS.read();
        if let Some(board) = boards.map.get(&owner) {
            let merged = board.clone().with_merged_topics();
            let inc = crate::components::app::profile_contract::stats_inconsistency_for(
                &merged,
                target_member,
            );
            let marker = format!("[stats-audit:{target_member}]");
            let already = merged
                .board_state
                .topics
                .reports
                .iter()
                .any(|r| {
                    let text = crate::components::app::topic_contract::read_text(
                        &merged,
                        &r.report.body,
                    )
                    .unwrap_or_default();
                    text.contains(&marker)
                });
            let anchor_topic = merged
                .board_state
                .topics
                .entries
                .iter()
                .find(|e| {
                    e.entry.author == target_member
                        && !merged.board_state.topics.is_hidden(&e.entry.topic_id)
                })
                .or_else(|| {
                    merged
                        .board_state
                        .topics
                        .entries
                        .iter()
                        .find(|e| !merged.board_state.topics.is_hidden(&e.entry.topic_id))
                })
                .map(|e| e.entry.topic_id);
            (inc, already, anchor_topic)
        } else {
            (None, false, None)
        }
    };

    let topics_s = topics.to_string();
    let replies_s = replies.to_string();

    if topics == 0 && replies == 0 && inconsistency.is_none() {
        return rsx! {};
    }

    rsx! {
        div { class: "mb-4 space-y-2",
            if topics > 0 || replies > 0 {
                div { class: "flex items-center gap-3 text-xs text-text-muted",
                    if topics > 0 {
                        span { class: "px-2 py-1 rounded-md bg-surface border border-border/70 text-text",
                            {tf("Topics: {count}", &[("count", &topics_s)])}
                        }
                    }
                    if replies > 0 {
                        span { class: "px-2 py-1 rounded-md bg-surface border border-border/70 text-text",
                            {tf("Replies: {count}", &[("count", &replies_s)])}
                        }
                    }
                }
            }
            if let Some(inc) = inconsistency {
                div { class: "rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-2",
                    p { class: "text-xs text-text",
                        span { class: "font-semibold text-icon-warn mr-1", "⚠" }
                        {tf(
                            "Declared counters ({dt} topics, {dr} replies) exceed the visible totals on this forum ({mt} topics, {mr} replies).",
                            &[
                                ("dt", &inc.declared_topics.to_string()),
                                ("dr", &inc.declared_replies.to_string()),
                                ("mt", &inc.max_possible_topics.to_string()),
                                ("mr", &inc.max_possible_replies.to_string()),
                            ],
                        )}
                    }
                    if !is_spectator {
                        if already_reported || *reported_local.read() {
                            p { class: "text-[11px] text-text-muted",
                                {t("Inconsistency already reported to moderators.")}
                            }
                        } else if let Some(tid) = report_topic_id {
                            button {
                                r#type: "button",
                                disabled: *reporting.read(),
                                class: "px-2.5 py-1 rounded-md border border-amber-500/40 bg-panel hover:bg-surface-hover text-xs text-text cursor-pointer disabled:opacity-50 transition-colors",
                                onclick: move |_| {
                                    reporting.set(true);
                                    report_err.set(None);
                                    let body = format!(
                                        "[stats-audit:{target_member}] Declared {} topics / {} replies exceeds visible forum totals ({} topics / {} replies).",
                                        inc.declared_topics,
                                        inc.declared_replies,
                                        inc.max_possible_topics,
                                        inc.max_possible_replies
                                    );
                                    spawn(async move {
                                        match crate::components::app::topic_contract::report_post(
                                            owner,
                                            tid,
                                            None,
                                            fora_core::board_state::reports::ReportReason::Other,
                                            body,
                                        )
                                        .await
                                        {
                                            Ok(()) => {
                                                reported_local.set(true);
                                                crate::components::app::toasts::show(t(
                                                    "Inconsistency reported to moderators.",
                                                ));
                                            }
                                            Err(e) => report_err.set(Some(e)),
                                        }
                                        reporting.set(false);
                                    });
                                },
                                {if *reporting.read() {
                                    t("Reporting…")
                                } else {
                                    t("Report inconsistency")
                                }}
                            }
                        }
                    }
                    if let Some(err) = report_err.read().as_ref() {
                        p { class: "text-[11px] text-icon-danger", "{err}" }
                    }
                }
            }
        }
    }
}
