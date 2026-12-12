//! Public member profile: nickname, roles, topic count and recent topics.
//! No avatar for now.

use fora_core::sort::CompactSort;
use crate::components::app::{Route, BOARDS, CURRENT_BOARD};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::format_utc_as_local_time;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::LdMessageSquare;
use fora_core::board_state::member::MemberId;
use std::str::FromStr;

#[component]
pub fn ProfileView(member_key: ReadSignal<String>) -> Element {
    let navigator = navigator();

    use_effect(move || {
        let member_id = MemberId::from_str(&member_key.read()).ok();
        let (Some(owner), Some(target)) = (CURRENT_BOARD.read().owner_key, member_id) else {
            return;
        };
        crate::components::app::attestation_contract::ensure_attestations_loaded(owner);
        crate::util::safe_spawn_local(async move {
            crate::components::app::member_contract::load_member_shards_for(owner, [target]).await;
            crate::components::app::profile_contract::load_profile_shards_for(owner, [target])
                .await;
        });
    });

    let board = use_memo(move || {
        let member_id = MemberId::from_str(&member_key.read()).ok();
        let current = CURRENT_BOARD.read().owner_key?;
        let boards = BOARDS.read();
        let board = boards.map.get(&current)?.clone().with_merged_topics();
        let nickname = member_id
            .and_then(|target| board.display_nickname(target))
            .unwrap_or_else(|| member_id.map(|t| t.to_string()).unwrap_or_default());
        let topics: Vec<(String, String, i64)> = member_id
            .map(|target| {
                let mut authored: Vec<(String, String, i64)> = board
                    .board_state
                    .topics
                    .entries
                    .iter()
                    .filter(|entry| {
                        entry.entry.author == target
                            && !board.board_state.topics.is_hidden(&entry.entry.topic_id)
                            && board
                                .board_state
                                .topics
                                .merged_into(&entry.entry.topic_id)
                                .is_none()
                    })
                    .map(|entry| {
                        let id = bs58::encode(entry.entry.topic_id.as_bytes()).into_string();
                        let title = crate::components::app::topic_contract::read_text(
                            &board,
                            &entry.entry.title,
                        )
                        .unwrap_or_else(|| t("Untitled"));
                        (id, title, entry.entry.created_at)
                    })
                    .collect();
                authored.compact_sort_by_key(|entry| std::cmp::Reverse(entry.2));
                authored
            })
            .unwrap_or_default();
        Some((board.owner_vk, topics, nickname))
    });

    let board_id = CURRENT_BOARD
        .read()
        .owner_key
        .map(|key| bs58::encode(key.as_bytes()).into_string())
        .unwrap_or_default();

    let Some(target) = MemberId::from_str(&member_key.read()).ok() else {
        return rsx! {};
    };
    let Some((owner_vk, mut topics, nickname)) = board.read().clone() else {
        return rsx! {};
    };

    let roles: Vec<String> = {
        let boards = BOARDS.read();
        boards
            .map
            .get(&owner_vk)
            .map(|board| {
                board
                    .board_state
                    .roles
                    .roles
                    .iter()
                    .filter(|role| !role.role.deleted)
                    .filter(|role| {
                        board
                            .board_state
                            .roles
                            .members_of_role(&role.role.id)
                            .contains(&target)
                    })
                    .map(|role| role.role.name.clone())
                    .collect()
            })
            .unwrap_or_default()
    };

    let topic_count = topics.len();
    topics.truncate(30);

    let mail_address = {
        let boards = BOARDS.read();
        boards
            .map
            .get(&owner_vk)
            .and_then(|board| board.mail_address_for(target))
    };

    let (
        warnings,
        suspension,
        can_view_warnings,
        can_assign_roles,
        can_see_invite_tree,
        board_roles,
        assigned_role_ids,
        how_joined,
        invited_by_target,
        profile_avatar_url,
        is_self_profile,
        can_moderate_avatar,
        avatars_enabled,
        viewer_is_spectator,
    ) = {
        let boards = BOARDS.read();
        match boards.map.get(&owner_vk) {
            Some(board) => {
                let self_id = MemberId::from(&board.self_sk.verifying_key());
                let founding_owner = MemberId::from(&board.owner_vk);
                let current_owner = board.current_owner_id();
                let target_is_owner = target == founding_owner || target == current_owner;
                let viewing_as_member = crate::components::app::view_as_member();
                let viewer_is_owner =
                    !viewing_as_member && !board.spectator && board.is_active_owner();
                let is_moderator = !viewing_as_member
                    && !board.spectator
                    && (viewer_is_owner || board.is_active_admin());
                let viewer_manages_access = !viewing_as_member
                    && !board.spectator
                    && (viewer_is_owner
                        || crate::board_data::can_manage_access(&board.board_state, self_id));
                let notices: Vec<(String, i64)> = board
                    .board_state
                    .warnings
                    .for_member(target)
                    .iter()
                    .map(|entry| {
                        (
                            t(entry.warning.reason.label()),
                            entry.warning.created_at,
                        )
                    })
                    .collect();
                let suspension = board
                    .board_state
                    .suspensions
                    .active_until(target, chrono::Utc::now().timestamp_millis());
                let all_roles: Vec<(fora_core::board_state::roles::RoleId, String)> = board
                    .board_state
                    .roles
                    .roles
                    .iter()
                    .filter(|r| !r.role.deleted)
                    .map(|r| (r.role.id, r.role.name.clone()))
                    .collect();
                let assigned_ids: std::collections::HashSet<fora_core::board_state::roles::RoleId> =
                    all_roles
                        .iter()
                        .filter(|(rid, _)| {
                            board
                                .board_state
                                .roles
                                .members_of_role(rid)
                                .contains(&target)
                        })
                        .map(|(rid, _)| *rid)
                        .collect();
                let (how_joined, invited) = crate::util::invite_provenance_summary(board, target);
                let can_edit_roles = viewer_manages_access
                    && !target_is_owner
                    && (!viewer_is_owner || target != self_id)
                    && !all_roles.is_empty();
                let avatar_url = crate::util::avatar::member_avatar_url(board, target);
                let avatars_on = board.board_state.configuration.configuration.avatars_enabled;
                (
                    notices,
                    suspension,
                    self_id == target || is_moderator,
                    can_edit_roles,
                    is_moderator || viewer_manages_access,
                    all_roles,
                    assigned_ids,
                    how_joined,
                    invited,
                    avatar_url,
                    self_id == target,
                    is_moderator,
                    avatars_on,
                    board.spectator,
                )
            }
            None => (
                Vec::new(),
                None,
                false,
                false,
                false,
                Vec::new(),
                std::collections::HashSet::new(),
                None,
                Vec::new(),
                crate::util::avatar::get_avatar(&target),
                false,
                false,
                false,
                true,
            ),
        }
    };

    let dm_nickname = nickname.clone();

    rsx! {
        div { class: "flex-1 flex flex-col min-w-0 min-h-0 bg-bg",
            div { class: "flex items-center justify-between gap-2 px-4 sm:px-6 py-3 border-b border-border",
                div { class: "flex items-center gap-2 min-w-0",
                    button {
                        r#type: "button",
                        class: "inline-flex md:hidden items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-accent text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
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
                    h1 { class: "text-lg font-semibold text-text ml-1 md:ml-0 min-w-0 truncate", "{nickname}" }
                }
                if !is_self_profile && !viewer_is_spectator {
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs sm:text-sm font-medium transition-colors flex-shrink-0",
                        title: t("Send DM"),
                        aria_label: t("Send DM"),
                        onclick: move |_| {
                            let nick = dm_nickname.clone();
                            crate::util::safe_spawn_local(async move {
                                crate::components::app::dm_inbox_contract::open_dm_with_member(
                                    target,
                                    nick,
                                )
                                .await;
                            });
                        },
                        Ld { icon: LdMessageSquare, size: 14 }
                        span { {t("Send DM")} }
                    }
                }
            }
            div { class: "flex-1 overflow-y-auto flex flex-col",
                div { class: "{crate::components::app::READING_WIDTH.read().container_class()} py-4 sm:py-6 flex-1",
                    div { class: "bg-panel border border-border rounded-lg p-4 mb-6",
                        crate::components::members::member_info_modal::MemberAvatarControls {
                            owner: owner_vk,
                            target_member: target,
                            is_self: is_self_profile,
                            can_moderate_avatar,
                            avatars_enabled,
                            is_spectator: viewer_is_spectator,
                            avatar_url: profile_avatar_url,
                            id_prefix: "profile",
                        }
                        crate::components::members::member_info_modal::MemberStatsSummary {
                            owner: owner_vk,
                            target_member: target,
                            is_spectator: viewer_is_spectator,
                        }
                        {
                            let pinned_atts =
                                crate::components::app::attestation_contract::active_attestations_for(
                                    owner_vk,
                                    target,
                                );
                            if !pinned_atts.is_empty() || (is_self_profile && !viewer_is_spectator) {
                                rsx! {
                                    div { class: "mt-3 mb-2 space-y-2",
                                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                                            span { class: "text-xs font-semibold text-text-muted",
                                                {t("Cryptographic attestations")}
                                            }
                                            if is_self_profile && !viewer_is_spectator {
                                                button {
                                                    r#type: "button",
                                                    class: "px-2.5 py-1 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-accent font-medium transition-colors",
                                                    onclick: move |_| {
                                                        crate::components::attestation_modal::open_attestation_modal();
                                                    },
                                                    {t("Create / Pin attestation")}
                                                }
                                            }
                                        }
                                        for rec in pinned_atts {
                                            if let Some(payload) = rec.payload.clone() {
                                                {
                                                    let rec_id = rec.attestation_id;
                                                    let rec_key = bs58::encode(rec_id).into_string();
                                                    rsx! {
                                                        div { key: "prof-att-{rec_key}", class: "space-y-1",
                                                            crate::components::file_attachments::AttestationCard {
                                                                payload,
                                                            }
                                                            if is_self_profile && !viewer_is_spectator {
                                                                div { class: "flex justify-end",
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "text-[11px] text-red-400 hover:underline",
                                                                        onclick: move |_| {
                                                                            spawn(async move {
                                                                                match crate::components::app::attestation_contract::revoke_attestation_on_board(
                                                                                    owner_vk,
                                                                                    rec_id,
                                                                                )
                                                                                .await
                                                                                {
                                                                                    Ok(()) => crate::components::app::toasts::show(t("Attestation revoked.")),
                                                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                                                }
                                                                            });
                                                                        },
                                                                        {t("Revoke attestation")}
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
                            } else {
                                rsx! {}
                            }
                        }
                        p { class: "text-sm text-text", {tf("Member {member}", &[("member", &target.to_string())])} }
                        if !roles.is_empty() {
                            div { class: "flex flex-wrap gap-2 mt-2",
                                for role in roles.iter() {
                                    span { class: "text-xs px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted", "{role}" }
                                }
                            }
                        }
                        p { class: "text-xs text-text-muted mt-2",
                            {tf("{count} topic(s)", &[("count", &topic_count.to_string())])}
                        }
                        if let Some(ref origin) = how_joined {
                            p { class: "text-xs text-text-muted mt-1.5", "{origin}" }
                        }
                        if can_see_invite_tree && !invited_by_target.is_empty() {
                            {
                                let total_invited = invited_by_target.len();
                                let banned_invited = invited_by_target.iter().filter(|(_, _, b, _)| *b).count();
                                let suspended_invited = invited_by_target.iter().filter(|(_, _, _, s)| *s).count();
                                rsx! {
                                    div { class: "mt-3 bg-surface border border-border/70 rounded-lg p-3",
                                        details {
                                            summary { class: "cursor-pointer text-xs font-medium text-text flex items-center justify-between gap-2",
                                                span { {tf("Invited {count} member(s)", &[("count", &total_invited.to_string())])} }
                                                if banned_invited > 0 || suspended_invited > 0 {
                                                    span { class: "text-[11px] text-amber-400",
                                                        {tf("{banned} banned · {suspended} suspended", &[("banned", &banned_invited.to_string()), ("suspended", &suspended_invited.to_string())])}
                                                    }
                                                }
                                            }
                                            div { class: "mt-2 max-h-36 overflow-y-auto space-y-1 text-xs",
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
                        if can_assign_roles {
                            div { class: "mt-3 bg-surface border border-border/70 rounded-lg p-3 space-y-2",
                                p { class: "text-xs font-semibold text-text-muted uppercase tracking-wide",
                                    {t("Assign roles")}
                                }
                                div { class: "max-h-40 overflow-y-auto space-y-1.5",
                                    for (rid, rname) in board_roles.iter() {
                                        {
                                            let rid = *rid;
                                            let checked = assigned_role_ids.contains(&rid);
                                            rsx! {
                                                label {
                                                    key: "{rid:?}",
                                                    class: "flex items-center gap-2 text-sm text-text cursor-pointer",
                                                    input {
                                                        r#type: "checkbox",
                                                        checked: checked,
                                                        onchange: move |evt| {
                                                            crate::util::feedback::submit(
                                                                crate::util::access::set_role_member(
                                                                    rid,
                                                                    target,
                                                                    evt.checked(),
                                                                ),
                                                                &t("Role updated"),
                                                            );
                                                        },
                                                    }
                                                    span { "{rname}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(address) = mail_address {
                            div { class: "mt-3 flex flex-wrap items-center gap-2",
                                span { class: "text-xs text-text-muted", "Freenet Mail" }
                                code { class: "text-xs text-text font-mono break-all", "{address}" }
                                a {
                                    href: "{crate::util::mail::app_url()}",
                                    target: "_blank",
                                    rel: "noopener noreferrer",
                                    class: "px-2 py-1 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg transition-colors",
                                    {t("Open Mail")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-2 py-1 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg transition-colors",
                                    onclick: move |_| {
                                        crate::util::copy_to_clipboard(&address);
                                        crate::components::app::toasts::show(t("Mail address copied."));
                                    },
                                    {t("Copy")}
                                }
                            }
                        }
                    }
                    if can_view_warnings && (!warnings.is_empty() || suspension.is_some()) {
                        div { class: "bg-panel border border-border rounded-lg p-4 mb-6 space-y-2",
                            if let Some(until) = suspension {
                                p { class: "text-sm text-amber-400",
                                    {tf("Suspended until {time}", &[("time", &format_utc_as_local_time(until))])}
                                }
                            }
                            if !warnings.is_empty() {
                                h2 { class: "text-sm font-semibold text-text", {t("Warnings")} }
                                for (reason, created_at) in warnings.iter() {
                                    p { class: "text-xs text-text-muted",
                                        "{reason} · {format_utc_as_local_time(*created_at)}"
                                    }
                                }
                            }
                        }
                    }
                    h2 { class: "text-lg font-semibold text-text-muted mb-3", {t("Recent topics")} }
                    if topics.is_empty() {
                        p { class: "text-text-muted text-sm", {t("No topics yet.")} }
                    } else {
                        div { class: "space-y-2",
                            for (topic_id, title, timestamp) in topics.iter() {
                                {
                                    let topic_id = topic_id.clone();
                                    let board_id = board_id.clone();
                                    let nav = navigator;
                                    let timestamp = *timestamp;
                                    rsx! {
                                        button {
                                            key: "{topic_id}",
                                            r#type: "button",
                                            class: "w-full text-left bg-panel border border-border rounded-lg px-4 py-3 hover:border-accent/50 transition-colors",
                                            onclick: move |_| {
                                                nav.push(Route::Topic {
                                                    board_id: board_id.clone(),
                                                    topic_id: topic_id.clone(),
                                                });
                                            },
                                            div { class: "flex items-baseline gap-2 flex-wrap",
                                                span { class: "text-base font-semibold text-text", "{title}" }
                                                span { class: "text-xs text-text-muted", "· {format_utc_as_local_time(timestamp)}" }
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
