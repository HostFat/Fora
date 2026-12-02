//! Roles and invite links, shown as separate tabs in the admin view.

use crate::board_data::BoardData;
use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::util::access;
use dioxus::prelude::*;
use plaza_core::board_state::member::MemberId;
use plaza_core::board_state::roles::RoleId;

fn nickname_of(data: &BoardData, id: MemberId) -> String {
    data.display_nickname(id).unwrap_or_else(|| format!("{id}"))
}

/// Universal Freenet share URL (`https://freenet.org/open#<contract-id>/#/join/<token>`).
fn full_join_link(token: &str) -> String {
    crate::util::freenet_open_url(&format!("/join/{token}"))
}

fn role_id_of(text: &str) -> Option<RoleId> {
    let bytes = bs58::decode(text).into_vec().ok()?;
    if bytes.len() != 16 {
        return None;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes);
    Some(id)
}

fn format_created_at(created: Option<std::time::SystemTime>) -> Option<String> {
    let millis = created?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis() as i64;
    Some(crate::util::format_utc_as_local_time(millis))
}

fn current_board() -> Option<BoardData> {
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
}

/// Small "?" that works with a tap, not only with a mouse hover.
#[component]
fn InfoHint(text: String) -> Element {
    let mut open = use_signal(|| false);
    rsx! {
        span { class: "relative inline-flex items-center",
            button {
                r#type: "button",
                class: "w-4 h-4 rounded-full border border-border text-[10px] leading-none text-text-muted hover:text-text flex items-center justify-center",
                title: "{text}",
                onclick: move |evt| {
                    evt.stop_propagation();
                    let next = !*open.read();
                    open.set(next);
                },
                "?"
            }
            if *open.read() {
                div {
                    class: "fixed inset-0 z-30",
                    onclick: move |evt| {
                        evt.stop_propagation();
                        open.set(false);
                    },
                }
                div {
                    class: "absolute z-40 right-0 sm:left-1/2 sm:right-auto sm:-translate-x-1/2 top-full mt-1 w-60 max-w-[calc(100vw-2rem)] p-2 rounded-lg bg-panel border border-border shadow-lg text-xs text-text-muted",
                    onclick: move |evt| evt.stop_propagation(),
                    "{text}"
                }
            }
        }
    }
}

#[component]
pub fn RolesSection() -> Element {
    let board = use_memo(move || current_board());
    let mut role_name = use_signal(String::new);
    let mut role_manages = use_signal(|| false);
    let mut role_distributes = use_signal(|| false);
    let mut role_edit = use_signal(|| false);
    let mut role_delete = use_signal(|| false);
    let mut role_close = use_signal(|| false);
    let mut role_pin = use_signal(|| false);
    let mut role_move = use_signal(|| false);
    let mut role_scope = use_signal(|| Vec::<plaza_core::board_state::message::MessageId>::new());
    let mut assign_search = use_signal(std::collections::HashMap::<RoleId, String>::new);
    let mut error = use_signal(|| None::<String>);

    let Some(data) = board.read().clone() else {
        return rsx! {};
    };
    let is_owner = data.is_active_owner();
    let self_id = MemberId::from(&data.self_sk.verifying_key());
    // Admins do not get role definition or assignment powers implicitly. The
    // owner enables them per person through a role with can_manage_access.
    let can_define_roles = is_owner;
    let can_manage = is_owner || crate::board_data::can_manage_access(&data.board_state, self_id);
    if !can_manage {
        return rsx! {
            div { class: "bg-surface rounded-lg p-4",
                p { class: "text-text-muted text-sm",
                    "Only the board owner and members with the access-management role can manage roles."
                }
            }
        };
    }

    let roles: Vec<_> = data
        .board_state
        .roles
        .roles
        .iter()
        .filter(|r| !r.role.deleted)
        .cloned()
        .collect();
    let members: Vec<MemberId> = data
        .board_state
        .members
        .members
        .iter()
        .map(|m| m.member.id())
        .collect();

    // Sections and groups available as moderation scope. Selecting a group
    // covers all of its sections through the section hierarchy.
    let scope_options: Vec<(plaza_core::board_state::message::MessageId, String)> = data
        .board_state
        .sections
        .sections
        .iter()
        .filter(|entry| !entry.section.deleted)
        .map(|entry| {
            let name = crate::components::app::topic_contract::section_name(&data, &entry.section.id)
                .unwrap_or_else(|| entry.section.name.clone());
            let label = if entry.section.is_group {
                format!("{name} (group)")
            } else {
                name
            };
            (entry.section.id, label)
        })
        .collect();

    rsx! {
        if let Some(err) = error.read().as_ref() {
            div { class: "bg-red-500/10 border border-red-500/30 rounded-lg p-3 mb-3 text-icon-danger text-sm",
                "{err}"
            }
        }

        if can_define_roles {
            div { class: "bg-surface rounded-lg p-3 mb-3 flex flex-wrap items-center gap-2",
                input {
                    class: "flex-1 min-w-40 px-3 py-2 bg-panel border border-border rounded-lg text-text placeholder-text-muted",
                    placeholder: "New role name",
                    value: "{role_name}",
                    oninput: move |evt| role_name.set(evt.value()),
                }
                div { class: "flex items-center gap-1.5 flex-wrap",
                    label {
                        class: "flex items-center gap-2 text-sm text-text-muted cursor-pointer",
                        title: "Members with this role can create/revoke invite links and assign roles to other members.",
                        input {
                            r#type: "checkbox",
                            checked: *role_manages.read(),
                            onchange: move |evt| role_manages.set(evt.checked()),
                        }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                            "invites & roles"
                        }
                        span { "Can create invite links & assign roles" }
                    }
                    InfoHint {
                        text: "Members with this role can create/revoke invite links and assign roles to other members (only the owner can define or delete roles).".to_string(),
                    }
                }
                div { class: "flex items-center gap-1.5 flex-wrap",
                    label {
                        class: "flex items-center gap-2 text-sm text-text-muted cursor-pointer",
                        title: "Members with this role automatically share restricted-section decryption keys with authorized members even when the owner is offline.",
                        input {
                            r#type: "checkbox",
                            checked: *role_distributes.read(),
                            onchange: move |evt| role_distributes.set(evt.checked()),
                        }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                            "shares section keys"
                        }
                        span { "Can share restricted-section keys (when owner is offline)" }
                    }
                    InfoHint {
                        text: "Members with this role automatically share restricted-section decryption keys with authorized members even when the owner is offline.".to_string(),
                    }
                }
                div { class: "w-full flex flex-wrap items-center gap-3 text-sm text-text-muted",
                    label { class: "flex items-center gap-1.5 cursor-pointer",
                        input { r#type: "checkbox", checked: *role_edit.read(), onchange: move |e| role_edit.set(e.checked()) }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium", "edit" }
                        span { class: "text-xs", "Edit posts" }
                    }
                    label { class: "flex items-center gap-1.5 cursor-pointer",
                        input { r#type: "checkbox", checked: *role_delete.read(), onchange: move |e| role_delete.set(e.checked()) }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium", "delete" }
                        span { class: "text-xs", "Delete posts" }
                    }
                    label { class: "flex items-center gap-1.5 cursor-pointer",
                        input { r#type: "checkbox", checked: *role_close.read(), onchange: move |e| role_close.set(e.checked()) }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium", "close" }
                        span { class: "text-xs", "Close/lock topics" }
                    }
                    label { class: "flex items-center gap-1.5 cursor-pointer",
                        input { r#type: "checkbox", checked: *role_pin.read(), onchange: move |e| role_pin.set(e.checked()) }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium", "pin" }
                        span { class: "text-xs", "Pin topics" }
                    }
                    label { class: "flex items-center gap-1.5 cursor-pointer",
                        input { r#type: "checkbox", checked: *role_move.read(), onchange: move |e| role_move.set(e.checked()) }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium", "move" }
                        span { class: "text-xs", "Move topics" }
                    }
                }
                div { class: "w-full",
                    p { class: "text-xs text-text-muted mb-1",
                        "Powers apply to these sections and their subsections. No selection = whole board."
                    }
                    div { class: "max-h-32 overflow-y-auto border border-border rounded p-2 space-y-1",
                        if scope_options.is_empty() {
                            p { class: "text-xs text-text-muted", "No sections yet." }
                        }
                        for (scope_id, scope_name) in scope_options.iter() {
                            {
                                let scope_id = *scope_id;
                                let checked = role_scope.read().contains(&scope_id);
                                rsx! {
                                    label { key: "{scope_id:?}", class: "flex items-center gap-2 text-xs text-text-muted",
                                        input {
                                            r#type: "checkbox",
                                            checked: checked,
                                            onchange: move |e| {
                                                let mut selected = role_scope.read().clone();
                                                if e.checked() {
                                                    if !selected.contains(&scope_id) { selected.push(scope_id); }
                                                } else {
                                                    selected.retain(|id| *id != scope_id);
                                                }
                                                role_scope.set(selected);
                                            },
                                        }
                                        "{scope_name}"
                                    }
                                }
                            }
                        }
                    }
                }
                button {
                    r#type: "button",
                    class: "px-3 py-2 bg-accent hover:bg-accent/80 text-white text-sm rounded-lg",
                    onclick: move |_| {
                        let name = role_name.read().clone();
                        let manages = *role_manages.read();
                        let distributes = *role_distributes.read();
                        let edit = *role_edit.read();
                        let delete = *role_delete.read();
                        let close = *role_close.read();
                        let pin = *role_pin.read();
                        let move_posts = *role_move.read();
                        let scope = role_scope.read().clone();
                        match access::create_role(
                            name, manages, distributes, edit, delete, close, pin, move_posts,
                            scope,
                        ) {
                            Ok(()) => {
                                role_name.set(String::new());
                                role_manages.set(false);
                                role_distributes.set(false);
                                role_edit.set(false);
                                role_delete.set(false);
                                role_close.set(false);
                                role_pin.set(false);
                                role_move.set(false);
                                role_scope.set(Vec::new());
                                error.set(None);
                            }
                            Err(e) => error.set(Some(e)),
                        }
                    },
                    "Create"
                }
            }
        }

        if roles.is_empty() {
            p { class: "text-text-muted text-sm", "No roles yet." }
        } else {
            div { class: "space-y-2",
                for role in roles.iter() {
                    {
                        let role_id = role.role.id;
                        let role_name = role.role.name.clone();
                        let manages = role.role.can_manage_access;
                        let distributes = role.role.can_distribute_keys;
                        let can_edit_posts = role.role.can_edit_posts;
                        let can_delete_posts = role.role.can_delete_posts;
                        let can_close_posts = role.role.can_close_posts;
                        let can_pin_posts = role.role.can_pin_posts;
                        let can_move_posts = role.role.can_move_posts;
                        let role_scope_ids = role.role.scope.clone();
                        let scope_label = if role_scope_ids.is_empty() {
                            "whole board".to_string()
                        } else {
                            role_scope_ids
                                .iter()
                                .filter_map(|id| {
                                    scope_options
                                        .iter()
                                        .find(|(scope_id, _)| scope_id == id)
                                        .map(|(_, name)| name.clone())
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        let assigned = data.board_state.roles.members_of_role(&role_id);
                        rsx! {
                            div { class: "bg-surface rounded-lg p-3",
                                div { class: "flex flex-wrap items-center gap-1.5 mb-2",
                                    span { class: "text-text font-medium mr-1", "{role_name}" }
                                    if manages {
                                        span {
                                            class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                                            title: "Can create invite links & assign roles",
                                            "invites & roles"
                                        }
                                    }
                                    if distributes {
                                        span {
                                            class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                                            title: "Can share restricted-section keys (when owner is offline)",
                                            "shares section keys"
                                        }
                                    }
                                    for (enabled, label, tooltip) in [
                                        (can_edit_posts, "edit", "Can edit posts"),
                                        (can_delete_posts, "delete", "Can delete posts"),
                                        (can_close_posts, "close", "Can close/lock topics"),
                                        (can_pin_posts, "pin", "Can pin topics"),
                                        (can_move_posts, "move", "Can move topics"),
                                        (role.role.can_manage_trash, "trash", "Can view and restore trashed items"),
                                        (role.role.can_attach_images, "images", "Can attach images to posts"),
                                        (role.role.can_retire_images, "retire", "Can retire images board-wide"),
                                    ] {
                                        if enabled {
                                            span {
                                                class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                                                title: "{tooltip}",
                                                "{label}"
                                            }
                                        }
                                    }
                                    span { class: "text-xs text-text-muted",
                                        "{assigned.len()} members"
                                    }
                                    if can_define_roles {
                                        div { class: "ml-auto flex items-center gap-2 text-xs text-text-muted",
                                            for (label, enabled, idx) in [
                                                ("edit", can_edit_posts, 0u8),
                                                ("delete", can_delete_posts, 1u8),
                                                ("close", can_close_posts, 2u8),
                                                ("pin", can_pin_posts, 3u8),
                                                ("move", can_move_posts, 4u8),
                                            ] {
                                                {
                                                    let scope = role_scope_ids.clone();
                                                    rsx! {
                                                        label { class: "flex items-center gap-1",
                                                            input {
                                                                r#type: "checkbox",
                                                                checked: enabled,
                                                                onchange: move |evt| {
                                                                    let edit = if idx == 0 { evt.checked() } else { can_edit_posts };
                                                                    let delete = if idx == 1 { evt.checked() } else { can_delete_posts };
                                                                    let close = if idx == 2 { evt.checked() } else { can_close_posts };
                                                                    let pin = if idx == 3 { evt.checked() } else { can_pin_posts };
                                                                    let move_posts = if idx == 4 { evt.checked() } else { can_move_posts };
                                                                    crate::util::feedback::submit(access::update_role_moderation(
                                                                        role_id, edit, delete, close, pin,
                                                                        move_posts, scope.clone(),
                                                                    ), "Role updated");
                                                                },
                                                            }
                                                            "{label}"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if can_define_roles {
                                        div { class: "ml-auto flex items-center gap-1",
                                            label {
                                                class: "flex items-center gap-1 text-xs text-text-muted",
                                                title: "Allow this role's members to distribute the keys of restricted categories to new members. The owner can always do it.",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: distributes,
                                                    onchange: move |evt| {
                                                        crate::util::feedback::submit(access::set_role_can_distribute_keys(
                                                            role_id,
                                                            evt.checked(),
                                                        ), "Role updated");
                                                    },
                                                }
                                                "keys"
                                            }
                                            InfoHint {
                                                text: "Allow this role's members to distribute the keys of restricted categories to new members. The owner can always do it.".to_string(),
                                            }
                                            label {
                                                class: "flex items-center gap-1 text-xs text-text-muted",
                                                title: "Members with this role can see and restore trashed items. Permanent purge stays with the owner and admins.",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: role.role.can_manage_trash,
                                                    onchange: move |evt| {
                                                        crate::util::feedback::submit(access::set_role_can_manage_trash(
                                                            role_id,
                                                            evt.checked(),
                                                        ), "Role updated");
                                                    },
                                                }
                                                "trash"
                                            }
                                            InfoHint {
                                                text: "Members with this role can see and restore trashed items. Permanent purge stays with the owner and admins.".to_string(),
                                            }
                                            label {
                                                class: "flex items-center gap-1 text-xs text-text-muted",
                                                title: "Members with this role can attach images to posts. A section that forbids images still wins.",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: role.role.can_attach_images,
                                                    onchange: move |evt| {
                                                        crate::util::feedback::submit(access::set_role_can_attach_images(
                                                            role_id,
                                                            evt.checked(),
                                                        ), "Role updated");
                                                    },
                                                }
                                                "images"
                                            }
                                            InfoHint {
                                                text: "Members with this role can attach images to posts. A section that forbids images still wins.".to_string(),
                                            }
                                            label {
                                                class: "flex items-center gap-1 text-xs text-text-muted",
                                                title: "Members with this role can retire an image for the whole board, including images uploaded by others.",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: role.role.can_retire_images,
                                                    onchange: move |evt| {
                                                        crate::util::feedback::submit(access::set_role_can_retire_images(
                                                            role_id,
                                                            evt.checked(),
                                                        ), "Role updated");
                                                    },
                                                }
                                                "retire"
                                            }
                                            InfoHint {
                                                text: "Members with this role can retire an image for the whole board, including images uploaded by others.".to_string(),
                                            }
                                        }
                                        {
                                            let role_name_for_delete = role_name.clone();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "text-xs text-red-400 hover:bg-red-500/10 rounded px-2 py-1",
                                                    onclick: move |_| {
                                                        let name = role_name_for_delete.clone();
                                                        crate::components::confirm_modal::ask_confirm(
                                                            "Delete role?",
                                                            format!(
                                                                "Delete the role \"{name}\"? Members assigned to this role will lose its permissions and section access."
                                                            ),
                                                            "Delete role",
                                                            move || {
                                                                crate::util::feedback::submit(access::remove_role(role_id), "Role removed");
                                                            },
                                                        );
                                                    },
                                                    "Delete role"
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "flex flex-wrap gap-1 mb-2",
                                    for member_id in assigned.iter() {
                                        {
                                            let mid = *member_id;
                                            rsx! {
                                                span { class: "flex items-center gap-1 bg-panel rounded px-2 py-0.5 text-xs text-text-muted",
                                                    "{nickname_of(&data, mid)}"
                                                    button {
                                                        r#type: "button",
                                                        class: "text-red-400",
                                                        onclick: move |_| { crate::util::feedback::submit(access::set_role_member(role_id, mid, false), "Member updated"); },
                                                        "×"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if can_define_roles {
                                    div { class: "mt-2 text-xs text-text-muted",
                                        details {
                                            summary { class: "cursor-pointer select-none", "Scope: {scope_label}" }
                                            div { class: "mt-2 max-h-40 overflow-y-auto border border-border rounded p-2 space-y-1",
                                                p { class: "text-xs text-text-muted", "No selection = whole board." }
                                                for (scope_id, scope_name) in scope_options.iter() {
                                                    {
                                                        let id = *scope_id;
                                                        let checked = role_scope_ids.contains(&id);
                                                        let current_scope = role_scope_ids.clone();
                                                        rsx! {
                                                            label { key: "{id:?}", class: "flex items-center gap-2 text-xs text-text-muted",
                                                                input {
                                                                    r#type: "checkbox",
                                                                    checked: checked,
                                                                    onchange: move |evt| {
                                                                        let mut selected = current_scope.clone();
                                                                        if evt.checked() {
                                                                            if !selected.contains(&id) { selected.push(id); }
                                                                        } else {
                                                                            selected.retain(|entry| *entry != id);
                                                                        }
                                                                        crate::util::feedback::submit(access::update_role_moderation(
                                                                            role_id,
                                                                            can_edit_posts,
                                                                            can_delete_posts,
                                                                            can_close_posts,
                                                                            can_pin_posts,
                                                                            can_move_posts,
                                                                            selected,
                                                                        ), "Role updated");
                                                                    },
                                                                }
                                                                "{scope_name}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                {
                                    let founding_owner_id = MemberId::from(&data.owner_vk);
                                    let current_owner_id = data.current_owner_id();
                                    let assignable: Vec<(MemberId, String, String)> = members
                                        .iter()
                                        .copied()
                                        .filter(|id| {
                                            *id != founding_owner_id
                                                && *id != current_owner_id
                                                && (!is_owner || *id != self_id)
                                                && !assigned.contains(id)
                                        })
                                        .map(|id| (id, nickname_of(&data, id), id.to_string()))
                                        .collect();
                                    let query_raw = assign_search
                                        .read()
                                        .get(&role_id)
                                        .cloned()
                                        .unwrap_or_default();
                                    let query = query_raw.trim().to_lowercase();
                                    let matches: Vec<(MemberId, String, String, bool)> = if query.is_empty() {
                                        Vec::new()
                                    } else {
                                        assignable
                                            .iter()
                                            .filter_map(|(id, name, id_str)| {
                                                let name_match = name.to_lowercase().contains(&query);
                                                let id_match = id_str.to_lowercase().contains(&query);
                                                if name_match || id_match {
                                                    // Show short `first4...last4` when searching by username;
                                                    // show full ID only when query matches ID specifically.
                                                    let show_full_id = id_match && !name_match;
                                                    Some((*id, name.clone(), id_str.clone(), show_full_id))
                                                } else {
                                                    None
                                                }
                                            })
                                            .take(8)
                                            .collect()
                                    };
                                    rsx! {
                                        if assignable.is_empty() {
                                            p { class: "text-xs text-text-muted mt-2",
                                                "No unassigned members available to add to this role."
                                            }
                                        } else {
                                            div { class: "mt-2 space-y-1.5",
                                                input {
                                                    r#type: "text",
                                                    class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded text-sm text-text placeholder-text-muted",
                                                    placeholder: "Assign member: search by name or ID…",
                                                    value: "{query_raw}",
                                                    oninput: move |evt| {
                                                        let val = evt.value();
                                                        assign_search.with_mut(|map| {
                                                            if val.is_empty() {
                                                                map.remove(&role_id);
                                                            } else {
                                                                map.insert(role_id, val);
                                                            }
                                                        });
                                                    },
                                                }
                                                if !query.is_empty() {
                                                    if matches.is_empty() {
                                                        p { class: "text-xs text-text-muted px-1",
                                                            "No matching unassigned members."
                                                        }
                                                    } else {
                                                        div { class: "max-h-40 overflow-y-auto border border-border rounded bg-panel divide-y divide-border/50",
                                                            for (mid, mname, mid_str, show_full_id) in matches.iter() {
                                                                {
                                                                    let mid = *mid;
                                                                    let id_label = if *show_full_id {
                                                                        mid_str.clone()
                                                                    } else {
                                                                        crate::util::format_short_member_id(mid_str)
                                                                    };
                                                                    rsx! {
                                                                        div { class: "flex items-center justify-between gap-2 px-2.5 py-1.5 text-xs",
                                                                            div { class: "min-w-0 flex-1",
                                                                                span { class: "text-text font-medium mr-1.5", "{mname}" }
                                                                                span {
                                                                                    class: "font-mono text-text-muted break-all",
                                                                                    title: "{mid_str}",
                                                                                    "{id_label}"
                                                                                }
                                                                            }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "px-2.5 py-1 bg-accent hover:bg-accent/80 text-white text-xs rounded flex-shrink-0",
                                                                                onclick: move |_| {
                                                                                    match access::set_role_member(role_id, mid, true) {
                                                                                        Ok(()) => {
                                                                                            assign_search.with_mut(|map| {
                                                                                                map.remove(&role_id);
                                                                                            });
                                                                                            error.set(None);
                                                                                        }
                                                                                        Err(e) => error.set(Some(e)),
                                                                                    }
                                                                                },
                                                                                "Add"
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
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn InviteLinksSection() -> Element {
    let board = use_memo(move || current_board());
    let mut link_role = use_signal(String::new);
    let mut link_max = use_signal(String::new);
    let mut link_label = use_signal(String::new);
    let mut link_includes_keys = use_signal(|| false);
    let mut created_link = use_signal(|| None::<(String, String, bool, usize)>);
    let mut copied = use_signal(|| false);
    let mut editing_label = use_signal(|| None::<plaza_core::board_state::invites::TokenId>);
    let mut label_edit = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);

    let Some(data) = board.read().clone() else {
        return rsx! {};
    };
    let is_owner = data.is_active_owner();
    let self_id = MemberId::from(&data.self_sk.verifying_key());
    let can_manage = is_owner || crate::board_data::can_manage_access(&data.board_state, self_id);
    if !can_manage {
        return rsx! {
            div { class: "bg-surface rounded-lg p-4",
                p { class: "text-text-muted text-sm",
                    "Only the board owner and members with the access-management role can create invite links."
                }
            }
        };
    }

    let roles: Vec<_> = data
        .board_state
        .roles
        .roles
        .iter()
        .filter(|r| !r.role.deleted)
        .cloned()
        .collect();
    let has_restricted_categories = !data.restricted_categories().is_empty();
    let roles_url = format!(
        "/board/{}/admin/roles",
        bs58::encode(data.owner_vk.as_bytes()).into_string()
    );
    let tokens = data
        .board_state
        .invites
        .active_tokens()
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();

    rsx! {
        if let Some(err) = error.read().as_ref() {
            div { class: "bg-red-500/10 border border-red-500/30 rounded-lg p-3 mb-3 text-icon-danger text-sm",
                "{err}"
            }
        }

        if roles.is_empty() {
            div { class: "bg-surface border border-border rounded-lg p-4 mb-3 space-y-2.5",
                p { class: "text-sm font-medium text-text",
                    "Create at least one role first"
                }
                p { class: "text-xs sm:text-sm text-text-muted",
                    "Every invite link assigns a role to people who join with it. You need to define at least one role before generating invite links."
                }
                button {
                    r#type: "button",
                    class: "inline-flex items-center gap-1.5 px-3.5 py-2 bg-accent hover:bg-accent/80 text-white text-sm font-medium rounded-lg transition-colors",
                    onclick: move |_| {
                        if let Some(win) = web_sys::window() {
                            let _ = win.location().set_hash(&roles_url);
                        }
                    },
                    "Go to Roles →"
                }
            }
        } else {
        div { class: "bg-surface rounded-lg p-3 mb-3 flex flex-wrap items-center gap-2",
            select {
                class: "flex-1 min-w-40 px-3 py-2 bg-panel border border-border rounded-lg text-text text-sm",
                value: "{link_role}",
                onchange: move |evt| link_role.set(evt.value()),
                option { value: "", "Choose a role" }
                for role in roles.iter() {
                    option {
                        value: "{bs58::encode(role.role.id).into_string()}",
                        "{role.role.name}"
                    }
                }
            }
            input {
                class: "w-32 px-3 py-2 bg-panel border border-border rounded-lg text-text text-sm",
                placeholder: "Max uses (blank = ∞)",
                value: "{link_max}",
                oninput: move |evt| link_max.set(evt.value()),
            }
            input {
                class: "flex-1 min-w-40 px-3 py-2 bg-panel border border-border rounded-lg text-text text-sm",
                placeholder: "Label (e.g. Twitter, forum, October)",
                maxlength: "80",
                value: "{link_label}",
                oninput: move |evt| link_label.set(evt.value()),
            }
            if has_restricted_categories {
                div { class: "flex items-center gap-1 w-full",
                    label {
                        class: "flex items-center gap-2 text-sm text-text-muted",
                        input {
                            r#type: "checkbox",
                            checked: *link_includes_keys.read(),
                            onchange: move |evt| link_includes_keys.set(evt.checked()),
                        }
                        "Embed restricted-section decryption keys in the link (works while key holders are offline)"
                    }
                    InfoHint {
                        text: "Includes the decryption keys of restricted sections this role can read directly inside the invite link. New members can read them immediately even if no key holder is online, but anyone who gets this link can read those sections.".to_string(),
                    }
                }
            }
            button {
                r#type: "button",
                class: "px-3 py-2 bg-accent hover:bg-accent/80 text-white text-sm rounded-lg",
                onclick: move |_| {
                    let role_text = link_role.read().clone();
                    let Some(role_id) = role_id_of(&role_text) else {
                        error.set(Some("Choose a role for the link".to_string()));
                        return;
                    };
                    let max = link_max.read().trim().parse::<u32>().ok();
                    let include_keys = has_restricted_categories && *link_includes_keys.read();
                    let label = link_label.read().clone();
                    match access::create_invite_link(role_id, max, include_keys, label) {
                        Ok(link) => {
                            let key_count = access::JoinLink::decode(&link)
                                .map(|parsed| parsed.category_keys.len())
                                .unwrap_or(0);
                            let url = full_join_link(&link);
                            created_link.set(Some((link, url, include_keys, key_count)));
                            copied.set(false);
                            link_label.set(String::new());
                            error.set(None);
                        }
                        Err(e) => error.set(Some(e)),
                    }
                },
                "Create link"
            }
        }
        }

        if let Some((_link, url, includes_keys, key_count)) = created_link.read().as_ref() {
            div { class: "bg-panel border border-accent/40 rounded-lg p-3 mb-3",
                p { class: "text-sm text-text mb-1",
                    "New link. Copy it now: the board stores the token, not the link."
                }
                if *includes_keys {
                    p { class: "text-xs text-yellow-400 mb-2",
                        "This link carries {key_count} category key(s). Treat it as a stronger secret than a link without keys."
                    }
                }
                div { class: "flex items-center gap-2",
                    input {
                        class: "flex-1 px-2 py-1 bg-surface border border-border rounded text-xs font-mono text-text",
                        readonly: true,
                        value: "{url}",
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1 bg-surface hover:bg-surface-hover text-text text-xs rounded",
                        onclick: {
                            let link = url.clone();
                            move |_| {
                                crate::util::copy_to_clipboard(&link);
                                copied.set(true);
                            }
                        },
                        if *copied.read() { "Copied!" } else { "Copy" }
                    }
                }
            }
        }

        p { class: "text-text-muted text-xs mb-2",
            "The full link is shown only right after you create it. The board stores the token, not the link: if you lose a link, revoke it and create a new one."
        }

        if tokens.is_empty() {
            p { class: "text-text-muted text-sm", "No invite links yet." }
        } else {
            div { class: "space-y-2",
                for token in tokens.iter() {
                    {
                        let token_id = token.id;
                        let token_code = bs58::encode(token_id).into_string();
                        let short_id = token_code.chars().take(8).collect::<String>();
                        let role_name = data.board_state.roles.role(&token.role_id)
                            .map(|r| r.name.clone())
                            .unwrap_or_else(|| "(role deleted)".to_string());
                        let mut merged_members = data.board_state.members.clone();
                        crate::components::app::member_contract::apply_to_members(
                            data.owner_vk,
                            &data.board_state,
                            &mut merged_members,
                        );
                        let uses = plaza_core::board_state::invites::members_joined_via(
                            &merged_members.members,
                            &token_id,
                        ).len();
                        let max_text = token.max_uses
                            .map(|m| m.to_string())
                            .unwrap_or_else(|| "∞".to_string());
                        let label = if token.label.is_empty() {
                            "No label".to_string()
                        } else {
                            token.label.clone()
                        };
                        let label_for_edit = label.clone();
                        let created = format_created_at(token.created_at);
                        let includes_keys = token.includes_category_keys;
                        let editing_this = *editing_label.read() == Some(token_id);
                        rsx! {
                            div {
                                class: "bg-surface rounded-lg p-3",
                                title: "Link {token_code}: the board stores only this token, not the URL with its signing key.",
                                div { class: "flex items-start gap-3",
                                    div { class: "flex-1 min-w-0",
                                        div { class: "flex items-center gap-2 flex-wrap",
                                            p { class: "text-text text-sm font-medium", "{label}" }
                                            if includes_keys {
                                                span {
                                                    class: "text-[10px] px-2 py-0.5 rounded-full bg-yellow-500/10 text-yellow-400 border border-yellow-500/30",
                                                    title: "This link carried category keys when it was created.",
                                                    "with keys"
                                                }
                                            }
                                        }
                                        p { class: "text-text-muted text-xs",
                                            "Role: {role_name}"
                                            if let Some(date) = created {
                                                span { " · created {date}" }
                                            }
                                        }
                                        p { class: "text-text-muted text-xs",
                                            "Link #{short_id} · {uses} / {max_text} uses"
                                        }
                                        if editing_this {
                                            div { class: "flex items-center gap-2 mt-2",
                                                input {
                                                    class: "flex-1 px-2 py-1 bg-panel border border-border rounded text-xs text-text",
                                                    maxlength: "80",
                                                    value: "{label_edit}",
                                                    oninput: move |evt| label_edit.set(evt.value()),
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-1 bg-accent hover:bg-accent/80 text-white text-xs rounded",
                                                    onclick: move |_| {
                                                        crate::util::feedback::submit(access::rename_invite_link(
                                                            token_id,
                                                            label_edit.read().clone(),
                                                        ), "Invite link renamed");
                                                        editing_label.set(None);
                                                    },
                                                    "Save"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-1 bg-panel text-text-muted text-xs rounded",
                                                    onclick: move |_| editing_label.set(None),
                                                    "Cancel"
                                                }
                                            }
                                        }
                                    }
                                    div { class: "flex items-center gap-1 flex-shrink-0",
                                        button {
                                            r#type: "button",
                                            class: "text-xs text-text-muted hover:bg-surface-hover rounded px-2 py-1",
                                            onclick: move |_| {
                                                label_edit.set(label_for_edit.clone());
                                                editing_label.set(Some(token_id));
                                            },
                                            "Rename"
                                        }
                                        {
                                            let invite_label = label.clone();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "text-xs text-red-400 hover:bg-red-500/10 rounded px-2 py-1",
                                                    onclick: move |_| {
                                                        let name = invite_label.clone();
                                                        crate::components::confirm_modal::ask_confirm(
                                                            "Revoke invite link?",
                                                            format!(
                                                                "Revoke the invite link \"{name}\"? Anyone who tries to use this link afterward will no longer be able to join."
                                                            ),
                                                            "Revoke link",
                                                            move || {
                                                                crate::util::feedback::submit(access::revoke_invite_link(token_id), "Invite link revoked");
                                                            },
                                                        );
                                                    },
                                                    "Revoke"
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
}

