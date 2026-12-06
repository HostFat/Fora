//! Roles and invite links, shown as separate tabs in the admin view.

use fora_core::sort::CompactSort;
use crate::board_data::BoardData;
use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::i18n::{t, tf};
use crate::util::access;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::roles::RoleId;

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
    let board = use_memo(current_board);
    let mut role_name = use_signal(String::new);
    let mut role_manages = use_signal(|| false);
    let mut role_distributes = use_signal(|| false);
    let mut role_delete = use_signal(|| false);
    let mut role_scope = use_signal(Vec::<fora_core::board_state::message::MessageId>::new);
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
                    {t("Only the forum owner and members with the access-management role can manage roles.")}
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
    let mut scope_entries: Vec<_> = data
        .board_state
        .sections
        .sections
        .iter()
        .filter(|entry| !entry.section.deleted)
        .collect();
    scope_entries.compact_sort_by_key(|entry| entry.section.display_order_key());
    let scope_options: Vec<(fora_core::board_state::message::MessageId, String)> = scope_entries
        .into_iter()
        .map(|entry| {
            let name = crate::components::app::topic_contract::section_name(&data, &entry.section.id)
                .unwrap_or_else(|| entry.section.name.clone());
            let label = if entry.section.is_group {
                tf("{name} (group)", &[("name", &name)])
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
                    id: "roles-new-role-name",
                    name: "role_name",
                    aria_label: t("New role name"),
                    class: "flex-1 min-w-40 px-3 py-2 bg-panel border border-border rounded-lg text-text placeholder-text-muted",
                    placeholder: t("New role name"),
                    value: "{role_name}",
                    oninput: move |evt| role_name.set(evt.value()),
                }
                div { class: "flex items-center gap-1.5 flex-wrap",
                    label {
                        class: "flex items-center gap-2 text-sm text-text-muted cursor-pointer",
                        title: t("Members with this role can create/revoke invite links and assign roles to other members."),
                        input {
                            id: "roles-new-manages",
                            name: "role_manages",
                            r#type: "checkbox",
                            checked: *role_manages.read(),
                            onchange: move |evt| role_manages.set(evt.checked()),
                        }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                            {t("invites & roles")}
                        }
                        span { {t("Can create invite links & assign roles")} }
                    }
                    InfoHint {
                        text: t("Members with this role can create/revoke invite links and assign roles to other members (only the owner can define or delete roles)."),
                    }
                }
                div { class: "flex items-center gap-1.5 flex-wrap",
                    label {
                        class: "flex items-center gap-2 text-sm text-text-muted cursor-pointer",
                        title: t("Members with this role automatically share restricted-section decryption keys with authorized members even when the owner is offline."),
                        input {
                            id: "roles-new-distributes",
                            name: "role_distributes",
                            r#type: "checkbox",
                            checked: *role_distributes.read(),
                            onchange: move |evt| role_distributes.set(evt.checked()),
                        }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                            {t("shares section keys")}
                        }
                        span { {t("Can share restricted-section keys (when owner is offline)")} }
                    }
                    InfoHint {
                        text: t("Members with this role automatically share restricted-section decryption keys with authorized members even when the owner is offline."),
                    }
                }
                div { class: "w-full flex flex-wrap items-center gap-3 text-sm text-text-muted",
                    label { class: "flex items-center gap-1.5 cursor-pointer",
                        input { id: "roles-new-delete", name: "role_delete", r#type: "checkbox", checked: *role_delete.read(), onchange: move |e| role_delete.set(e.checked()) }
                        span { class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium", {t("delete")} }
                        span { class: "text-xs", {t("Delete & approve posts")} }
                    }
                    span { class: "text-[11px] text-text-muted",
                        {t("Edit, close, pin, and move are currently owner-only. Trash and image permissions can be configured under Edit permissions after creating the role.")}
                    }
                }
                div { class: "w-full",
                    p { class: "text-xs text-text-muted mb-1",
                        {t("Powers apply to these sections and their subsections. No selection = whole forum.")}
                    }
                    div { class: "max-h-32 overflow-y-auto border border-border rounded p-2 space-y-1",
                        if scope_options.is_empty() {
                            p { class: "text-xs text-text-muted", {t("No sections yet.")} }
                        }
                        for (scope_id, scope_name) in scope_options.iter() {
                            {
                                let scope_id = *scope_id;
                                let checked = role_scope.read().contains(&scope_id);
                                rsx! {
                                    label { key: "{scope_id}", class: "flex items-center gap-2 text-xs text-text-muted",
                                        input {
                                            id: "roles-new-scope-{scope_id}",
                                            name: "role_scope",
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
                        let delete = *role_delete.read();
                        let scope = role_scope.read().clone();
                        match access::create_role(
                            name, manages, distributes, false, delete, false, false, false,
                            scope,
                        ) {
                            Ok(()) => {
                                role_name.set(String::new());
                                role_manages.set(false);
                                role_distributes.set(false);
                                role_delete.set(false);
                                role_scope.set(Vec::new());
                                error.set(None);
                            }
                            Err(e) => error.set(Some(e)),
                        }
                    },
                    {t("Create")}
                }
            }
        }

        if roles.is_empty() {
            p { class: "text-text-muted text-sm", {t("No roles yet.")} }
        } else {
            div { class: "space-y-2",
                for role in roles.iter() {
                    {
                        let role_id = role.role.id;
                        let role_dom_id = bs58::encode(role_id).into_string();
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
                            t("whole forum")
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
                            div { key: "{role_dom_id}", class: "bg-surface rounded-lg p-3",
                                div { class: "flex flex-wrap items-center gap-1.5 mb-2",
                                    span { class: "text-text font-medium mr-1", "{role_name}" }
                                    if manages {
                                        span {
                                            class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                                            title: t("Can create invite links & assign roles"),
                                            {t("invites & roles")}
                                        }
                                    }
                                    if distributes {
                                        span {
                                            class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                                            title: t("Can share restricted-section keys (when owner is offline)"),
                                            {t("shares section keys")}
                                        }
                                    }
                                    for (enabled, label, tooltip) in [
                                        (can_delete_posts, t("delete"), t("Can delete and approve posts")),
                                        (role.role.can_manage_trash, t("trash"), t("Can view and restore trashed items")),
                                        (role.role.can_attach_images, t("images"), t("Can attach images to posts")),
                                        (role.role.can_retire_images, t("retire"), t("Can retire images forum-wide")),
                                    ] {
                                        if enabled {
                                            span {
                                                key: "{label}",
                                                class: "px-1.5 py-0.5 rounded bg-accent/15 text-accent text-xs font-medium",
                                                title: "{tooltip}",
                                                "{label}"
                                            }
                                        }
                                    }
                                    span { class: "text-xs text-text-muted",
                                        {tf("{count} members · Scope: {scope}", &[("count", &assigned.len().to_string()), ("scope", &scope_label)])}
                                    }
                                    if can_define_roles {
                                        {
                                            let role_name_for_delete = role_name.clone();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "ml-auto text-xs text-red-400 hover:bg-red-500/10 rounded px-2 py-1",
                                                    onclick: move |_| {
                                                        let name = role_name_for_delete.clone();
                                                        crate::components::confirm_modal::ask_confirm(
                                                            t("Delete role?"),
                                                            tf(
                                                                "Delete the role \"{name}\"? Members assigned to this role will lose its permissions and section access.",
                                                                &[("name", &name)],
                                                            ),
                                                            t("Delete role"),
                                                            move || {
                                                                crate::util::feedback::submit(access::remove_role(role_id), &t("Role removed"));
                                                            },
                                                        );
                                                    },
                                                    {t("Delete role")}
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "flex flex-wrap gap-1 mb-2",
                                    for member_id in assigned.iter() {
                                        {
                                            let mid = *member_id;
                                            let member_name = nickname_of(&data, mid);
                                            rsx! {
                                                span { key: "{mid}", class: "flex items-center gap-1 bg-panel rounded px-2 py-0.5 text-xs text-text-muted",
                                                    "{member_name}"
                                                    button {
                                                        r#type: "button",
                                                        class: "text-red-400",
                                                        title: tf("Remove {name}", &[("name", &member_name)]),
                                                        aria_label: tf("Remove {name}", &[("name", &member_name)]),
                                                        onclick: move |_| { crate::util::feedback::submit(access::set_role_member(role_id, mid, false), &t("Member updated")); },
                                                        "×"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if can_define_roles {
                                    details { class: "mt-2 rounded-lg border border-border/60 bg-panel/50 px-3 py-2 text-xs text-text-muted",
                                        summary { class: "cursor-pointer select-none font-medium text-text hover:text-accent",
                                            {t("Edit permissions")}
                                        }
                                        div { class: "mt-2.5 space-y-3",
                                            div { class: "flex flex-wrap items-center gap-x-3 gap-y-2",
                                                {
                                                    let scope_for_del = role_scope_ids.clone();
                                                    rsx! {
                                                        label {
                                                            class: "flex items-center gap-1.5 cursor-pointer",
                                                            title: t("Can delete posts and approve/reject pending posts in scoped sections."),
                                                            input {
                                                                id: "role-edit-delete-{role_dom_id}",
                                                                name: "role_edit_delete",
                                                                r#type: "checkbox",
                                                                checked: can_delete_posts,
                                                                onchange: move |evt| {
                                                                    crate::util::feedback::submit(access::update_role_moderation(
                                                                        role_id,
                                                                        can_edit_posts,
                                                                        evt.checked(),
                                                                        can_close_posts,
                                                                        can_pin_posts,
                                                                        can_move_posts,
                                                                        scope_for_del.clone(),
                                                                    ), &t("Role updated"));
                                                                },
                                                            }
                                                            {t("delete")}
                                                        }
                                                    }
                                                }
                                                div { class: "inline-flex items-center gap-1",
                                                    label {
                                                        class: "flex items-center gap-1.5 cursor-pointer",
                                                        title: t("Allow this role's members to distribute the keys of restricted sections to new members. The owner can always do it."),
                                                        input {
                                                            id: "role-edit-distributes-{role_dom_id}",
                                                            name: "role_edit_distributes",
                                                            r#type: "checkbox",
                                                            checked: distributes,
                                                            onchange: move |evt| {
                                                                crate::util::feedback::submit(access::set_role_can_distribute_keys(
                                                                    role_id,
                                                                    evt.checked(),
                                                                ), &t("Role updated"));
                                                            },
                                                        }
                                                        {t("shares section keys")}
                                                    }
                                                    InfoHint {
                                                        text: t("Allow this role's members to distribute the keys of restricted sections to new members. The owner can always do it."),
                                                    }
                                                }
                                                div { class: "inline-flex items-center gap-1",
                                                    label {
                                                        class: "flex items-center gap-1.5 cursor-pointer",
                                                        title: t("Members with this role can see and restore trashed items. Permanent purge stays with the owner and admins."),
                                                        input {
                                                            id: "role-edit-trash-{role_dom_id}",
                                                            name: "role_edit_trash",
                                                            r#type: "checkbox",
                                                            checked: role.role.can_manage_trash,
                                                            onchange: move |evt| {
                                                                crate::util::feedback::submit(access::set_role_can_manage_trash(
                                                                    role_id,
                                                                    evt.checked(),
                                                                ), &t("Role updated"));
                                                            },
                                                        }
                                                        {t("trash")}
                                                    }
                                                    InfoHint {
                                                        text: t("Members with this role can see and restore trashed items. Permanent purge stays with the owner and admins."),
                                                    }
                                                }
                                                div { class: "inline-flex items-center gap-1",
                                                    label {
                                                        class: "flex items-center gap-1.5 cursor-pointer",
                                                        title: t("Members with this role can attach images to posts. A section that forbids images still wins."),
                                                        input {
                                                            id: "role-edit-images-{role_dom_id}",
                                                            name: "role_edit_images",
                                                            r#type: "checkbox",
                                                            checked: role.role.can_attach_images,
                                                            onchange: move |evt| {
                                                                crate::util::feedback::submit(access::set_role_can_attach_images(
                                                                    role_id,
                                                                    evt.checked(),
                                                                ), &t("Role updated"));
                                                            },
                                                        }
                                                        {t("images")}
                                                    }
                                                    InfoHint {
                                                        text: t("Members with this role can attach images to posts. A section that forbids images still wins."),
                                                    }
                                                }
                                                div { class: "inline-flex items-center gap-1",
                                                    label {
                                                        class: "flex items-center gap-1.5 cursor-pointer",
                                                        title: t("Members with this role can retire an image for the whole forum, including images uploaded by others."),
                                                        input {
                                                            id: "role-edit-retire-{role_dom_id}",
                                                            name: "role_edit_retire",
                                                            r#type: "checkbox",
                                                            checked: role.role.can_retire_images,
                                                            onchange: move |evt| {
                                                                crate::util::feedback::submit(access::set_role_can_retire_images(
                                                                    role_id,
                                                                    evt.checked(),
                                                                ), &t("Role updated"));
                                                            },
                                                        }
                                                        {t("retire")}
                                                    }
                                                    InfoHint {
                                                        text: t("Members with this role can retire an image for the whole forum, including images uploaded by others."),
                                                    }
                                                }
                                            }
                                            p { class: "text-[11px] text-text-muted",
                                                {t("Editing others' posts and closing, pinning, or moving topics are currently owner-only.")}
                                            }
                                            div { class: "space-y-1",
                                                p { class: "text-xs font-medium text-text", {tf("Scope: {scope}", &[("scope", &scope_label)])} }
                                                div { class: "max-h-40 overflow-y-auto border border-border rounded p-2 space-y-1 bg-surface/50",
                                                    p { class: "text-[11px] text-text-muted", {t("No selection = whole forum.")} }
                                                    for (scope_id, scope_name) in scope_options.iter() {
                                                        {
                                                            let id = *scope_id;
                                                            let checked = role_scope_ids.contains(&id);
                                                            let current_scope = role_scope_ids.clone();
                                                            rsx! {
                                                                label { key: "{id}", class: "flex items-center gap-2 text-xs text-text-muted",
                                                                    input {
                                                                        id: "role-edit-scope-{role_dom_id}-{id}",
                                                                        name: "role_edit_scope",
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
                                                                            ), &t("Role updated"));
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
                                                {t("No unassigned members available to add to this role.")}
                                            }
                                        } else {
                                            div { class: "mt-2 space-y-1.5",
                                                input {
                                                    id: "role-assign-search-{role_dom_id}",
                                                    name: "role_assign_search",
                                                    aria_label: t("Assign member: search by name or ID…"),
                                                    r#type: "text",
                                                    class: "w-full px-2.5 py-1.5 bg-panel border border-border rounded text-sm text-text placeholder-text-muted",
                                                    placeholder: t("Assign member: search by name or ID…"),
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
                                                            {t("No matching unassigned members.")}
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
                                                                                {t("Add")}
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
    let board = use_memo(current_board);
    let mut link_role = use_signal(String::new);
    let mut link_max = use_signal(String::new);
    let mut link_label = use_signal(String::new);
    let mut link_includes_keys = use_signal(|| false);
    let mut created_link = use_signal(|| None::<(String, String, bool, usize)>);
    let mut copied = use_signal(|| false);
    let mut editing_label = use_signal(|| None::<fora_core::board_state::invites::TokenId>);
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
                    {t("Only the forum owner and members with the access-management role can create invite links.")}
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
        "/forum/{}/admin/roles",
        bs58::encode(data.owner_vk.as_bytes()).into_string()
    );
    let tokens = data
        .board_state
        .invites
        .active_tokens()
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let mut merged_members = data.board_state.members.clone();
    if !tokens.is_empty() {
        crate::components::app::member_contract::apply_to_members(
            data.owner_vk,
            &data.board_state,
            &mut merged_members,
        );
    }

    let is_public_board = data.board_state.configuration.configuration.privacy_mode
        == fora_core::board_state::privacy::PrivacyMode::Public;
    let open_join_enabled = data.board_state.configuration.configuration.open_join_enabled;
    let board_vk = data.owner_vk;

    rsx! {
        if is_public_board {
            div { class: "mb-4",
                crate::components::board_list::board_features_field::PublicForumLinkCard {
                    board_vk,
                    open_join_enabled,
                }
            }
        }

        if let Some(err) = error.read().as_ref() {
            div { class: "bg-red-500/10 border border-red-500/30 rounded-lg p-3 mb-3 text-icon-danger text-sm",
                "{err}"
            }
        }

        if roles.is_empty() {
            div { class: "bg-surface border border-border rounded-lg p-4 mb-3 space-y-2.5",
                p { class: "text-sm font-medium text-text",
                    {t("Create at least one role first")}
                }
                p { class: "text-xs sm:text-sm text-text-muted",
                    {t("Every invite link assigns a role to people who join with it. You need to define at least one role before generating invite links.")}
                }
                button {
                    r#type: "button",
                    class: "inline-flex items-center gap-1.5 px-3.5 py-2 bg-accent hover:bg-accent/80 text-white text-sm font-medium rounded-lg transition-colors",
                    onclick: move |_| {
                        if let Some(win) = web_sys::window() {
                            let _ = win.location().set_hash(&roles_url);
                        }
                    },
                    {t("Go to Roles →")}
                }
            }
        } else {
        div { class: "bg-surface rounded-lg p-3 mb-3 flex flex-wrap items-center gap-2",
            select {
                id: "invite-link-role",
                name: "invite_link_role",
                aria_label: t("Choose a role"),
                class: "flex-1 min-w-40 px-3 py-2 bg-panel border border-border rounded-lg text-text text-sm",
                value: "{link_role}",
                onchange: move |evt| link_role.set(evt.value()),
                option { value: "", {t("Choose a role")} }
                for role in roles.iter() {
                    option {
                        value: "{bs58::encode(role.role.id).into_string()}",
                        "{role.role.name}"
                    }
                }
            }
            input {
                id: "invite-link-max-uses",
                name: "invite_link_max_uses",
                aria_label: t("Max uses (blank = ∞)"),
                class: "w-32 px-3 py-2 bg-panel border border-border rounded-lg text-text text-sm",
                placeholder: t("Max uses (blank = ∞)"),
                value: "{link_max}",
                oninput: move |evt| link_max.set(evt.value()),
            }
            input {
                id: "invite-link-label",
                name: "invite_link_label",
                aria_label: t("Label (e.g. Twitter, forum, October)"),
                class: "flex-1 min-w-40 px-3 py-2 bg-panel border border-border rounded-lg text-text text-sm",
                placeholder: t("Label (e.g. Twitter, forum, October)"),
                maxlength: "80",
                value: "{link_label}",
                oninput: move |evt| link_label.set(evt.value()),
            }
            if has_restricted_categories {
                div { class: "flex items-center gap-1 w-full",
                    label {
                        class: "flex items-center gap-2 text-sm text-text-muted",
                        input {
                            id: "invite-link-embed-keys",
                            name: "invite_link_embed_keys",
                            r#type: "checkbox",
                            checked: *link_includes_keys.read(),
                            onchange: move |evt| link_includes_keys.set(evt.checked()),
                        }
                        {t("Embed restricted-section decryption keys in the link (works while key holders are offline)")}
                    }
                    InfoHint {
                        text: t("Includes the decryption keys of restricted sections this role can read directly inside the invite link. New members can read them immediately even if no key holder is online, but anyone who gets this link can read those sections."),
                    }
                }
            }
            button {
                r#type: "button",
                class: "px-3 py-2 bg-accent hover:bg-accent/80 text-white text-sm rounded-lg",
                onclick: move |_| {
                    let role_text = link_role.read().clone();
                    let Some(role_id) = role_id_of(&role_text) else {
                        error.set(Some(t("Choose a role for the link")));
                        return;
                    };
                    let max_raw = link_max.read().trim().to_string();
                    let max = if max_raw.is_empty() {
                        None
                    } else {
                        match max_raw.parse::<u32>() {
                            Ok(n) if n >= 1 => Some(n),
                            _ => {
                                error.set(Some(t("Max uses must be a whole number of at least 1 (or leave blank for unlimited).")));
                                return;
                            }
                        }
                    };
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
                {t("Create link")}
            }
        }
        }

        if let Some((_link, url, includes_keys, key_count)) = created_link.read().as_ref() {
            div { class: "bg-panel border border-accent/40 rounded-lg p-3 mb-3",
                p { class: "text-sm text-text mb-1",
                    {t("New link. Copy it now: the forum stores the token, not the link.")}
                }
                if *includes_keys {
                    p { class: "text-xs text-yellow-400 mb-2",
                        {tf("This link carries {count} restricted-section key(s). Treat it as a stronger secret than a link without keys.", &[("count", &key_count.to_string())])}
                    }
                }
                div { class: "flex items-center gap-2",
                    input {
                        id: "invite-link-created-url",
                        name: "invite_link_url",
                        aria_label: t("Copy"),
                        class: "flex-1 min-w-0 px-2 py-1 bg-surface border border-border rounded text-xs font-mono text-text",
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
                        {if *copied.read() { t("Copied!") } else { t("Copy") }}
                    }
                }
            }
        }

        p { class: "text-text-muted text-xs mb-2",
            {t("The full link is shown only right after you create it. The forum stores the token, not the link: if you lose a link, revoke it and create a new one.")}
        }

        if tokens.is_empty() {
            p { class: "text-text-muted text-sm", {t("No invite links yet.")} }
        } else {
            div { class: "space-y-2",
                for token in tokens.iter() {
                    {
                        let token_id = token.id;
                        let token_code = bs58::encode(token_id).into_string();
                        let short_id = token_code.chars().take(8).collect::<String>();
                        let role_name = data.board_state.roles.role(&token.role_id)
                            .map(|r| r.name.clone())
                            .unwrap_or_else(|| t("(role deleted)"));
                        let uses = fora_core::board_state::invites::members_joined_via(
                            &merged_members.members,
                            &token_id,
                        ).len();
                        let max_text = token.max_uses
                            .map(|m| m.to_string())
                            .unwrap_or_else(|| "∞".to_string());
                        let label = if token.label.is_empty() {
                            t("No label")
                        } else {
                            token.label.clone()
                        };
                        let label_for_edit = token.label.clone();
                        let created = format_created_at(token.created_at);
                        let includes_keys = token.includes_category_keys;
                        let editing_this = *editing_label.read() == Some(token_id);
                        rsx! {
                            div {
                                class: "bg-surface rounded-lg p-3",
                                title: tf("Link {code}: the forum stores only this token, not the URL with its signing key.", &[("code", &token_code)]),
                                div { class: "flex items-start gap-3",
                                    div { class: "flex-1 min-w-0",
                                        div { class: "flex items-center gap-2 flex-wrap",
                                            p { class: "text-text text-sm font-medium", "{label}" }
                                            if includes_keys {
                                                span {
                                                    class: "text-[10px] px-2 py-0.5 rounded-full bg-yellow-500/10 text-yellow-400 border border-yellow-500/30",
                                                    title: t("This link carried restricted-section keys when it was created."),
                                                    {t("with keys")}
                                                }
                                            }
                                        }
                                        p { class: "text-text-muted text-xs",
                                            {tf("Role: {role}", &[("role", &role_name)])}
                                            if let Some(date) = created {
                                                span { {tf(" · created {date}", &[("date", &date)])} }
                                            }
                                        }
                                        p { class: "text-text-muted text-xs",
                                            {tf("Link #{id} · {uses} / {max} uses", &[("id", &short_id), ("uses", &uses.to_string()), ("max", &max_text)])}
                                        }
                                        if editing_this {
                                            div { class: "flex items-center gap-2 mt-2",
                                                input {
                                                    id: "invite-link-rename-{short_id}",
                                                    name: "invite_link_rename",
                                                    aria_label: t("Label (e.g. Twitter, forum, October)"),
                                                    class: "flex-1 min-w-0 px-2 py-1 bg-panel border border-border rounded text-xs text-text",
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
                                                        ), &t("Invite link renamed"));
                                                        editing_label.set(None);
                                                    },
                                                    {t("Save")}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-1 bg-panel text-text-muted text-xs rounded",
                                                    onclick: move |_| editing_label.set(None),
                                                    {t("Cancel")}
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
                                            {t("Rename")}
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
                                                            t("Revoke invite link?"),
                                                            tf(
                                                                "Revoke the invite link \"{name}\"? Anyone who tries to use this link afterward will no longer be able to join.",
                                                                &[("name", &name)],
                                                            ),
                                                            t("Revoke link"),
                                                            move || {
                                                                crate::util::feedback::submit(access::revoke_invite_link(token_id), &t("Invite link revoked"));
                                                            },
                                                        );
                                                    },
                                                    {t("Revoke")}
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

