//! The section and group creator. The fields are the ones `SectionV1` already
//! stores; the submit path is `create_section_with_options`.

use crate::components::app::topic_contract::{self, NewSection};
use crate::components::app::BOARDS;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::roles::RoleId;
use fora_core::crypto::KeySetId;

const COLORS: &[(&str, &str)] = &[
    ("#6366f1", "Indigo"),
    ("#8b5cf6", "Violet"),
    ("#ec4899", "Pink"),
    ("#ef4444", "Red"),
    ("#f97316", "Orange"),
    ("#eab308", "Yellow"),
    ("#22c55e", "Green"),
    ("#14b8a6", "Teal"),
    ("#0ea5e9", "Sky"),
    ("#6b7280", "Gray"),
];

fn color_label(hex: &str) -> String {
    match hex {
        "#6366f1" => t("Indigo"),
        "#8b5cf6" => t("Violet"),
        "#ec4899" => t("Pink"),
        "#ef4444" => t("Red"),
        "#f97316" => t("Orange"),
        "#eab308" => t("Yellow"),
        "#22c55e" => t("Green"),
        "#14b8a6" => t("Teal"),
        "#0ea5e9" => t("Sky"),
        "#6b7280" => t("Gray"),
        _ => hex.to_string(),
    }
}

/// What the pen and the structure buttons ask the modal to create.
#[derive(Clone, PartialEq)]
pub struct StructureRequest {
    pub is_group: bool,
    pub parent: Option<MessageId>,
    /// The parent is a group, so this is a section inside it.
    pub parent_is_group: bool,
    /// Keep the parent chosen by the button that opened the modal.
    pub lock_parent: bool,
}

#[component]
pub fn StructureModal(open: Signal<Option<StructureRequest>>, owner: KeySetId) -> Element {
    let mut name = use_signal(String::new);
    let mut description = use_signal(String::new);
    let mut icon = use_signal(String::new);
    let mut color = use_signal(|| "#6366f1".to_string());
    let mut group_choice = use_signal(String::new);
    let mut auto_mode = use_signal(|| "inherit".to_string());
    let mut images_allowed = use_signal(|| true);
    let mut selected_roles = use_signal(Vec::<RoleId>::new);
    let mut hidden = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut primed = use_signal(|| false);

    use_effect(move || {
        let req = open.read().clone();
        if let Some(req) = req {
            if !*primed.peek() {
                primed.set(true);
                name.set(String::new());
                description.set(String::new());
                icon.set(String::new());
                color.set("#6366f1".to_string());
                let initial_group = if !req.is_group && req.parent_is_group {
                    req.parent
                        .map(|id| bs58::encode(id.as_bytes()).into_string())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                group_choice.set(initial_group);
                auto_mode.set("inherit".to_string());
                images_allowed.set(true);
                selected_roles.set(Vec::new());
                hidden.set(false);
                error.set(None);
            }
        } else {
            primed.set(false);
        }
    });

    let Some(request) = open.read().clone() else {
        return rsx! {};
    };

    let board = BOARDS.read().map.get(&owner).cloned();
    let Some(board) = board else {
        return rsx! {};
    };
    let private_board = board.is_private();
    let roles: Vec<(RoleId, String)> = board
        .board_state
        .roles
        .roles
        .iter()
        .filter(|role| !role.role.deleted)
        .map(|role| (role.role.id, role.role.name.clone()))
        .collect();
    let mut group_entries: Vec<_> = board
        .board_state
        .sections
        .sections
        .iter()
        .filter(|entry| !entry.section.deleted && entry.section.is_group)
        .collect();
    group_entries.sort_by_key(|entry| entry.section.display_order_key());
    let groups: Vec<(MessageId, String)> = group_entries
        .into_iter()
        .map(|entry| {
            let label = topic_contract::section_name(&board, &entry.section.id)
                .unwrap_or_else(|| entry.section.name.clone());
            (entry.section.id, label)
        })
        .collect();
    let parent_label = request.parent.and_then(|id| topic_contract::section_name(&board, &id));
    let title = if request.is_group {
        t("Create Group")
    } else if request.lock_parent && request.parent.is_some() && !request.parent_is_group {
        t("Create Subsection")
    } else {
        t("Create Section")
    };

    rsx! {
        div {
            class: "fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4",
            onclick: move |_| open.set(None),
            div {
                class: "bg-panel rounded-xl shadow-xl max-w-md w-full max-h-[90vh] flex flex-col",
                onclick: move |event| event.stop_propagation(),
                div { class: "px-6 py-4 border-b border-border",
                    h2 { class: "text-lg font-semibold text-text", "{title}" }
                }
                div { class: "px-6 py-4 space-y-4 overflow-y-auto",
                    if let Some(parent_name) = parent_label.as_ref().filter(|_| request.lock_parent) {
                        div { class: "flex items-center gap-2 px-3 py-2 bg-surface border-l-2 border-accent rounded text-sm text-text-muted",
                            span { class: "font-medium", {tf("Creating in: {parent}", &[("parent", parent_name)])} }
                        }
                    }
                    div {
                        label { class: "block text-sm font-medium text-text mb-1", {t("Name *")} }
                        input {
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text",
                            dir: "auto",
                            placeholder: t("Category name"),
                            maxlength: 200,
                            value: "{name}",
                            oninput: move |event| name.set(event.value()),
                        }
                    }
                    div {
                        label { class: "block text-sm font-medium text-text mb-1", {t("Description")} }
                        textarea {
                            class: "w-full min-h-16 px-3 py-2 bg-surface border border-border rounded-lg text-text",
                            dir: "auto",
                            placeholder: t("Optional description"),
                            value: "{description}",
                            oninput: move |event| description.set(event.value()),
                        }
                    }
                    div {
                        label { class: "block text-sm font-medium text-text mb-1", {t("Icon (emoji)")} }
                        input {
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text",
                            placeholder: t("Type an emoji (optional)"),
                            value: "{icon}",
                            oninput: move |event| icon.set(event.value()),
                        }
                    }
                    if !request.is_group && !request.lock_parent {
                        {
                            let selected_group = if *primed.read() {
                                group_choice.read().clone()
                            } else if request.parent_is_group {
                                request
                                    .parent
                                    .map(|id| bs58::encode(id.as_bytes()).into_string())
                                    .unwrap_or_default()
                            } else {
                                String::new()
                            };
                            rsx! {
                                div {
                                    label { class: "block text-sm font-medium text-text mb-1", {t("Group")} }
                                    select {
                                        class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text",
                                        value: "{selected_group}",
                                        onchange: move |event| group_choice.set(event.value()),
                                        option {
                                            value: "",
                                            selected: selected_group.is_empty(),
                                            {t("Ungrouped")}
                                        }
                                        for (id, label) in groups.iter() {
                                            {
                                                let opt_value = bs58::encode(id.as_bytes()).into_string();
                                                let is_selected = selected_group == opt_value;
                                                rsx! {
                                                    option {
                                                        key: "{id}",
                                                        value: "{opt_value}",
                                                        selected: is_selected,
                                                        "{label}"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !request.is_group {
                        div {
                            label { class: "block text-sm font-medium text-text mb-1", {t("Auto-moderated topics")} }
                            select {
                                class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text",
                                value: "{auto_mode}",
                                onchange: move |event| auto_mode.set(event.value()),
                                option { value: "inherit", {t("Inherit forum")} }
                                option { value: "on", {t("On")} }
                                option { value: "off", {t("Off")} }
                            }
                            p { class: "mt-1 text-xs text-text-muted",
                                {t("On lets a topic author delete replies in that topic. Off refuses the flag.")}
                            }
                        }
                        label { class: "flex items-center gap-2 text-sm text-text cursor-pointer",
                            input {
                                r#type: "checkbox",
                                checked: *images_allowed.read(),
                                onchange: move |event| images_allowed.set(event.checked()),
                            }
                            {t("Images allowed in this section")}
                        }
                    }
                    div {
                        label { class: "block text-sm font-medium text-text mb-2", {t("Color *")} }
                        div { class: "flex flex-wrap gap-2",
                            for (hex, _color_name) in COLORS.iter() {
                                button {
                                    key: "{hex}",
                                    r#type: "button",
                                    title: color_label(hex),
                                    class: if color.read().eq_ignore_ascii_case(hex) {
                                        "w-8 h-8 rounded-full ring-2 ring-offset-2 ring-accent ring-offset-panel"
                                    } else {
                                        "w-8 h-8 rounded-full hover:scale-110 transition-transform"
                                    },
                                    style: "background-color: {hex};",
                                    onclick: move |_| color.set((*hex).to_string()),
                                }
                            }
                        }
                    }
                    if !request.is_group && !roles.is_empty() {
                        div {
                            label { class: "block text-sm font-medium text-text mb-2", {t("Visible to")} }
                            p { class: "text-xs text-text-muted mb-2",
                                {t("Leave this empty so everyone on the forum can read and post.")}
                            }
                            div { class: "flex flex-wrap gap-2",
                                for (id, role_name) in roles.clone() {
                                    button {
                                        key: "{id:?}",
                                        r#type: "button",
                                        class: if selected_roles.read().contains(&id) {
                                            "px-3 py-1.5 text-sm rounded-full bg-accent text-white"
                                        } else {
                                            "px-3 py-1.5 text-sm rounded-full bg-surface border border-border text-text"
                                        },
                                        onclick: move |_| {
                                            selected_roles.with_mut(|list| {
                                                if let Some(index) = list.iter().position(|role| role == &id) {
                                                    list.remove(index);
                                                } else {
                                                    list.push(id);
                                                }
                                            });
                                        },
                                        "{role_name}"
                                    }
                                }
                            }
                            label { class: "flex items-center gap-2 mt-3 text-sm text-text cursor-pointer",
                                input {
                                    r#type: "checkbox",
                                    checked: *hidden.read(),
                                    onchange: move |event| hidden.set(event.checked()),
                                }
                                {t("Hide from members without access")}
                            }
                        }
                    }
                    if private_board {
                        p { class: "text-xs text-text-muted",
                            {t("On a private forum the name is sealed. Description and icon are not written into the public record.")}
                        }
                    }
                    if let Some(message) = error.read().as_ref() {
                        p { class: "text-sm text-red-400", "{message}" }
                    }
                }
                div { class: "px-6 py-4 border-t border-border flex justify-end gap-3",
                    button {
                        r#type: "button",
                        class: "px-4 py-2 rounded-lg border border-border text-sm text-text",
                        onclick: move |_| open.set(None),
                        {t("Cancel")}
                    }
                    button {
                        r#type: "button",
                        class: "px-4 py-2 rounded-lg bg-accent text-white text-sm disabled:opacity-50",
                        disabled: *busy.read() || name.read().trim().is_empty(),
                        onclick: move |_| {
                            if *busy.read() {
                                return;
                            }
                            let request = open.read().clone();
                            let Some(request) = request else { return; };
                            busy.set(true);
                            error.set(None);
                            let parent = if request.lock_parent {
                                request.parent
                            } else if request.is_group {
                                None
                            } else {
                                let raw = group_choice.read().clone();
                                if raw.is_empty() {
                                    None
                                } else {
                                    bs58::decode(&raw)
                                        .into_vec()
                                        .ok()
                                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                                        .map(MessageId::from_bytes)
                                }
                            };
                            let auto_moderated_topics = match auto_mode.read().as_str() {
                                "on" => Some(true),
                                "off" => Some(false),
                                _ => None,
                            };
                            let draft = NewSection {
                                name: name.read().clone(),
                                description: Some(description.read().clone()),
                                icon: Some(icon.read().clone()),
                                color: color.read().clone(),
                                parent,
                                is_group: request.is_group,
                                allowed_roles: selected_roles.read().clone(),
                                hidden: *hidden.read(),
                                images_allowed: *images_allowed.read(),
                                auto_moderated_topics,
                            };
                            spawn(async move {
                                match topic_contract::create_section_with_options(owner, draft).await {
                                    Ok(_) => open.set(None),
                                    Err(message) => error.set(Some(message)),
                                }
                                busy.set(false);
                            });
                        },
                        {if *busy.read() { t("Creating...") } else { t("Create") }}
                    }
                }
            }
        }
    }
}
