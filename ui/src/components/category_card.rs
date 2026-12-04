//! Classic forum section/group card (`CategoryCard`) wired to `SectionV1`
//! and `topic_contract` moderation APIs.

use crate::components::app::topic_contract::{self, SectionUpdate};
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use ed25519_dalek::VerifyingKey;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::sections::SectionV1;

pub const COLOR_PRESETS: &[(&str, &str)] = &[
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

fn color_preset_label(hex: &str) -> String {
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

#[component]
pub fn CategoryCard(
    owner: VerifyingKey,
    section: SectionV1,
    display_name: String,
    #[props(default)] post_count: usize,
    #[props(default)] unread_count: usize,
    #[props(default)] last_activity: Option<(String, String)>,
    #[props(default)] child_boards: Vec<(MessageId, String)>,
    #[props(default)] can_edit: bool,
    #[props(default)] groups: Vec<(MessageId, String)>,
    #[props(default)] allow_group_change: bool,
    #[props(default)] collapsed: bool,
    #[props(default)] on_toggle_collapsed: Option<EventHandler<()>>,
    #[props(default)] on_child_click: Option<EventHandler<MessageId>>,
    #[props(default)] on_add_section: Option<EventHandler<()>>,
    #[props(default)] on_move_up: Option<EventHandler<()>>,
    #[props(default)] on_move_down: Option<EventHandler<()>>,
    #[props(default)] reorder_mode: bool,
    #[props(default)] reorder_busy: bool,
    on_click: EventHandler<()>,
) -> Element {
    let mut menu_open = use_signal(|| false);
    let mut is_editing = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut error_msg = use_signal(|| None::<String>);

    let mut edit_name = use_signal(String::new);
    let mut edit_description = use_signal(String::new);
    let mut edit_icon = use_signal(String::new);
    let mut edit_color = use_signal(|| "#6366f1".to_string());
    let mut edit_group = use_signal(|| None::<MessageId>);
    let mut edit_auto_mode = use_signal(|| "inherit".to_string());
    let mut edit_images_allowed = use_signal(|| true);

    let section_id = section.id;
    let is_group = section.is_group;
    let images_allowed = section.images_allowed;
    let is_restricted = !section.allowed_roles.is_empty();
    let icon = section
        .icon
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("📁")
        .to_string();
    let color = if section.color.trim().is_empty() {
        "#6366f1".to_string()
    } else {
        section.color.clone()
    };
    let description = section
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut start_edit = {
        let display_name = display_name.clone();
        let desc = section.description.clone().unwrap_or_default();
        let ico = section.icon.clone().unwrap_or_default();
        let col = color.clone();
        let parent = section.parent;
        let auto = match section.auto_moderated_topics {
            Some(true) => "on",
            Some(false) => "off",
            None => "inherit",
        };
        let imgs = section.images_allowed;
        move |evt: MouseEvent| {
            evt.stop_propagation();
            edit_name.set(display_name.clone());
            edit_description.set(desc.clone());
            edit_icon.set(ico.clone());
            edit_color.set(col.clone());
            edit_group.set(parent);
            edit_auto_mode.set(auto.to_string());
            edit_images_allowed.set(imgs);
            error_msg.set(None);
            is_editing.set(true);
        }
    };

    let current_parent = section.parent;

    rsx! {
        div {
            class: if is_group {
                if reorder_mode {
                    "rounded-xl transition-all group cursor-grab active:cursor-grabbing bg-surface/40 border border-dashed border-border"
                } else {
                    "rounded-xl transition-all group"
                }
            } else if reorder_mode {
                "bg-panel border border-border/80 rounded-xl hover:border-accent/60 transition-all cursor-grab active:cursor-grabbing group"
            } else {
                "bg-panel border border-border/70 rounded-xl hover:border-accent/50 transition-all cursor-pointer group"
            },
            onclick: move |_| {
                if !*is_editing.read() && !reorder_mode {
                    if is_group {
                        if let Some(ref handler) = on_toggle_collapsed {
                            handler.call(());
                        }
                    } else {
                        on_click.call(());
                    }
                }
            },

            // Color accent bar at top (sections only)
            if !is_group {
                div {
                    class: "h-2 rounded-t-xl",
                    style: if *is_editing.read() {
                        format!("background-color: {};", edit_color.read())
                    } else {
                        format!("background-color: {};", color)
                    },
                }
            }

            div {
                class: if is_group {
                    "px-1 py-1.5 border-b border-border/60 mb-1"
                } else {
                    "px-4 py-3"
                },

                if let Some(err) = error_msg.read().as_ref() {
                    div { class: "mb-2 p-2 bg-error-bg border border-red-500/30 rounded text-xs text-icon-danger",
                        "{err}"
                    }
                }

                // Icon and name row
                div { class: "flex items-center gap-3",
                    if *is_editing.read() {
                        if !is_group {
                            input {
                                class: "w-12 px-2 py-1 bg-surface border border-border rounded text-2xl text-center",
                                value: "{edit_icon}",
                                placeholder: "📁",
                                onclick: move |e| e.stop_propagation(),
                                oninput: move |e| edit_icon.set(e.value()),
                            }
                        }
                        input {
                            class: "flex-1 px-2 py-1 bg-surface border border-border rounded text-text text-lg font-semibold",
                            value: "{edit_name}",
                            onclick: move |e| e.stop_propagation(),
                            oninput: move |e| edit_name.set(e.value()),
                        }
                    } else {
                        div { class: "flex items-center gap-3 min-w-0 w-full flex-wrap",
                            if reorder_mode {
                                span {
                                    class: "text-text-muted/80 flex-shrink-0 inline-flex items-center select-none",
                                    title: t("Drag to reorder"),
                                    crate::components::icons::Ld {
                                        icon: dioxus_free_icons::icons::ld_icons::LdGripVertical,
                                        size: 16,
                                    }
                                }
                            }
                            if is_group && !reorder_mode {
                                if let Some(handler) = on_toggle_collapsed.as_ref() {
                                    button {
                                        r#type: "button",
                                        class: "w-5 h-5 flex items-center justify-center rounded text-text-muted hover:text-text hover:bg-surface transition-colors flex-shrink-0",
                                        title: if collapsed { t("Expand group") } else { t("Collapse group") },
                                        onclick: {
                                            let handler = handler.clone();
                                            move |evt| {
                                                evt.stop_propagation();
                                                handler.call(());
                                            }
                                        },
                                        if collapsed { "▸" } else { "▾" }
                                    }
                                }
                            }
                            if !is_group {
                                if icon == "📁" {
                                    crate::components::icons::Ld {
                                        icon: dioxus_free_icons::icons::ld_icons::LdFolder,
                                        size: 22,
                                        class: "text-accent flex-shrink-0",
                                    }
                                } else {
                                    span { class: "text-2xl flex-shrink-0", "{icon}" }
                                }
                            }
                            div { class: "flex-1 min-w-0 flex items-center gap-2 flex-wrap",
                                h3 {
                                    class: if is_group {
                                        "text-sm font-semibold text-text-muted truncate min-w-0"
                                    } else {
                                        "text-base font-semibold text-text group-hover:text-accent transition-colors truncate min-w-0"
                                    },
                                    "{display_name}"
                                }
                                if is_restricted {
                                    span {
                                        class: "flex-shrink-0 inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted",
                                        title: t("Visible only to members of the selected roles"),
                                        crate::components::icons::Ld {
                                            icon: dioxus_free_icons::icons::ld_icons::LdLock,
                                            size: 11,
                                            class: "text-icon-warn",
                                        }
                                        span { {t("Restricted")} }
                                    }
                                }
                                if !is_group && !images_allowed {
                                    span {
                                        class: "flex-shrink-0 text-xs px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted",
                                        title: t("Images are disabled in this section"),
                                        {t("no images")}
                                    }
                                }
                                if unread_count > 0 {
                                    span {
                                        class: "flex-shrink-0 text-xs px-2 py-0.5 rounded-full bg-accent/20 text-accent",
                                        {tf("{count} new", &[("count", &unread_count.to_string())])}
                                    }
                                }
                                if let Some(desc) = description.as_ref() {
                                    span { class: "text-xs text-text-muted truncate min-w-0",
                                        "{desc}"
                                    }
                                }
                            }
                            div { class: "flex items-center gap-3 flex-shrink-0 text-right text-xs text-text-muted",
                                if !is_group {
                                    div {
                                        p {
                                            {if post_count == 1 {
                                                t("1 topic")
                                            } else {
                                                tf("{count} topics", &[("count", &post_count.to_string())])
                                            }}
                                        }
                                        if let Some((author, time)) = last_activity.clone() {
                                            p { class: "mt-0.5", {tf("{time} by {author}", &[("time", &time), ("author", &author)])} }
                                        }
                                    }
                                }
                                // Inline reorder controls when in Reorder mode; otherwise three-dot menu
                                if can_edit && reorder_mode {
                                    div {
                                        class: "flex items-center gap-1 flex-shrink-0",
                                        onclick: move |evt| evt.stop_propagation(),
                                        button {
                                            r#type: "button",
                                            class: "p-1.5 rounded-md border border-border bg-surface hover:bg-surface-hover text-text disabled:opacity-35 disabled:cursor-not-allowed transition-colors",
                                            disabled: on_move_up.is_none() || reorder_busy,
                                            title: t("Move up"),
                                            aria_label: t("Move up"),
                                            onclick: {
                                                let handler = on_move_up.clone();
                                                move |evt| {
                                                    evt.stop_propagation();
                                                    if let Some(ref h) = handler {
                                                        h.call(());
                                                    }
                                                }
                                            },
                                            crate::components::icons::Ld {
                                                icon: dioxus_free_icons::icons::ld_icons::LdArrowUp,
                                                size: 14,
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "p-1.5 rounded-md border border-border bg-surface hover:bg-surface-hover text-text disabled:opacity-35 disabled:cursor-not-allowed transition-colors",
                                            disabled: on_move_down.is_none() || reorder_busy,
                                            title: t("Move down"),
                                            aria_label: t("Move down"),
                                            onclick: {
                                                let handler = on_move_down.clone();
                                                move |evt| {
                                                    evt.stop_propagation();
                                                    if let Some(ref h) = handler {
                                                        h.call(());
                                                    }
                                                }
                                            },
                                            crate::components::icons::Ld {
                                                icon: dioxus_free_icons::icons::ld_icons::LdArrowDown,
                                                size: 14,
                                            }
                                        }
                                    }
                                } else if can_edit {
                                    div {
                                        class: "relative flex items-center gap-1 flex-shrink-0",
                                        onclick: move |evt| evt.stop_propagation(),
                                        button {
                                            r#type: "button",
                                            class: if *menu_open.read() {
                                                "px-2 py-1 text-sm leading-none rounded-md bg-accent/15 text-accent"
                                            } else {
                                                "px-2 py-1 text-sm leading-none rounded-md text-text-muted hover:text-text hover:bg-surface transition-colors"
                                            },
                                            title: if is_group { t("Group options") } else { t("Section options") },
                                            aria_label: if is_group { t("Group options") } else { t("Section options") },
                                            onclick: move |evt| {
                                                evt.stop_propagation();
                                                let next = !*menu_open.peek();
                                                menu_open.set(next);
                                            },
                                            crate::components::icons::Ld {
                                                icon: dioxus_free_icons::icons::ld_icons::LdEllipsisVertical,
                                                size: 15,
                                            }
                                        }
                                        if *menu_open.read() {
                                            div {
                                                class: "fixed inset-0 z-30",
                                                onclick: move |evt| {
                                                    evt.stop_propagation();
                                                    menu_open.set(false);
                                                },
                                            }
                                            div {
                                                class: "absolute right-0 top-full mt-1 z-40 w-44 rounded-lg border border-border bg-panel shadow-xl overflow-hidden text-xs text-left",
                                                onclick: move |evt| evt.stop_propagation(),
                                                if let Some(add_handler) = on_add_section.clone() {
                                                    button {
                                                        r#type: "button",
                                                        class: "w-full flex items-center gap-2 px-3 py-2 text-text hover:bg-surface transition-colors",
                                                        onclick: move |evt| {
                                                            evt.stop_propagation();
                                                            menu_open.set(false);
                                                            add_handler.call(());
                                                        },
                                                        crate::components::icons::Ld {
                                                            icon: dioxus_free_icons::icons::ld_icons::LdMessageSquarePlus,
                                                            size: 13,
                                                            class: "text-accent",
                                                        }
                                                        span { {t("Add section here")} }
                                                    }
                                                }
                                                if let Some(up_handler) = on_move_up.clone() {
                                                    button {
                                                        r#type: "button",
                                                        class: "w-full flex items-center gap-2 px-3 py-2 text-text hover:bg-surface transition-colors",
                                                        onclick: move |evt| {
                                                            evt.stop_propagation();
                                                            menu_open.set(false);
                                                            up_handler.call(());
                                                        },
                                                        crate::components::icons::Ld {
                                                            icon: dioxus_free_icons::icons::ld_icons::LdArrowUp,
                                                            size: 13,
                                                            class: "text-text-muted",
                                                        }
                                                        span { {t("Move up")} }
                                                    }
                                                }
                                                if let Some(down_handler) = on_move_down.clone() {
                                                    button {
                                                        r#type: "button",
                                                        class: "w-full flex items-center gap-2 px-3 py-2 text-text hover:bg-surface transition-colors",
                                                        onclick: move |evt| {
                                                            evt.stop_propagation();
                                                            menu_open.set(false);
                                                            down_handler.call(());
                                                        },
                                                        crate::components::icons::Ld {
                                                            icon: dioxus_free_icons::icons::ld_icons::LdArrowDown,
                                                            size: 13,
                                                            class: "text-text-muted",
                                                        }
                                                        span { {t("Move down")} }
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2 px-3 py-2 text-text hover:bg-surface transition-colors",
                                                    onclick: move |evt| {
                                                        menu_open.set(false);
                                                        start_edit(evt);
                                                    },
                                                    crate::components::icons::Ld {
                                                        icon: dioxus_free_icons::icons::ld_icons::LdPencil,
                                                        size: 13,
                                                        class: "text-accent",
                                                    }
                                                    span { {t("Edit")} }
                                                }
                                                {
                                                    let delete_name = display_name.clone();
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "w-full flex items-center gap-2 px-3 py-2 text-icon-danger hover:bg-surface transition-colors border-t border-border/50",
                                                            onclick: move |evt| {
                                                                evt.stop_propagation();
                                                                menu_open.set(false);
                                                                let item_name = delete_name.clone();
                                                                let (title, message, confirm_label) = if is_group {
                                                                    (
                                                                        t("Delete group?"),
                                                                        tf("Delete the group \"{name}\"? This change will sync to the network.", &[("name", &item_name)]),
                                                                        t("Delete group"),
                                                                    )
                                                                } else {
                                                                    (
                                                                        t("Delete section?"),
                                                                        tf("Delete the section \"{name}\"? This change will sync to the network.", &[("name", &item_name)]),
                                                                        t("Delete section"),
                                                                    )
                                                                };
                                                                crate::components::confirm_modal::ask_confirm(
                                                                    title,
                                                                    message,
                                                                    confirm_label,
                                                                    move || {
                                                                        spawn(async move {
                                                                            if let Err(err) = topic_contract::delete_section(owner, section_id).await {
                                                                                crate::components::app::toasts::show_error(err);
                                                                            }
                                                                        });
                                                                    },
                                                                );
                                                            },
                                                            crate::components::icons::Ld {
                                                                icon: dioxus_free_icons::icons::ld_icons::LdTrash2,
                                                                size: 13,
                                                                class: "text-icon-danger",
                                                            }
                                                            span { {t("Delete")} }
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

                // Inline editor fields
                if *is_editing.read() {
                    div {
                        class: "mt-3 space-y-3",
                        onclick: move |e| e.stop_propagation(),
                        textarea {
                            class: "w-full px-2 py-1 bg-surface border border-border rounded text-sm text-text resize-none",
                            rows: 2,
                            value: "{edit_description}",
                            placeholder: t("Description (optional)"),
                            oninput: move |e| edit_description.set(e.value()),
                        }

                        if !is_group {
                            div {
                                label { class: "block text-xs font-medium text-text-muted mb-1", {t("Color")} }
                                div { class: "flex flex-wrap gap-2",
                                    for (hex, _label) in COLOR_PRESETS.iter() {
                                        {
                                            let hex = *hex;
                                            let is_selected = edit_color.read().eq_ignore_ascii_case(hex);
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    key: "{hex}",
                                                    class: if is_selected {
                                                        "w-7 h-7 rounded-full ring-2 ring-offset-2 ring-offset-panel ring-text"
                                                    } else {
                                                        "w-7 h-7 rounded-full hover:scale-110 transition-transform"
                                                    },
                                                    style: "background-color: {hex};",
                                                    title: color_preset_label(hex),
                                                    onclick: move |_| edit_color.set(hex.to_string()),
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if !is_group && allow_group_change {
                            div {
                                label { class: "block text-xs font-medium text-text-muted mb-1", {t("Group")} }
                                select {
                                    class: "w-full px-2 py-1 bg-surface border border-border rounded text-sm text-text",
                                    value: "{(*edit_group.read()).map(|id| bs58::encode(id.as_bytes()).into_string()).unwrap_or_default()}",
                                    onchange: move |e| {
                                        let val = e.value();
                                        let parsed = if val.is_empty() {
                                            None
                                        } else {
                                            bs58::decode(&val)
                                                .into_vec()
                                                .ok()
                                                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                                                .map(MessageId::from_bytes)
                                        };
                                        edit_group.set(parsed);
                                    },
                                    option { value: "", {t("Ungrouped")} }
                                    for (gid, gname) in groups.iter() {
                                        option {
                                            key: "{gid}",
                                            value: "{bs58::encode(gid.as_bytes()).into_string()}",
                                            "{gname}"
                                        }
                                    }
                                }
                            }
                        }

                        if !is_group {
                            div {
                                label { class: "block text-xs font-medium text-text-muted mb-1", {t("Auto-moderated topics")} }
                                select {
                                    class: "w-full px-2 py-1 bg-surface border border-border rounded text-sm text-text",
                                    value: "{edit_auto_mode}",
                                    onchange: move |e| edit_auto_mode.set(e.value()),
                                    option { value: "inherit", {t("Inherit forum")} }
                                    option { value: "on", {t("On")} }
                                    option { value: "off", {t("Off")} }
                                }
                            }
                            label { class: "flex items-center gap-2 text-xs text-text cursor-pointer",
                                input {
                                    r#type: "checkbox",
                                    checked: *edit_images_allowed.read(),
                                    onchange: move |e| edit_images_allowed.set(e.checked()),
                                }
                                {t("Images allowed in this section")}
                            }
                        }

                        div { class: "flex gap-2",
                            button {
                                r#type: "button",
                                class: "px-3 py-1 text-sm bg-accent hover:bg-accent/80 text-white rounded transition-colors disabled:opacity-50",
                                disabled: *busy.read(),
                                onclick: move |_| {
                                    if *busy.read() {
                                        return;
                                    }
                                    let name_val = edit_name.read().trim().to_string();
                                    if name_val.is_empty() {
                                        error_msg.set(Some(t("Name cannot be empty")));
                                        return;
                                    }
                                    let desc_val = edit_description.read().trim().to_string();
                                    let icon_val = edit_icon.read().trim().to_string();
                                    let color_val = edit_color.read().clone();
                                    let parent_val = if allow_group_change {
                                        *edit_group.read()
                                    } else {
                                        current_parent
                                    };
                                    let auto_opt = match edit_auto_mode.read().as_str() {
                                        "on" => Some(true),
                                        "off" => Some(false),
                                        _ => None,
                                    };
                                    let imgs_val = *edit_images_allowed.read();
                                    busy.set(true);
                                    error_msg.set(None);
                                    spawn(async move {
                                        let update = SectionUpdate {
                                            id: section_id,
                                            name: name_val,
                                            description: if desc_val.is_empty() {
                                                None
                                            } else {
                                                Some(desc_val)
                                            },
                                            icon: if icon_val.is_empty() {
                                                None
                                            } else {
                                                Some(icon_val)
                                            },
                                            color: color_val,
                                            parent: parent_val,
                                            allowed_roles: None,
                                            hidden: None,
                                            images_allowed: if is_group { None } else { Some(imgs_val) },
                                            auto_moderated_topics: if is_group { None } else { Some(auto_opt) },
                                        };
                                        match topic_contract::update_section(owner, update).await {
                                            Ok(()) => is_editing.set(false),
                                            Err(err) => error_msg.set(Some(err)),
                                        }
                                        busy.set(false);
                                    });
                                },
                                {if *busy.read() { t("Saving…") } else { t("Save") }}
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1 text-sm bg-surface hover:bg-surface-hover text-text rounded transition-colors",
                                onclick: move |_| {
                                    error_msg.set(None);
                                    is_editing.set(false);
                                },
                                {t("Cancel")}
                            }
                        }
                    }
                }
            }

            // Child boards inside the section card (home page)
            if !is_group && !child_boards.is_empty() {
                div { class: "px-4 pb-3 flex flex-wrap items-center gap-2 text-xs text-text-muted",
                    span { {t("Subsections:")} }
                    for (child_id, child_name) in child_boards.iter() {
                        if let Some(handler) = on_child_click.as_ref() {
                            button {
                                key: "{child_id}",
                                r#type: "button",
                                class: "hover:text-accent transition-colors underline decoration-border/60",
                                onclick: {
                                    let handler = handler.clone();
                                    let child_id = *child_id;
                                    move |evt| {
                                        evt.stop_propagation();
                                        handler.call(child_id);
                                    }
                                },
                                "{child_name}"
                            }
                        }
                    }
                }
            }
        }
    }
}
