//! Classic forum section/group card (`CategoryCard`) wired to `SectionV1`
//! and `topic_contract` moderation APIs.

use crate::components::app::topic_contract::{self, SectionUpdate};
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::sections::SectionV1;
use fora_core::crypto::KeySetId;

pub const TOPIC_ICON_PRESETS: &[(&str, &str)] = &[
    ("", "Standard"),
    ("👍", "Thumb Up"),
    ("👎", "Thumb Down"),
    ("❗", "Exclamation point"),
    ("❓", "Question mark"),
    ("💡", "Lamp / Idea"),
    ("🙂", "Smiley"),
    ("😠", "Angry"),
    ("😁", "Cheesy"),
    ("😄", "Grin"),
    ("😢", "Sad"),
    ("😉", "Wink"),
    ("🔥", "Hot"),
    ("🐛", "Bug"),
    ("📢", "Announcement"),
    ("✅", "Solved"),
    ("🛠️", "Tech / Fix"),
    ("🎉", "Celebration"),
];

/// Split a leading topic message icon (e.g. `"❓ How do I..."`) into
/// `(Some(("❓", "Question mark")), "How do I...")` for BitcoinTalk-style
/// display without requiring extra contract schema fields.
pub fn split_topic_icon(raw_title: &str) -> (Option<(&'static str, &'static str)>, &str) {
    let trimmed = raw_title.trim_start();
    for &(emoji, label) in TOPIC_ICON_PRESETS.iter().skip(1) {
        if let Some(rest) = trimmed.strip_prefix(emoji) {
            if let Some(clean) = rest.strip_prefix(' ') {
                let clean = clean.trim_start();
                if !clean.is_empty() {
                    return (Some((emoji, label)), clean);
                }
            }
        }
    }
    (None, raw_title)
}

/// Combine an optional selected topic message icon with the plain subject text.
pub fn combine_topic_icon(icon: &str, subject: &str) -> String {
    let clean_subject = subject.trim();
    let clean_icon = icon.trim();
    if clean_icon.is_empty() {
        clean_subject.to_string()
    } else {
        format!("{clean_icon} {clean_subject}")
    }
}

pub const SECTION_ICON_PRESETS: &[(&str, &str)] = &[
    // Announcements, guides & reference
    ("📢", "Announcements"),
    ("✨", "News & Releases"),
    ("📰", "Updates"),
    ("📌", "Pinned / Rules"),
    ("📚", "Guides & Docs"),
    ("📖", "FAQ & Wiki"),
    ("🎓", "Tutorials"),
    ("🗓️", "Events"),
    // Support, feedback & tech
    ("🛟", "Support"),
    ("❓", "Help & Questions"),
    ("🐛", "Bug Reports"),
    ("💡", "Ideas & Feedback"),
    ("🛠️", "Troubleshooting"),
    ("⚙️", "Configuration"),
    ("💻", "Development"),
    ("🔐", "Security & Privacy"),
    ("🧪", "Testing & Labs"),
    ("🚀", "Releases & Launch"),
    // Community & discussion
    ("💬", "General Discussion"),
    ("🗣️", "Debate & Opinions"),
    ("👋", "Introductions"),
    ("🤝", "Collaboration"),
    ("🧭", "Directory & Showcase"),
    ("🌍", "International"),
    ("☕", "Lounge & Off-Topic"),
    ("🎉", "Celebrations"),
    // Creative, media & misc
    ("🎨", "Art & Design"),
    ("🎵", "Music & Audio"),
    ("🎮", "Gaming"),
    ("📷", "Photos & Media"),
    ("🎬", "Video & Film"),
    ("📝", "Writing & Notes"),
    ("⚖️", "Governance & Policy"),
    ("💰", "Economics & Market"),
    ("🏆", "Contests & Awards"),
    ("🌿", "Nature & Lifestyle"),
];

/// Standard section icon/emoji picker shared by the section creator modal and
/// inline section editor. Allows picking from curated forum emojis or typing
/// any custom emoji, plus a quick clear button.
#[component]
pub fn SectionIconPicker(
    mut icon: Signal<String>,
    #[props(default)] input_id: Option<String>,
    #[props(default = true)] show_input: bool,
) -> Element {
    let current = icon.read().trim().to_string();
    rsx! {
        div { class: "space-y-2",
            if show_input {
                div { class: "flex items-center gap-2",
                    input {
                        id: input_id.unwrap_or_default(),
                        name: "section_icon",
                        class: "flex-1 min-w-0 px-3 py-2 bg-surface border border-border rounded-lg text-text",
                        placeholder: t("Pick an icon below or type any emoji (optional)"),
                        value: "{icon}",
                        oninput: move |event| icon.set(event.value()),
                    }
                    if !current.is_empty() {
                        button {
                            r#type: "button",
                            class: "px-2.5 py-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors flex-shrink-0",
                            title: t("Reset to default folder icon"),
                            onclick: move |_| icon.set(String::new()),
                            {t("Clear")}
                        }
                    }
                }
            }
            div { class: "grid grid-cols-9 gap-1 p-2 rounded-lg bg-surface/60 border border-border/70",
                for (emoji, label) in SECTION_ICON_PRESETS.iter() {
                    {
                        let emoji = *emoji;
                        let label = *label;
                        let is_selected = current == emoji;
                        rsx! {
                            button {
                                key: "{emoji}",
                                r#type: "button",
                                title: t(label),
                                aria_label: t(label),
                                class: if is_selected {
                                    "h-8 w-full flex items-center justify-center rounded-md text-lg bg-accent/20 ring-2 ring-accent transition-transform"
                                } else {
                                    "h-8 w-full flex items-center justify-center rounded-md text-lg hover:bg-surface-hover hover:scale-110 transition-transform"
                                },
                                onclick: move |_| icon.set(emoji.to_string()),
                                "{emoji}"
                            }
                        }
                    }
                }
            }
        }
    }
}

pub const COLOR_PRESETS: &[(&str, &str)] = &[
    ("#5c6ac4", "Indigo"),
    ("#7c6bb0", "Violet"),
    ("#b86b8d", "Pink"),
    ("#c25d5d", "Red"),
    ("#c47b47", "Orange"),
    ("#b89843", "Yellow"),
    ("#4c946b", "Green"),
    ("#3f8e88", "Teal"),
    ("#4a86a8", "Sky"),
    ("#6e7681", "Gray"),
];

pub fn color_preset_label(hex: &str) -> String {
    match hex {
        "#5c6ac4" | "#6366f1" => t("Indigo"),
        "#7c6bb0" | "#8b5cf6" => t("Violet"),
        "#b86b8d" | "#ec4899" => t("Pink"),
        "#c25d5d" | "#ef4444" => t("Red"),
        "#c47b47" | "#f97316" => t("Orange"),
        "#b89843" | "#eab308" => t("Yellow"),
        "#4c946b" | "#22c55e" => t("Green"),
        "#3f8e88" | "#14b8a6" => t("Teal"),
        "#4a86a8" | "#0ea5e9" => t("Sky"),
        "#6e7681" | "#6b7280" => t("Gray"),
        _ => hex.to_string(),
    }
}

/// Reusable section accent color picker: "No color line" (`"none"`), 10 muted presets,
/// native full-spectrum `<input type="color">` (mouse drag), and `#rrggbb` hex text field.
#[component]
pub fn SectionColorPicker(mut color: Signal<String>) -> Element {
    let mut hex_draft = use_signal(|| {
        topic_contract::section_accent_hex(&color.peek()).unwrap_or_default()
    });
    let mut last_hex = use_signal(|| {
        topic_contract::section_accent_hex(&color.peek()).unwrap_or_else(|| "#5c6ac4".to_string())
    });

    use_effect(move || {
        let current = color.read().clone();
        if let Some(valid_hex) = topic_contract::section_accent_hex(&current) {
            if *last_hex.peek() != valid_hex {
                last_hex.set(valid_hex.clone());
            }
            if topic_contract::section_accent_hex(&hex_draft.peek()).as_deref()
                != Some(valid_hex.as_str())
            {
                hex_draft.set(valid_hex);
            }
        } else if current.trim().eq_ignore_ascii_case(topic_contract::SECTION_COLOR_NONE)
            && !hex_draft.peek().is_empty()
        {
            hex_draft.set(String::new());
        }
    });

    let current_val = color.read().clone();
    let active_hex = topic_contract::section_accent_hex(&current_val);
    let is_none = active_hex.is_none();
    let picker_hex = active_hex
        .clone()
        .unwrap_or_else(|| last_hex.read().clone());
    let draft_val = hex_draft.read().clone();
    let draft_invalid = !draft_val.trim().is_empty()
        && topic_contract::normalize_section_color(&draft_val).is_none();

    rsx! {
        div { class: "space-y-2",
            div { class: "flex flex-wrap items-center gap-2",
                // "None" (no colored top bar) swatch
                button {
                    r#type: "button",
                    title: t("No color line"),
                    aria_label: t("No color line"),
                    class: if is_none {
                        "w-7 h-7 rounded-full border border-border bg-surface text-text-muted flex items-center justify-center ring-2 ring-offset-2 ring-offset-panel ring-text"
                    } else {
                        "w-7 h-7 rounded-full border border-border bg-surface text-text-muted hover:text-text hover:scale-110 transition-transform flex items-center justify-center"
                    },
                    onclick: move |_| {
                        color.set(topic_contract::SECTION_COLOR_NONE.to_string());
                        hex_draft.set(String::new());
                    },
                    svg {
                        class: "w-4 h-4",
                        view_box: "0 0 24 24",
                        fill: "none",
                        stroke: "currentColor",
                        stroke_width: "2",
                        stroke_linecap: "round",
                        circle { cx: "12", cy: "12", r: "8" }
                        line { x1: "6.3", y1: "17.7", x2: "17.7", y2: "6.3" }
                    }
                }
                for (hex, _label) in COLOR_PRESETS.iter() {
                    {
                        let hex = *hex;
                        let is_selected = active_hex
                            .as_deref()
                            .is_some_and(|cur| cur.eq_ignore_ascii_case(hex));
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
                                aria_label: color_preset_label(hex),
                                onclick: move |_| {
                                    color.set(hex.to_string());
                                    hex_draft.set(hex.to_string());
                                    last_hex.set(hex.to_string());
                                },
                            }
                        }
                    }
                }
            }
            div { class: "flex flex-wrap items-center gap-2",
                label {
                    class: "inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-surface border border-border hover:border-accent/60 text-xs text-text-muted hover:text-text cursor-pointer transition-colors",
                    title: t("Pick custom color"),
                    input {
                        r#type: "color",
                        class: if is_none {
                            "w-5 h-5 rounded cursor-pointer border-0 bg-transparent p-0 opacity-50"
                        } else {
                            "w-5 h-5 rounded cursor-pointer border-0 bg-transparent p-0"
                        },
                        aria_label: t("Pick custom color"),
                        value: "{picker_hex}",
                        oninput: move |e| {
                            if let Some(norm) = topic_contract::section_accent_hex(&e.value()) {
                                color.set(norm.clone());
                                hex_draft.set(norm.clone());
                                last_hex.set(norm);
                            }
                        },
                        onchange: move |e| {
                            if let Some(norm) = topic_contract::section_accent_hex(&e.value()) {
                                color.set(norm.clone());
                                hex_draft.set(norm.clone());
                                last_hex.set(norm);
                            }
                        },
                    }
                    span { {t("Custom")} }
                }
                input {
                    r#type: "text",
                    class: if draft_invalid {
                        "w-28 px-2 py-1 rounded-md bg-surface border border-icon-danger text-xs font-mono text-text focus:outline-none"
                    } else {
                        "w-28 px-2 py-1 rounded-md bg-surface border border-border focus:border-accent text-xs font-mono text-text focus:outline-none"
                    },
                    placeholder: "#5c6ac4",
                    maxlength: 7,
                    aria_label: t("Hex color code"),
                    value: "{draft_val}",
                    oninput: move |e| {
                        let raw = e.value();
                        hex_draft.set(raw.clone());
                        let trimmed = raw.trim();
                        if trimmed.is_empty() {
                            color.set(topic_contract::SECTION_COLOR_NONE.to_string());
                        } else if let Some(norm) = topic_contract::normalize_section_color(trimmed) {
                            if norm != topic_contract::SECTION_COLOR_NONE {
                                last_hex.set(norm.clone());
                            }
                            color.set(norm);
                        }
                    },
                }
                if is_none {
                    span { class: "text-[11px] text-text-muted",
                        {t("No color line")}
                    }
                }
            }
        }
    }
}

#[component]
pub fn CategoryCard(
    owner: KeySetId,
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
    let mut apply_all_busy = use_signal(|| false);
    let mut apply_all_status = use_signal(|| None::<String>);
    let mut error_msg = use_signal(|| None::<String>);

    let mut edit_name = use_signal(String::new);
    let mut edit_description = use_signal(String::new);
    let mut edit_icon = use_signal(String::new);
    let mut edit_color = use_signal(|| topic_contract::SECTION_COLOR_NONE.to_string());
    let mut edit_group = use_signal(|| None::<MessageId>);
    let mut edit_auto_mode = use_signal(|| "inherit".to_string());
    let mut edit_images_allowed = use_signal(|| true);

    let show_section_colors = *crate::components::app::SHOW_SECTION_COLORS.read();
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
    let color = topic_contract::normalize_section_color(&section.color)
        .unwrap_or_else(|| topic_contract::SECTION_COLOR_NONE.to_string());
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
            apply_all_status.set(None);
            is_editing.set(true);
        }
    };

    let current_parent = section.parent;
    let active_bar_hex = if *is_editing.read() {
        topic_contract::section_accent_hex(&edit_color.read())
    } else if show_section_colors {
        topic_contract::section_accent_hex(&color)
    } else {
        None
    };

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

            // Color accent bar at top (sections only) — subtle 4px muted strip, omitted when "none" or hidden locally
            if !is_group {
                if let Some(ref bar_hex) = active_bar_hex {
                    div {
                        class: "h-1 rounded-t-xl opacity-75",
                        style: "background-color: {bar_hex};",
                    }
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
                                            let handler = *handler;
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
                                                let handler = on_move_up;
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
                                                let handler = on_move_down;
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
                                                class: "absolute end-0 top-full mt-1 z-40 w-44 max-w-[calc(100vw-1rem)] rounded-lg border border-border bg-panel shadow-xl overflow-hidden text-xs text-start",
                                                onclick: move |evt| evt.stop_propagation(),
                                                if let Some(add_handler) = on_add_section {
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
                                                if let Some(up_handler) = on_move_up {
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
                                                if let Some(down_handler) = on_move_down {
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
                                div { class: "flex items-center justify-between mb-1",
                                    label { class: "block text-xs font-medium text-text-muted", {t("Icon")} }
                                    if !edit_icon.read().trim().is_empty() {
                                        button {
                                            r#type: "button",
                                            class: "text-[11px] text-text-muted hover:text-text underline",
                                            onclick: move |_| edit_icon.set(String::new()),
                                            {t("Reset default")}
                                        }
                                    }
                                }
                                SectionIconPicker { icon: edit_icon, show_input: false }
                            }
                            div {
                                label { class: "block text-xs font-medium text-text-muted mb-1", {t("Color")} }
                                SectionColorPicker { color: edit_color }
                                div { class: "mt-2 flex flex-wrap items-center gap-2",
                                    button {
                                        r#type: "button",
                                        class: "text-[11px] text-text-muted hover:text-accent underline disabled:opacity-50 transition-colors",
                                        disabled: *busy.read() || *apply_all_busy.read(),
                                        onclick: move |_| {
                                            if *busy.read() || *apply_all_busy.read() {
                                                return;
                                            }
                                            let chosen = edit_color.read().clone();
                                            apply_all_busy.set(true);
                                            apply_all_status.set(None);
                                            error_msg.set(None);
                                            spawn(async move {
                                                match topic_contract::apply_color_to_all_sections(owner, &chosen).await {
                                                    Ok(0) => apply_all_status.set(Some(t("All sections already use this setting."))),
                                                    Ok(1) => apply_all_status.set(Some(t("Applied to 1 section."))),
                                                    Ok(n) => apply_all_status.set(Some(tf("Applied to {n} sections.", &[("n", &n.to_string())]))),
                                                    Err(err) => error_msg.set(Some(err)),
                                                }
                                                apply_all_busy.set(false);
                                            });
                                        },
                                        {if *apply_all_busy.read() { t("Applying…") } else { t("Apply to all sections") }}
                                    }
                                    if let Some(ref status) = *apply_all_status.read() {
                                        span { class: "text-[11px] text-accent", "{status}" }
                                    }
                                }
                                if !show_section_colors {
                                    p { class: "mt-1 text-[11px] text-text-muted",
                                        {t("Section color lines are turned off on this device (Display preferences). Preview shown above.")}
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
                                    let handler = *handler;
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
