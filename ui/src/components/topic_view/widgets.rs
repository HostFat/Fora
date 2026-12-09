//! Reusable reaction bar and poll widgets rendered inside `TopicView`.

use fora_core::sort::CompactSort;
use super::*;
use crate::components::conversation::emoji_picker::EmojiPicker;
use crate::i18n::{t, tf};
use dioxus_free_icons::icons::ld_icons::{
    LdChevronLeft, LdChevronRight, LdChevronsLeft, LdChevronsRight, LdSmilePlus,
};

#[component]
pub(super) fn TopicPaginationBar(
    current_page: usize,
    total_pages: usize,
    on_page: EventHandler<usize>,
    #[props(default = false)] compact: bool,
) -> Element {
    let mut jump_open = use_signal(|| false);
    let mut jump_input = use_signal(String::new);

    if total_pages <= 1 {
        return rsx! {};
    }

    let mut go_to_page = move |target: usize| {
        let clamped = target.min(total_pages.saturating_sub(1));
        jump_open.set(false);
        on_page.call(clamped);
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(el) = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.get_element_by_id("message-scroll"))
            {
                el.set_scroll_top(0);
            }
        }
    };

    let show_first = total_pages > 2 && current_page > 0;
    let show_last = total_pages > 2 && current_page + 1 < total_pages;
    let btn_cls = if compact {
        "inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-border bg-panel hover:bg-surface text-text disabled:opacity-40 transition-colors"
    } else {
        "inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-text disabled:opacity-40 transition-colors"
    };
    let bar_cls = if compact {
        "flex items-center justify-between gap-2 px-3 py-2 bg-surface/50 border-b border-border/60 text-xs flex-wrap"
    } else {
        "flex items-center justify-center gap-1.5 py-1 text-xs flex-wrap"
    };

    rsx! {
        div { class: "{bar_cls}",
            if compact {
                span { class: "text-text-muted",
                    {tf("Replies page {current} of {total}", &[("current", &(current_page + 1).to_string()), ("total", &total_pages.to_string())])}
                }
            }
            div { class: "flex items-center gap-1.5 flex-wrap",
                if show_first {
                    button {
                        r#type: "button",
                        class: "{btn_cls}",
                        title: t("First page"),
                        aria_label: t("First page"),
                        onclick: move |_| go_to_page(0),
                        Ld { icon: LdChevronsLeft, size: 13 }
                        span { "1" }
                    }
                }
                button {
                    r#type: "button",
                    class: "{btn_cls}",
                    disabled: current_page == 0,
                    title: t("Previous page"),
                    aria_label: t("Previous page"),
                    onclick: move |_| go_to_page(current_page.saturating_sub(1)),
                    Ld { icon: LdChevronLeft, size: 13 }
                    span { class: "hidden sm:inline", {t("Prev")} }
                }
                if *jump_open.read() {
                    form {
                        class: "inline-flex items-center gap-1",
                        onsubmit: move |evt| {
                            evt.prevent_default();
                            if let Ok(n) = jump_input.read().trim().parse::<usize>() {
                                if n >= 1 && n <= total_pages {
                                    go_to_page(n - 1);
                                }
                            }
                        },
                        input {
                            r#type: "number",
                            min: "1",
                            max: "{total_pages}",
                            class: "w-16 px-2 py-1 rounded-lg bg-surface border border-border text-xs text-text text-center focus:outline-none focus:ring-1 focus:ring-accent",
                            placeholder: "{current_page + 1}",
                            value: "{jump_input}",
                            oninput: move |evt| jump_input.set(evt.value()),
                            onkeydown: move |evt| {
                                if evt.key() == Key::Escape {
                                    jump_open.set(false);
                                }
                            },
                        }
                        button {
                            r#type: "submit",
                            class: "px-2 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium",
                            {t("Go")}
                        }
                    }
                } else {
                    button {
                        r#type: "button",
                        class: "px-2.5 py-1 rounded-lg border border-transparent hover:border-border hover:bg-surface text-text-muted hover:text-text transition-colors",
                        title: t("Click to jump to a specific page"),
                        onclick: move |_| {
                            jump_input.set((current_page + 1).to_string());
                            jump_open.set(true);
                        },
                        {tf("Page {current} / {total}", &[("current", &(current_page + 1).to_string()), ("total", &total_pages.to_string())])}
                    }
                }
                button {
                    r#type: "button",
                    class: "{btn_cls}",
                    disabled: current_page + 1 >= total_pages,
                    title: t("Next page"),
                    aria_label: t("Next page"),
                    onclick: move |_| go_to_page((current_page + 1).min(total_pages - 1)),
                    span { class: "hidden sm:inline", {t("Next")} }
                    Ld { icon: LdChevronRight, size: 13 }
                }
                if show_last {
                    button {
                        r#type: "button",
                        class: "{btn_cls}",
                        title: t("Last page"),
                        aria_label: t("Last page"),
                        onclick: move |_| go_to_page(total_pages - 1),
                        span { "{total_pages}" }
                        Ld { icon: LdChevronsRight, size: 13 }
                    }
                }
            }
        }
    }
}

#[component]
pub(super) fn ReactionBar(
    reactions: BTreeMap<String, Vec<MemberId>>,
    member_names: HashMap<MemberId, String>,
    reactions_enabled: bool,
    can_react: bool,
    is_own_post: bool,
    owner: fora_core::crypto::KeySetId,
    topic_id: MessageId,
    part: u32,
    target: MessageId,
    self_id: MemberId,
) -> Element {
    let mut open_owners = use_signal(|| None::<String>);
    let mut open_picker = use_signal(|| false);
    let mut picker_style = use_signal(String::new);
    let rx_btn_id = format!("topic-rx-btn-{part}-{target}");

    if !reactions_enabled {
        return rsx! {};
    }

    const QUICK_REACTIONS: [&str; 6] = ["👍", "❤️", "😂", "😮", "🤔", "🎉"];

    let read_only = is_own_post || !can_react;
    // GitHub/Discord style: display all reactions that have at least 1 vote
    // (sorted by count descending so votes never disappear), plus a single
    // quick 👍 shortcut when not yet present and the '+' picker for all 6+ emoji.
    let mut active_with_counts: Vec<(String, usize)> = reactions
        .iter()
        .filter(|(_, members)| !members.is_empty())
        .map(|(emoji, members)| (emoji.clone(), members.len()))
        .collect();
    active_with_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut ordered_emojis: Vec<String> = active_with_counts.into_iter().map(|(e, _)| e).collect();
    if !read_only && !ordered_emojis.iter().any(|e| e == "👍") {
        ordered_emojis.push("👍".to_string());
    }

    if read_only && ordered_emojis.is_empty() {
        return rsx! {};
    }

    rsx! {
        div { class: "relative flex items-center gap-1.5 flex-wrap",
            for emoji in ordered_emojis {
                {
                    let members = reactions.get(&emoji).cloned().unwrap_or_default();
                    let count = members.len();
                    let mine = members.contains(&self_id);
                    let value = emoji.clone();
                    let names: Vec<String> = members
                        .iter()
                        .map(|m| {
                            if *m == self_id {
                                t("You")
                            } else {
                                member_names
                                    .get(m)
                                    .cloned()
                                    .unwrap_or_else(|| short_id(*m))
                            }
                        })
                        .collect();
                    let tooltip = if read_only {
                        names.join(", ")
                    } else if count == 0 {
                        tf("React with {emoji}", &[("emoji", &emoji)])
                    } else if mine {
                        tf("{names} (click to remove)", &[("names", &names.join(", "))])
                    } else {
                        tf("{names} (click to add)", &[("names", &names.join(", "))])
                    };
                    let class = if !can_react {
                        "reaction-chip relative inline-flex items-center h-6 px-2 rounded-full border border-border bg-surface text-xs text-text-muted opacity-75 cursor-default leading-none"
                    } else if is_own_post {
                        "reaction-chip relative inline-flex items-center h-6 px-2 rounded-full border border-border bg-surface text-xs text-text-muted hover:border-accent/40 cursor-pointer leading-none"
                    } else if mine {
                        "reaction-chip relative inline-flex items-center h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-xs text-accent cursor-pointer leading-none"
                    } else {
                        "reaction-chip relative inline-flex items-center h-6 px-2 rounded-full border border-border bg-surface text-xs text-text-muted hover:border-accent/50 cursor-pointer leading-none"
                    };
                    let emoji_for_owners = emoji.clone();
                    let emoji_for_readonly = emoji.clone();
                    rsx! {
                        button {
                            key: "{emoji}",
                            r#type: "button",
                            disabled: !can_react,
                            class: "{class}",
                            title: "{tooltip}",
                            onclick: move |_| {
                                if !can_react {
                                    return;
                                }
                                if is_own_post {
                                    open_owners.set(Some(emoji_for_readonly.clone()));
                                    return;
                                }
                                let value = value.clone();
                                spawn(async move {
                                    if let Err(err) = topic_contract::toggle_reaction(
                                        owner,
                                        topic_id,
                                        part,
                                        target,
                                        value,
                                        !mine,
                                    )
                                    .await
                                    {
                                        crate::components::app::toasts::show_error(err);
                                    }
                                });
                            },
                            "{emoji}"
                            if count > 0 {
                                span {
                                    class: "reaction-count ml-1 px-0.5 hover:underline",
                                    title: t("Show who reacted"),
                                    aria_label: t("Show who reacted"),
                                    onclick: move |event| {
                                        event.stop_propagation();
                                        open_owners.set(Some(emoji_for_owners.clone()));
                                    },
                                    "{count}"
                                }
                                span { class: "reaction-tooltip", "{tooltip}" }
                            }
                        }
                    }
                }
            }
            if can_react && !is_own_post {
                {
                    let rx_btn_id_click = rx_btn_id.clone();
                    rsx! {
                        div { class: "relative inline-flex items-center",
                            button {
                                id: "{rx_btn_id}",
                                r#type: "button",
                                class: "inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text transition-colors",
                                title: t("Add reaction"),
                                aria_label: t("Add reaction"),
                                onclick: move |event| {
                                    event.stop_propagation();
                                    let next = !*open_picker.peek();
                                    if next {
                                        picker_style.set(crate::util::anchored_popover_style(
                                            &rx_btn_id_click,
                                            164.0,
                                            168.0,
                                            true,
                                        ));
                                    }
                                    open_picker.set(next);
                                },
                                Ld { icon: LdSmilePlus, size: 13 }
                            }
                            if *open_picker.read() {
                                div {
                                    class: "fixed inset-0 z-50",
                                    onclick: move |evt| {
                                        evt.stop_propagation();
                                        open_picker.set(false);
                                    },
                                }
                                div {
                                    style: "{picker_style}",
                                    class: "space-y-1.5",
                                    // Curated 6-emoji quick reaction bar (GitHub/Discord style)
                                    div { class: "flex items-center justify-between gap-1 px-2 py-1.5 rounded-xl border border-border bg-panel shadow-lg",
                                        for q_emoji in QUICK_REACTIONS {
                                            {
                                                let qe = q_emoji.to_string();
                                                let mine_q = reactions
                                                    .get(&qe)
                                                    .is_some_and(|members| members.contains(&self_id));
                                                rsx! {
                                                    button {
                                                        key: "qrx-{qe}",
                                                        r#type: "button",
                                                        class: if mine_q {
                                                            "w-7 h-7 rounded-lg bg-accent-soft border border-accent/60 flex items-center justify-center text-sm hover:scale-110 transition-transform"
                                                        } else {
                                                            "w-7 h-7 rounded-lg hover:bg-surface-hover flex items-center justify-center text-sm hover:scale-110 transition-transform"
                                                        },
                                                        title: tf("React with {emoji}", &[("emoji", &qe)]),
                                                        onclick: move |evt| {
                                                            evt.stop_propagation();
                                                            open_picker.set(false);
                                                            let emoji_send = qe.clone();
                                                            spawn(async move {
                                                                if let Err(err) = topic_contract::toggle_reaction(
                                                                    owner,
                                                                    topic_id,
                                                                    part,
                                                                    target,
                                                                    emoji_send,
                                                                    !mine_q,
                                                                )
                                                                .await
                                                                {
                                                                    crate::components::app::toasts::show_error(err);
                                                                }
                                                            });
                                                        },
                                                        "{q_emoji}"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    EmojiPicker {
                                        on_select: {
                                            let reactions_for_picker = reactions.clone();
                                            move |emoji: String| {
                                                let mine = reactions_for_picker
                                                    .get(&emoji)
                                                    .is_some_and(|members| members.contains(&self_id));
                                                spawn(async move {
                                                    if let Err(err) = topic_contract::toggle_reaction(
                                                        owner,
                                                        topic_id,
                                                        part,
                                                        target,
                                                        emoji,
                                                        !mine,
                                                    )
                                                    .await
                                                    {
                                                        crate::components::app::toasts::show_error(err);
                                                    }
                                                });
                                            }
                                        },
                                        on_close: move |_| open_picker.set(false),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(emoji) = open_owners() {
            if let Some(reactors) = reactions.get(&emoji) {
                div {
                    class: "fixed inset-0 z-[70] flex items-center justify-center bg-black/40 p-4",
                    role: "dialog",
                    aria_modal: "true",
                    tabindex: "-1",
                    onmounted: move |evt| {
                        spawn(async move {
                            let _ = evt.set_focus(true).await;
                        });
                    },
                    onkeydown: move |evt: KeyboardEvent| {
                        if evt.key() == Key::Escape {
                            evt.prevent_default();
                            open_owners.set(None);
                        }
                    },
                    onclick: move |_| open_owners.set(None),
                    div {
                        class: "reaction-owners-popover w-full max-w-xs rounded-xl border border-border bg-panel p-4 shadow-xl",
                        onclick: move |event| event.stop_propagation(),
                        div { class: "mb-2 text-lg font-semibold text-text", {tf("{emoji} reactions", &[("emoji", &emoji)])} }
                        div { class: "space-y-1",
                            for reactor in reactors {
                                div { key: "{reactor}", class: "text-sm text-text",
                                    if *reactor == self_id {
                                        {t("You")}
                                    } else {
                                        {member_names.get(reactor).cloned().unwrap_or_else(|| short_id(*reactor))}
                                    }
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "mt-3 w-full rounded-lg bg-surface px-3 py-1.5 text-sm text-text hover:bg-surface-hover",
                            onclick: move |_| open_owners.set(None),
                            {t("Close")}
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub(super) fn PollBlock(
    poll: PollContentV1,
    counts: Vec<Vec<MemberId>>,
    owner: fora_core::crypto::KeySetId,
    topic_id: MessageId,
    part: u32,
    poll_id: MessageId,
    self_id: MemberId,
    can_edit: bool,
    can_participate: bool,
    edited: bool,
) -> Element {
    let mut editing = use_signal(|| false);
    let mut edit_question = use_signal(String::new);
    let mut edit_options = use_signal(Vec::<String>::new);
    let mut edit_busy = use_signal(|| false);
    let mut edit_error = use_signal(|| None::<String>);

    let total: usize = counts.iter().map(|members| members.len()).sum();
    let now = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );
    let closed = poll.closes_at.is_some_and(|closes| closes <= now);
    let my_votes: Vec<u16> = counts
        .iter()
        .enumerate()
        .filter_map(|(idx, members)| members.contains(&self_id).then_some(idx as u16))
        .collect();
    let show_results = match poll.results_visibility {
        fora_core::board_state::content::PollResultsVisibility::Always => true,
        fora_core::board_state::content::PollResultsVisibility::AfterVote => {
            !my_votes.is_empty() || closed
        }
        fora_core::board_state::content::PollResultsVisibility::AfterClose => closed,
    };

    rsx! {
        div { class: "mt-2 rounded-lg border border-border bg-surface p-3",
            if *editing.read() {
                div { class: "flex flex-col gap-2",
                    input {
                        class: "w-full px-3 py-1.5 bg-panel border border-border rounded-lg text-sm text-text",
                        placeholder: t("Poll question"),
                        value: "{edit_question}",
                        oninput: move |event| edit_question.set(event.value()),
                    }
                    for (index, opt) in edit_options.read().iter().enumerate() {
                        div {
                            key: "edit-poll-opt-{index}",
                            class: "flex items-center gap-2",
                            input {
                                class: "flex-1 px-3 py-1.5 bg-panel border border-border rounded-lg text-sm text-text",
                                placeholder: tf("Option {n}", &[("n", &(index + 1).to_string())]),
                                value: "{opt}",
                                oninput: move |event| {
                                    let val = event.value();
                                    edit_options.with_mut(|list| {
                                        if let Some(slot) = list.get_mut(index) {
                                            *slot = val;
                                        }
                                    });
                                },
                            }
                            if edit_options.read().len() > 2 {
                                button {
                                    r#type: "button",
                                    title: t("Remove option"),
                                    aria_label: t("Remove option"),
                                    class: "px-2 py-1 text-xs text-text-muted hover:text-red-400",
                                    onclick: move |_| {
                                        edit_options.with_mut(|list| {
                                            if list.len() > 2 && index < list.len() {
                                                list.remove(index);
                                            }
                                        });
                                    },
                                    "×"
                                }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "self-start text-xs text-accent hover:underline",
                        onclick: move |_| {
                            edit_options.with_mut(|list| {
                                if list.len() < 10 {
                                    list.push(String::new());
                                }
                            });
                        },
                        {t("+ Add option")}
                    }
                    if let Some(msg) = edit_error.read().as_ref() {
                        p { class: "text-xs text-red-400", "{msg}" }
                    }
                    div { class: "flex justify-end gap-2",
                        button {
                            r#type: "button",
                            class: "px-3 py-1 rounded-lg border border-border text-xs text-text",
                            onclick: move |_| editing.set(false),
                            {t("Cancel")}
                        }
                        button {
                            r#type: "button",
                            class: "px-3 py-1 rounded-lg bg-accent text-white text-xs disabled:opacity-50",
                            disabled: *edit_busy.read(),
                            onclick: {
                                let base_poll = poll.clone();
                                move |_| {
                                    if *edit_busy.read() {
                                        return;
                                    }
                                    edit_busy.set(true);
                                    edit_error.set(None);
                                    let mut updated = base_poll.clone();
                                    updated.title = edit_question.read().clone();
                                    updated.options = edit_options.read().clone();
                                    spawn(async move {
                                        match topic_contract::edit_poll(
                                            owner,
                                            topic_id,
                                            part,
                                            poll_id,
                                            updated,
                                        )
                                        .await
                                        {
                                            Ok(()) => editing.set(false),
                                            Err(msg) => edit_error.set(Some(msg)),
                                        }
                                        edit_busy.set(false);
                                    });
                                }
                            },
                            {if *edit_busy.read() { t("Saving…") } else { t("Save poll") }}
                        }
                    }
                }
            } else {
                div { class: "flex items-start justify-between gap-2",
                    p { class: "text-sm font-medium text-text", "{poll.title}" }
                    if can_edit {
                        button {
                            r#type: "button",
                            class: "text-xs text-accent hover:underline shrink-0",
                            onclick: {
                                let q = poll.title.clone();
                                let opts = poll.options.clone();
                                move |_| {
                                    edit_question.set(q.clone());
                                    edit_options.set(opts.clone());
                                    edit_error.set(None);
                                    editing.set(true);
                                }
                            },
                            {t("Edit poll")}
                        }
                    }
                }
                if !poll.description.trim().is_empty() {
                    p { class: "mt-1 text-xs text-text-muted", "{poll.description}" }
                }
                div { class: "mt-2 flex flex-col gap-1.5",
                    for (index, option) in poll.options.iter().enumerate() {
                        {
                            let count = counts
                                .get(index)
                                .map(|members| members.len())
                                .unwrap_or(0);
                            let pct = if total > 0 {
                                (count * 100) / total
                            } else {
                                0
                            };
                            let idx = index as u16;
                            let is_selected = my_votes.contains(&idx);
                            let next_choices = if poll.multiselect {
                                let mut next = my_votes.clone();
                                if let Some(pos) = next.iter().position(|&v| v == idx) {
                                    next.remove(pos);
                                } else {
                                    next.push(idx);
                                    next.compact_sort();
                                }
                                next
                            } else {
                                vec![idx]
                            };
                            let option = option.clone();
                            let btn_class = if is_selected {
                                "relative overflow-hidden flex items-center justify-between gap-3 px-3 py-1.5 rounded-lg border border-accent bg-accent/10 text-sm text-text hover:bg-panel disabled:opacity-60"
                            } else {
                                "relative overflow-hidden flex items-center justify-between gap-3 px-3 py-1.5 rounded-lg border border-border text-sm text-text hover:bg-panel disabled:opacity-60"
                            };
                            rsx! {
                                button {
                                    key: "poll-choice-{index}",
                                    r#type: "button",
                                    class: "{btn_class}",
                                    disabled: closed || !can_participate,
                                    onclick: move |_| {
                                        if closed || !can_participate {
                                            return;
                                        }
                                        let choices = next_choices.clone();
                                        spawn(async move {
                                            if let Err(err) = topic_contract::vote(
                                                owner,
                                                topic_id,
                                                part,
                                                poll_id,
                                                choices,
                                            )
                                            .await
                                            {
                                                crate::components::app::toasts::show_error(err);
                                            }
                                        });
                                    },
                                    if show_results && total > 0 {
                                        div {
                                            class: "absolute inset-y-0 left-0 bg-accent/15 pointer-events-none",
                                            style: "width: {pct}%;",
                                        }
                                    }
                                    span { class: "relative z-10", "{option}" }
                                    if show_results {
                                        span { class: "relative z-10 text-xs text-text-muted",
                                            if total > 0 {
                                                "{count} ({pct}%)"
                                            } else {
                                                "{count}"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                p { class: "mt-2 text-[11px] text-text-muted",
                    {if show_results {
                        tf("{count} votes", &[("count", &total.to_string())])
                    } else {
                        match poll.results_visibility {
                            fora_core::board_state::content::PollResultsVisibility::AfterVote => {
                                t("Results visible after voting")
                            }
                            fora_core::board_state::content::PollResultsVisibility::AfterClose => {
                                t("Results visible after poll closes")
                            }
                            fora_core::board_state::content::PollResultsVisibility::Always => {
                                t("0 votes")
                            }
                        }
                    }}
                    if !my_votes.is_empty() { " · " {t("Vote recorded.")} }
                    if poll.multiselect { " · " {t("multiple choice")} }
                    if let Some(closes) = poll.closes_at {
                        if closed {
                            " · " {t("closed")}
                        } else {
                            " · " {tf("closes {time}", &[("time", &format_full_time(closes))])}
                        }
                    }
                    if edited { " · " {t("edited")} }
                }
            }
        }
    }
}
