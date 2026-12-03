//! Dedicated full-width in-page Reply composer (A2 + B1, SMF/Bitcointalk style)
//! with live full-width preview above the textarea, single-row mobile-scrollable
//! toolbar, `📷 Image` quick trigger, collapsible `+ Additional Options...`
//! (Images + Poll), `auto_send`, and `Ctrl+Enter`.

use super::helpers::refresh_topic_reply_mentions;
use super::{TOPIC_IMAGE_INPUT_ID, TOPIC_REPLY_INPUT_ID};
use crate::components::app::topic_contract;
use crate::components::app::{Route, BOARDS, READING_WIDTH};
use crate::components::conversation::emoji_picker::EmojiPicker;
use crate::components::conversation::image_composer::{
    open_file_input, ComposerAttachment, ComposerAttachmentState, ImageComposerPanel,
    MarkdownToolbar, RichMessageBody,
};
use crate::util::image_processing::ImageMode;
use crate::util::mentions::{MentionAutocomplete, MentionDirectory};
use dioxus::prelude::*;
use ed25519_dalek::VerifyingKey;
use plaza_core::board_state::content::PollResultsVisibility;
use plaza_core::board_state::images::ImageRef;
use plaza_core::board_state::member::MemberId;
use plaza_core::board_state::message::MessageId;

#[component]
pub fn ReplyComposerView(
    board_id: String,
    title: String,
    section_name: Option<String>,
    owner: VerifyingKey,
    topic_id: MessageId,
    part: u32,
    effective_section_id: Option<MessageId>,
    self_id: MemberId,
    max_message: usize,
    images_allowed: bool,
    mention_dir: MentionDirectory,
    mut reply: Signal<String>,
    mut attachments: Signal<Vec<ComposerAttachment>>,
    next_attachment_id: Signal<u64>,
    image_mode: Signal<ImageMode>,
    mut mention_autocomplete: Signal<Option<MentionAutocomplete>>,
    mut compose_open: Signal<bool>,
    mut auto_send: Signal<bool>,
    mut reply_preview: Signal<bool>,
    mut reply_emoji: Signal<bool>,
    mut poll_mode: Signal<bool>,
    mut poll_question: Signal<String>,
    mut poll_options: Signal<Vec<String>>,
    mut poll_multiselect: Signal<bool>,
    mut poll_days: Signal<String>,
    mut poll_results: Signal<PollResultsVisibility>,
    mut poll_busy: Signal<bool>,
    mut additional_open: Signal<bool>,
    mut draft_save_seq: Signal<u64>,
    busy: Signal<bool>,
    mut error: Signal<Option<String>>,
    required_pow: u8,
    mut pow_progress: Signal<Option<crate::util::pow_miner::PowProgress>>,
    mut pow_cancel: Signal<Option<std::rc::Rc<std::cell::Cell<bool>>>>,
    on_submit: EventHandler<()>,
) -> Element {
    let width_class = READING_WIDTH.read().container_class();
    let att_count = attachments.read().len();
    let has_uploading = attachments
        .read()
        .iter()
        .any(|att| matches!(att.state, ComposerAttachmentState::Uploading));
    let has_ready_images = attachments
        .read()
        .iter()
        .any(|att| matches!(att.state, ComposerAttachmentState::Ready(_)));
    let show_extra = *additional_open.read() || att_count > 0 || *poll_mode.read();
    let is_public_board = BOARDS
        .read()
        .map
        .get(&owner)
        .is_some_and(|b| !b.is_private());
    let board_listed_in_directory = is_public_board
        && crate::components::app::directory_contract::listing_for_board(&owner).is_some();
    let share_dir_for_board =
        crate::components::app::share_directory_activity_for_board(&owner);

    use_effect(move || {
        if is_public_board
            && !*crate::components::app::directory_contract::DIRECTORY_SYNCED.peek()
        {
            spawn(async {
                let _ = crate::components::app::directory_contract::load_directory(false).await;
            });
        }
    });

    let mention_context = mention_autocomplete.read().clone();
    let mention_items = mention_context
        .as_ref()
        .map(|ctx| mention_dir.search(&ctx.query))
        .unwrap_or_default();

    let preview_imgs: Vec<ImageRef> = attachments
        .read()
        .iter()
        .filter_map(ComposerAttachment::ready_image)
        .collect();
    let preview_html = if *reply_preview.read() {
        mention_dir.render_html(&reply.read(), Some(self_id))
    } else {
        String::new()
    };

    let navigator = navigator();
    let home_nav = navigator.clone();
    let home_board_id = board_id.clone();
    let sec_nav = navigator.clone();
    let sec_board_id = board_id.clone();

    rsx! {
        div { class: "{width_class} py-3 sm:py-4 flex flex-col gap-3",
            // Breadcrumb bar (SMF style)
            div { class: "flex items-center justify-between gap-2 flex-wrap text-xs sm:text-sm",
                div { class: "flex items-center gap-1.5 text-text-muted min-w-0 flex-wrap",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1 text-text-muted hover:text-accent transition-colors",
                        onclick: move |_| {
                            auto_send.set(false);
                            compose_open.set(false);
                            home_nav.push(Route::Posts {
                                board_id: home_board_id.clone(),
                            });
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdHome,
                            size: 14,
                            class: "text-accent",
                        }
                        span { "Home" }
                    }
                    if let Some(ref sec) = section_name {
                        span { "›" }
                        if let Some(sec_id) = effective_section_id {
                            button {
                                r#type: "button",
                                class: "text-text-muted hover:text-accent transition-colors",
                                onclick: move |_| {
                                    auto_send.set(false);
                                    compose_open.set(false);
                                    sec_nav.push(Route::PostsInCategory {
                                        board_id: sec_board_id.clone(),
                                        category_id: bs58::encode(sec_id.as_bytes()).into_string(),
                                    });
                                },
                                "{sec}"
                            }
                        } else {
                            span { "{sec}" }
                        }
                    }
                    span { "›" }
                    span { class: "text-text font-medium truncate",
                        "Post reply ({title})"
                    }
                }
                button {
                    r#type: "button",
                    class: "text-xs sm:text-sm text-accent hover:underline flex-shrink-0",
                    onclick: move |_| {
                        auto_send.set(false);
                        compose_open.set(false);
                    },
                    "← Back to topic"
                }
            }

            // Live full-width preview above the composer (matches real reading width)
            if *reply_preview.read() && !*poll_mode.read() {
                div { class: "border border-border rounded-lg overflow-hidden bg-panel",
                    div { class: "px-3 sm:px-4 py-2 bg-surface/60 border-b border-border flex items-center justify-between text-xs",
                        span { class: "font-semibold text-text", "Preview — Re: {title}" }
                        button {
                            r#type: "button",
                            class: "text-text-muted hover:text-text",
                            onclick: move |_| reply_preview.set(false),
                            "Hide preview"
                        }
                    }
                    div { class: "px-3 sm:px-4 py-3.5 min-h-[72px]",
                        if preview_html.is_empty() && preview_imgs.is_empty() {
                            p { class: "text-xs text-text-muted italic", "Nothing to preview yet." }
                        } else {
                            RichMessageBody {
                                html: preview_html,
                                images: preview_imgs,
                                auto_load: true,
                            }
                        }
                    }
                }
            }

            // Main composer box (full width)
            div { class: "border border-border rounded-none sm:rounded-lg overflow-hidden bg-panel flex flex-col",
                div { class: "px-3 sm:px-4 py-2 bg-surface/70 border-b border-border flex items-center justify-between gap-2",
                    span { class: "text-sm font-semibold text-text",
                        if *poll_mode.read() { "Create Poll Reply" } else { "Post reply" }
                    }
                    if !*poll_mode.read() {
                        span {
                            class: if reply.read().len() > max_message {
                                "text-xs text-red-400"
                            } else {
                                "text-xs text-text-muted"
                            },
                            "{reply.read().len()}/{max_message}"
                        }
                    }
                }

                div { class: "p-3 sm:p-4 flex flex-col gap-3",
                    if !*poll_mode.read() {
                        // Single-row scrollable toolbar on mobile, wraps cleanly on desktop
                        div { class: "flex items-center gap-1.5 flex-nowrap overflow-x-auto sm:flex-wrap pb-0.5",
                            div { class: "flex items-center gap-1 flex-shrink-0",
                                MarkdownToolbar {
                                    textarea_id: TOPIC_REPLY_INPUT_ID.to_string(),
                                    text: reply,
                                }
                            }
                            button {
                                r#type: "button",
                                class: "inline-flex items-center justify-center px-2 py-1 text-xs rounded bg-surface hover:bg-surface-hover text-text flex-shrink-0",
                                title: "Insert emoji",
                                onclick: move |_| {
                                    let next = !*reply_emoji.peek();
                                    reply_emoji.set(next);
                                },
                                crate::components::icons::Ld {
                                    icon: dioxus_free_icons::icons::ld_icons::LdSmile,
                                    size: 15,
                                    class: "text-accent",
                                }
                            }
                            if images_allowed {
                                button {
                                    r#type: "button",
                                    class: if att_count > 0 {
                                        "inline-flex items-center gap-1 px-2 py-1 text-xs rounded bg-accent/20 text-accent border border-accent/50 flex-shrink-0"
                                    } else {
                                        "inline-flex items-center gap-1 px-2 py-1 text-xs rounded bg-surface hover:bg-surface-hover border border-border text-text flex-shrink-0"
                                    },
                                    title: "Attach image",
                                    onclick: move |_| {
                                        additional_open.set(true);
                                        open_file_input(TOPIC_IMAGE_INPUT_ID);
                                    },
                                    crate::components::icons::Ld {
                                        icon: dioxus_free_icons::icons::ld_icons::LdCamera,
                                        size: 14,
                                        class: "text-accent",
                                    }
                                    if att_count > 0 {
                                        span { "Image ({att_count})" }
                                    } else {
                                        span { "Image" }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: if *reply_preview.read() {
                                    "ml-auto px-2.5 py-1 text-xs rounded bg-accent/20 text-accent border border-accent/50 flex-shrink-0"
                                } else {
                                    "ml-auto px-2.5 py-1 text-xs rounded bg-surface hover:bg-surface-hover text-accent flex-shrink-0"
                                },
                                onclick: move |_| {
                                    let next = !*reply_preview.peek();
                                    reply_preview.set(next);
                                },
                                if *reply_preview.read() { "Hide Preview" } else { "Preview" }
                            }
                        }

                        // Emoji picker popover + large resizable full-width textarea
                        div { class: "relative",
                            if *reply_emoji.read() {
                                div {
                                    class: "fixed inset-0 z-40",
                                    onclick: move |_| reply_emoji.set(false),
                                }
                                div { class: "absolute left-0 top-0 z-50",
                                    EmojiPicker {
                                        close_on_select: false,
                                        on_select: move |emoji: String| {
                                            reply.with_mut(|text| text.push_str(&emoji));
                                            let val = reply.peek().clone();
                                            BOARDS.with_mut(|boards| {
                                                if let Some(board) = boards.map.get_mut(&owner) {
                                                    board.set_topic_draft(topic_id, &val);
                                                }
                                            });
                                        },
                                        on_close: move |_| reply_emoji.set(false),
                                    }
                                }
                            }
                            textarea {
                                id: "{TOPIC_REPLY_INPUT_ID}",
                                class: "w-full px-3 sm:px-4 py-2.5 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent resize-y min-h-[240px] sm:min-h-[340px] text-sm leading-relaxed",
                                dir: "auto",
                                placeholder: "Type your message...",
                                rows: "12",
                                value: "{reply}",
                                oninput: move |event| {
                                    let value = event.value();
                                    reply.set(value.clone());
                                    refresh_topic_reply_mentions(mention_autocomplete);
                                    BOARDS.with_mut(|boards| {
                                        if let Some(board) = boards.map.get_mut(&owner) {
                                            board.set_topic_draft(topic_id, &value);
                                        }
                                    });
                                    let seq = draft_save_seq.peek().wrapping_add(1);
                                    draft_save_seq.set(seq);
                                    spawn(async move {
                                        crate::util::sleep(std::time::Duration::from_millis(600)).await;
                                        if *draft_save_seq.peek() == seq {
                                            let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
                                        }
                                    });
                                },
                                onclick: move |_| refresh_topic_reply_mentions(mention_autocomplete),
                                onkeyup: move |event| {
                                    if !matches!(
                                        event.key(),
                                        Key::ArrowDown | Key::ArrowUp | Key::Enter | Key::Tab | Key::Escape
                                    ) {
                                        refresh_topic_reply_mentions(mention_autocomplete);
                                    }
                                },
                                onkeydown: {
                                    let items = mention_items.clone();
                                    move |event: KeyboardEvent| {
                                        let current_ctx = mention_autocomplete.read().clone();
                                        if let Some(ctx) = current_ctx {
                                            if !items.is_empty() {
                                                match event.key() {
                                                    Key::ArrowDown => {
                                                        event.prevent_default();
                                                        let mut next = ctx;
                                                        next.selected = (next.selected + 1) % items.len();
                                                        mention_autocomplete.set(Some(next));
                                                        return;
                                                    }
                                                    Key::ArrowUp => {
                                                        event.prevent_default();
                                                        let mut next = ctx;
                                                        next.selected = if next.selected == 0 {
                                                            items.len() - 1
                                                        } else {
                                                            next.selected - 1
                                                        };
                                                        mention_autocomplete.set(Some(next));
                                                        return;
                                                    }
                                                    Key::Enter | Key::Tab => {
                                                        if let Some(member) = items.get(ctx.selected) {
                                                            event.prevent_default();
                                                            let value = crate::util::mentions::replace_context(
                                                                TOPIC_REPLY_INPUT_ID,
                                                                &ctx,
                                                                member,
                                                            );
                                                            BOARDS.with_mut(|boards| {
                                                                if let Some(board) = boards.map.get_mut(&owner) {
                                                                    board.set_topic_draft(topic_id, &value);
                                                                }
                                                            });
                                                            reply.set(value);
                                                            mention_autocomplete.set(None);
                                                            return;
                                                        }
                                                    }
                                                    Key::Escape => {
                                                        event.prevent_default();
                                                        mention_autocomplete.set(None);
                                                        return;
                                                    }
                                                    _ => {}
                                                }
                                            } else if event.key() == Key::Escape {
                                                mention_autocomplete.set(None);
                                                return;
                                            }
                                        }
                                        if event.key() == Key::Enter
                                            && (event.modifiers().ctrl() || event.modifiers().meta())
                                        {
                                            event.prevent_default();
                                            on_submit.call(());
                                        }
                                    }
                                },
                            }
                            if let Some(context) = mention_context.clone() {
                                if !mention_items.is_empty() {
                                    div {
                                        class: "mention-autocomplete absolute left-0 right-0 top-full z-50 mt-1 max-h-64 overflow-y-auto rounded-lg border border-border bg-panel shadow-xl",
                                        for (index, member) in mention_items.iter().enumerate() {
                                            button {
                                                r#type: "button",
                                                class: if index == context.selected {
                                                    "mention-option flex w-full items-center px-3 py-2 text-left text-sm bg-accent text-white"
                                                } else {
                                                    "mention-option flex w-full items-center px-3 py-2 text-left text-sm text-text hover:bg-surface-hover"
                                                },
                                                onmousedown: move |evt| evt.prevent_default(),
                                                onclick: {
                                                    let member = member.clone();
                                                    let context = context.clone();
                                                    move |_| {
                                                        let value = crate::util::mentions::replace_context(
                                                            TOPIC_REPLY_INPUT_ID,
                                                            &context,
                                                            &member,
                                                        );
                                                        BOARDS.with_mut(|boards| {
                                                            if let Some(board) = boards.map.get_mut(&owner) {
                                                                board.set_topic_draft(topic_id, &value);
                                                            }
                                                        });
                                                        reply.set(value);
                                                        mention_autocomplete.set(None);
                                                    }
                                                },
                                                "@{member.name}"
                                            }
                                        }
                                        div { class: "px-3 py-1.5 text-[10px] text-text-muted border-t border-border",
                                            "↑↓ select · Enter insert · Esc close"
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Collapsible "+ Additional Options..." (B1: Images + Poll)
                    div { class: "pt-1",
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1.5 text-xs font-semibold text-accent hover:underline",
                            onclick: move |_| {
                                let next = !*additional_open.peek();
                                additional_open.set(next);
                            },
                            if show_extra { "− Additional Options..." } else { "+ Additional Options..." }
                            if !show_extra {
                                span { class: "font-normal text-text-muted",
                                    if images_allowed { "(Images, Poll)" } else { "(Poll)" }
                                }
                            }
                        }

                        // Keep ImageComposerPanel mounted so 📷 Image in toolbar triggers its file input on first click!
                        if images_allowed && !*poll_mode.read() {
                            div { class: if show_extra { "mt-2" } else { "hidden" },
                                ImageComposerPanel {
                                    input_id: TOPIC_IMAGE_INPUT_ID.to_string(),
                                    owner,
                                    section_id: effective_section_id,
                                    attachments,
                                    next_id: next_attachment_id,
                                    image_mode,
                                    body_text: reply,
                                }
                            }
                        }

                        if show_extra {
                            div { class: "mt-3 pt-3 border-t border-border space-y-3",
                                label { class: "inline-flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                                    input {
                                        r#type: "checkbox",
                                        checked: *poll_mode.read(),
                                        onchange: move |e| poll_mode.set(e.checked()),
                                    }
                                    "Create a poll instead of a text reply"
                                }

                                if *poll_mode.read() {
                                    div { class: "flex flex-col gap-2 bg-surface/50 border border-border rounded-lg p-3",
                                        input {
                                            class: "w-full px-3 py-2 bg-panel border border-border rounded-lg text-sm text-text",
                                            placeholder: "Poll question",
                                            value: "{poll_question}",
                                            oninput: move |event| poll_question.set(event.value()),
                                        }
                                        for (index, option) in poll_options.read().iter().enumerate() {
                                            div {
                                                key: "poll-opt-{index}",
                                                class: "flex items-center gap-2",
                                                input {
                                                    class: "flex-1 px-3 py-2 bg-panel border border-border rounded-lg text-sm text-text",
                                                    placeholder: "Option {index + 1}",
                                                    value: "{option}",
                                                    oninput: move |event| {
                                                        let value = event.value();
                                                        poll_options.with_mut(|list| {
                                                            if let Some(slot) = list.get_mut(index) {
                                                                *slot = value;
                                                            }
                                                        });
                                                    },
                                                }
                                                if poll_options.read().len() > 2 {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-1 text-xs text-text-muted hover:text-red-400",
                                                        onclick: move |_| {
                                                            poll_options.with_mut(|list| {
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
                                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                                            button {
                                                r#type: "button",
                                                class: "text-xs text-accent hover:underline",
                                                onclick: move |_| {
                                                    poll_options.with_mut(|list| {
                                                        if list.len() < 10 {
                                                            list.push(String::new());
                                                        }
                                                    });
                                                },
                                                "+ Add option"
                                            }
                                            label { class: "flex items-center gap-1.5 text-xs text-text-muted cursor-pointer select-none",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: *poll_multiselect.read(),
                                                    onchange: move |event| poll_multiselect.set(event.checked()),
                                                }
                                                "Allow multiple choices"
                                            }
                                        }
                                        div { class: "flex flex-wrap items-center gap-3 text-xs text-text-muted",
                                            label { class: "flex items-center gap-1.5",
                                                "Closes in"
                                                input {
                                                    r#type: "number",
                                                    min: "0",
                                                    max: "365",
                                                    class: "w-16 px-2 py-1 bg-panel border border-border rounded text-xs text-text",
                                                    value: "{poll_days}",
                                                    oninput: move |e| poll_days.set(e.value()),
                                                }
                                                "days (0 = never)"
                                            }
                                            label { class: "flex items-center gap-1.5",
                                                "Results"
                                                select {
                                                    class: "px-2 py-1 bg-panel border border-border rounded text-xs text-text",
                                                    value: match *poll_results.read() {
                                                        PollResultsVisibility::Always => "always",
                                                        PollResultsVisibility::AfterVote => "after_vote",
                                                        PollResultsVisibility::AfterClose => "after_close",
                                                    },
                                                    onchange: move |e| {
                                                        let vis = match e.value().as_str() {
                                                            "after_vote" => PollResultsVisibility::AfterVote,
                                                            "after_close" => PollResultsVisibility::AfterClose,
                                                            _ => PollResultsVisibility::Always,
                                                        };
                                                        poll_results.set(vis);
                                                    },
                                                    option { value: "always", "Always" }
                                                    option { value: "after_vote", "After voting" }
                                                    option { value: "after_close", "After close" }
                                                }
                                            }
                                        }
                                        div { class: "flex justify-end gap-2 pt-1",
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 rounded-lg border border-border text-xs text-text",
                                                onclick: move |_| poll_mode.set(false),
                                                "Back to text reply"
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 rounded-lg bg-accent text-white text-xs font-medium disabled:opacity-50",
                                                disabled: *poll_busy.read(),
                                                onclick: move |_| {
                                                    if *poll_busy.read() {
                                                        return;
                                                    }
                                                    let question = poll_question.read().clone();
                                                    let options = poll_options.read().clone();
                                                    let multiselect = *poll_multiselect.read();
                                                    let days = poll_days
                                                        .read()
                                                        .trim()
                                                        .parse::<i64>()
                                                        .unwrap_or(0)
                                                        .clamp(0, 365);
                                                    let closes_at = if days > 0 {
                                                        let now = plaza_core::board_state::rate_limit::system_time_ms(
                                                            crate::util::get_current_system_time(),
                                                        );
                                                        Some(now + days * 86_400_000)
                                                    } else {
                                                        None
                                                    };
                                                    let results_visibility = *poll_results.read();
                                                    poll_busy.set(true);
                                                    error.set(None);
                                                    let cancel_flag = std::rc::Rc::new(std::cell::Cell::new(false));
                                                    pow_cancel.set(Some(cancel_flag.clone()));
                                                    pow_progress.set(None);
                                                    spawn(async move {
                                                        match topic_contract::send_poll_reply_with_pow(
                                                            owner,
                                                            topic_id,
                                                            part,
                                                            question,
                                                            options,
                                                            multiselect,
                                                            closes_at,
                                                            results_visibility,
                                                            cancel_flag,
                                                            move |prog| pow_progress.set(Some(prog)),
                                                        )
                                                        .await
                                                        {
                                                            Ok(()) => {
                                                                poll_question.set(String::new());
                                                                poll_options.set(vec![String::new(), String::new()]);
                                                                poll_multiselect.set(false);
                                                                poll_days.set("0".to_string());
                                                                poll_results.set(PollResultsVisibility::Always);
                                                                poll_mode.set(false);
                                                                compose_open.set(false);
                                                            }
                                                            Err(message) => error.set(Some(message)),
                                                        }
                                                        pow_progress.set(None);
                                                        pow_cancel.set(None);
                                                        poll_busy.set(false);
                                                    });
                                                },
                                                if *poll_busy.read() { "Creating…" } else { "Create poll" }
                                            }
                                        }
                                    }
                                }

                                if board_listed_in_directory {
                                    div { class: "pt-2 border-t border-border/60",
                                        label { class: "flex items-start gap-2.5 cursor-pointer",
                                            input {
                                                r#type: "checkbox",
                                                class: "mt-0.5 w-3.5 h-3.5 rounded border-border accent-accent",
                                                checked: share_dir_for_board,
                                                onchange: move |evt| {
                                                    crate::components::app::set_share_directory_activity_for_board(
                                                        owner,
                                                        evt.checked(),
                                                    );
                                                },
                                            }
                                            div { class: "flex flex-col",
                                                span { class: "text-xs font-medium text-text",
                                                    "Share activity on this board with Public Directory"
                                                }
                                                span { class: "text-[11px] text-text-muted",
                                                    "Sends at most one anonymous daily PoW ping for this board (no message text or identity shared). Saved for this board."
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some(prog) = *pow_progress.read() {
                        div { class: "rounded-lg border border-accent/40 bg-accent/10 p-2.5 space-y-1.5",
                            div { class: "flex items-center justify-between gap-2 text-xs",
                                span { class: "text-text font-medium",
                                    "Computing {prog.target_bits}-bit reply PoW… ({prog.hashes_done} hashes)"
                                }
                                button {
                                    r#type: "button",
                                    class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-xs text-text",
                                    onclick: move |_| {
                                        if let Some(flag) = pow_cancel.peek().as_ref() {
                                            flag.set(true);
                                        }
                                    },
                                    "Cancel"
                                }
                            }
                            div { class: "w-full h-1.5 rounded-full bg-surface overflow-hidden",
                                div {
                                    class: "h-full bg-accent transition-all",
                                    style: "width: {prog.approx_percent()}%",
                                }
                            }
                        }
                    }
                    if *auto_send.read() {
                        p { class: "text-xs text-accent",
                            "Uploading, the post will be published automatically."
                        }
                    }
                    if let Some(message) = error.read().as_ref() {
                        p { class: "text-sm text-red-400", "{message}" }
                    }
                }

                // Footer bar (SMF style + mobile-friendly)
                if !*poll_mode.read() {
                    div { class: "px-3 sm:px-4 py-2.5 bg-surface/60 border-t border-border flex items-center justify-between gap-2 flex-wrap",
                        div { class: "flex items-center gap-2",
                            span { class: "hidden md:inline text-xs text-text-muted",
                                "Press Ctrl+Enter to send"
                            }
                            if required_pow > 0 {
                                span {
                                    class: "px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-[11px] text-icon-warn font-medium",
                                    title: "This discussion requires client-side Proof-of-Work to post a reply.",
                                    "Requires {required_pow}b PoW"
                                }
                            }
                        }
                        div { class: "flex items-center gap-2 ml-auto",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg border border-border text-xs sm:text-sm text-text hover:bg-surface",
                                onclick: move |_| {
                                    auto_send.set(false);
                                    compose_open.set(false);
                                },
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg border border-border text-xs sm:text-sm text-text hover:bg-surface",
                                onclick: move |_| {
                                    let next = !*reply_preview.peek();
                                    reply_preview.set(next);
                                },
                                if *reply_preview.read() { "Hide Preview" } else { "Preview" }
                            }
                            button {
                                r#type: "button",
                                disabled: *busy.read()
                                    || (reply.read().trim().is_empty()
                                        && !has_ready_images
                                        && !has_uploading),
                                class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs sm:text-sm font-medium",
                                onclick: move |_| on_submit.call(()),
                                if *busy.read() {
                                    "Sending…"
                                } else if *auto_send.read() {
                                    "Waiting for upload…"
                                } else {
                                    "Send Reply"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
