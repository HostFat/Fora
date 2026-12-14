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
use crate::i18n::{t, tf};
use crate::util::image_processing::ImageMode;
use crate::util::mentions::{MentionAutocomplete, MentionDirectory};
use dioxus::prelude::*;
use fora_core::board_state::content::PollResultsVisibility;
use fora_core::board_state::images::ImageRef;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::KeySetId;

#[component]
pub fn ReplyComposerView(
    board_id: String,
    title: String,
    section_name: Option<String>,
    owner: KeySetId,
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
    let dragging_files = use_signal(|| false);

    #[cfg(target_arch = "wasm32")]
    {
        let _drop_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_file_drop_listener(
                dragging_files,
                move || images_allowed && !*poll_mode.peek(),
                move |files| {
                    let mode = *image_mode.peek();
                    crate::components::conversation::image_composer::upload_dropped_forum_files(
                        files,
                        owner,
                        effective_section_id,
                        mode,
                        attachments,
                        next_attachment_id,
                        reply,
                        additional_open,
                    );
                    true
                },
            )
        });
    }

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

    let (preview_html, preview_imgs) = if *reply_preview.read() {
        let imgs: Vec<ImageRef> = attachments
            .read()
            .iter()
            .filter_map(ComposerAttachment::ready_image)
            .collect();
        let html = mention_dir.render_html(&reply.read(), Some(self_id));
        (html, imgs)
    } else {
        (String::new(), Vec::new())
    };

    let navigator = navigator();
    let home_nav = navigator;
    let home_board_id = board_id.clone();
    let sec_nav = navigator;
    let sec_board_id = board_id.clone();

    use_drop(move || {
        if let Ok(text) = reply.try_peek() {
            let needs_update = BOARDS
                .peek()
                .map
                .get(&owner)
                .is_some_and(|board| board.topic_draft(&topic_id) != text.as_str());
            if needs_update {
                let text = text.clone();
                BOARDS.with_mut(|boards| {
                    if let Some(board) = boards.map.get_mut(&owner) {
                        board.set_topic_draft(topic_id, &text);
                    }
                });
            }
        }
        if let Ok(slot) = pow_cancel.try_peek() {
            if let Some(flag) = slot.as_ref() {
                flag.set(true);
            }
        }
        if let Ok(mut w) = pow_cancel.try_write() {
            *w = None;
        }
        if let Ok(mut w) = pow_progress.try_write() {
            *w = None;
        }
        if let Ok(mut w) = poll_busy.try_write() {
            *w = false;
        }
    });

    let mut cancel_and_close = move || {
        if let Some(flag) = pow_cancel.peek().as_ref() {
            flag.set(true);
        }
        pow_cancel.set(None);
        pow_progress.set(None);
        poll_busy.set(false);
        auto_send.set(false);
        compose_open.set(false);
    };

    rsx! {
        div { class: "{width_class} py-3 sm:py-4 flex flex-col gap-3",
            // Breadcrumb bar (SMF style)
            div { class: "flex items-center justify-between gap-2 flex-wrap text-xs sm:text-sm",
                div { class: "flex items-center gap-1.5 text-text-muted min-w-0 flex-wrap",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1 text-text-muted hover:text-accent transition-colors",
                        onclick: move |_| {
                            cancel_and_close();
                            home_nav.push(Route::Posts {
                                board_id: home_board_id.clone(),
                            });
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdHome,
                            size: 14,
                            class: "text-accent",
                        }
                        span { {t("Home")} }
                    }
                    if let Some(ref sec) = section_name {
                        span { "›" }
                        if let Some(sec_id) = effective_section_id {
                            button {
                                r#type: "button",
                                class: "text-text-muted hover:text-accent transition-colors",
                                onclick: move |_| {
                                    cancel_and_close();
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
                        {tf("Post reply ({title})", &[("title", &title)])}
                    }
                }
                button {
                    r#type: "button",
                    class: "text-xs sm:text-sm text-accent hover:underline flex-shrink-0",
                    onclick: move |_| {
                        cancel_and_close();
                    },
                    {t("← Back to topic")}
                }
            }

            // Live full-width preview above the composer (matches real reading width)
            if *reply_preview.read() && !*poll_mode.read() {
                div { class: "border border-border rounded-lg overflow-hidden bg-panel",
                    div { class: "px-3 sm:px-4 py-2 bg-surface/60 border-b border-border flex items-center justify-between gap-2 text-xs",
                        span {
                            class: "font-semibold text-text truncate min-w-0",
                            title: tf("Preview — Re: {title}", &[("title", &title)]),
                            {tf("Preview — Re: {title}", &[("title", &title)])}
                        }
                        button {
                            r#type: "button",
                            class: "text-text-muted hover:text-text flex-shrink-0",
                            onclick: move |_| reply_preview.set(false),
                            {t("Hide preview")}
                        }
                    }
                    div { class: "px-3 sm:px-4 py-3.5 min-h-[72px]",
                        if preview_html.is_empty() && preview_imgs.is_empty() {
                            p { class: "text-xs text-text-muted italic", {t("Nothing to preview yet.")} }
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
            crate::components::conversation::image_composer::FileDropOverlay {
                active: *dragging_files.read(),
                title: t("Drop files to attach to your reply"),
                subtitle: t("Images, videos (WebM/MP4), or generic files up to 20 MiB."),
            }
            div { class: "border border-border rounded-none sm:rounded-lg overflow-hidden bg-panel flex flex-col",
                div { class: "px-3 sm:px-4 py-2 bg-surface/70 border-b border-border flex items-center justify-between gap-2",
                    span { class: "text-sm font-semibold text-text",
                        {if *poll_mode.read() { t("Create Poll Reply") } else { t("Post reply") }}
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
                                title: t("Insert emoji"),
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
                                    title: t("Attach image"),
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
                                        span { {tf("Image ({count})", &[("count", &att_count.to_string())])} }
                                    } else {
                                        span { {t("Image")} }
                                    }
                                }
                                crate::components::file_attachments::AttachFileButton {
                                    owner,
                                    input_id: "topic-reply-file-input".to_string(),
                                    on_attached: move |token: String| {
                                        let mut cur = reply.peek().clone();
                                        if !cur.is_empty() && !cur.ends_with('\n') {
                                            cur.push('\n');
                                        }
                                        cur.push_str(&token);
                                        cur.push('\n');
                                        reply.set(cur);
                                    },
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
                                {if *reply_preview.read() { t("Hide Preview") } else { t("Preview") }}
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
                                placeholder: t("Type your message..."),
                                rows: "12",
                                value: "{reply}",
                                oninput: move |event| {
                                    let value = event.value();
                                    reply.set(value);
                                    refresh_topic_reply_mentions(mention_autocomplete);
                                    let seq = draft_save_seq.peek().wrapping_add(1);
                                    draft_save_seq.set(seq);
                                    spawn(async move {
                                        crate::util::sleep(std::time::Duration::from_millis(600)).await;
                                        if *draft_save_seq.peek() == seq {
                                            let latest = reply.peek().clone();
                                            BOARDS.with_mut(|boards| {
                                                if let Some(board) = boards.map.get_mut(&owner) {
                                                    board.set_topic_draft(topic_id, &latest);
                                                }
                                            });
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
                                            {t("↑↓ select · Enter insert · Esc close")}
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if images_allowed && !*poll_mode.read() {
                        p { class: "text-[11px] text-text-muted",
                            {t("Tip: drag & drop files here or press Ctrl+V to paste images.")}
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
                            {if show_extra { t("− Additional Options...") } else { t("+ Additional Options...") }}
                            if !show_extra {
                                span { class: "font-normal text-text-muted",
                                    {if images_allowed { t("(Images, Poll)") } else { t("(Poll)") }}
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
                                    handle_local_drop: false,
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
                                    {t("Create a poll instead of a text reply")}
                                }

                                if *poll_mode.read() {
                                    crate::components::compose_modal::PollBuilderSection {
                                        question: Some(poll_question),
                                        options: poll_options,
                                        multiselect: poll_multiselect,
                                        days: poll_days,
                                        results: poll_results,
                                        footer: Some(rsx! {
                                            div { class: "flex justify-end gap-2 pt-1",
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 rounded-lg border border-border text-xs text-text",
                                                    onclick: move |_| poll_mode.set(false),
                                                    {t("Back to text reply")}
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
                                                            let now = fora_core::board_state::rate_limit::system_time_ms(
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
                                                    {if *poll_busy.read() { t("Creating…") } else { t("Create poll") }}
                                                }
                                            }
                                        }),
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
                                                    {t("Share activity on this forum with Public Directory")}
                                                }
                                                span { class: "text-[11px] text-text-muted",
                                                    {t("Sends at most one anonymous daily PoW ping for this forum (no message text or identity shared). Saved for this forum.")}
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
                                    {tf("Computing {bits}-bit reply PoW… ({hashes} hashes)", &[("bits", &prog.target_bits.to_string()), ("hashes", &prog.hashes_done.to_string())])}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-xs text-text",
                                    onclick: move |_| {
                                        if let Some(flag) = pow_cancel.peek().as_ref() {
                                            flag.set(true);
                                        }
                                    },
                                    {t("Cancel")}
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
                            {t("Uploading, the post will be published automatically.")}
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
                                {t("Press Ctrl+Enter to send")}
                            }
                            if required_pow > 0 {
                                span {
                                    class: "px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-[11px] text-icon-warn font-medium",
                                    title: t("This discussion requires client-side Proof-of-Work to post a reply."),
                                    {tf("Requires {bits}b PoW", &[("bits", &required_pow.to_string())])}
                                }
                            }
                        }
                        div { class: "flex items-center gap-2 ml-auto",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg border border-border text-xs sm:text-sm text-text hover:bg-surface",
                                onclick: move |_| {
                                    cancel_and_close();
                                },
                                {t("Cancel")}
                            }
                            button {
                                r#type: "button",
                                disabled: *busy.read()
                                    || (reply.read().trim().is_empty()
                                        && !has_ready_images
                                        && !has_uploading),
                                class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs sm:text-sm font-medium",
                                onclick: move |_| on_submit.call(()),
                                {if *busy.read() {
                                    t("Sending…")
                                } else if *auto_send.read() {
                                    t("Waiting for upload…")
                                } else {
                                    t("Send Reply")
                                }}
                            }
                        }
                    }
                }
            }
        }
    }
}
