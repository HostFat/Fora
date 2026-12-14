//! Full-width in-page "Start new topic" composer (A2 + B1, SMF/Bitcointalk style):
//! Breadcrumb + Back button, live full-width Preview above the textarea,
//! single-row mobile-scrollable Markdown toolbar + Emoji + `📷 Image`, tall
//! resizable textarea, `@mention` autocomplete, `Ctrl+Enter`, `auto_send`,
//! and collapsible `+ Additional Options...` (Images, Poll with duration &
//! visibility, Saved Drafts, Moderate replies).

use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::{topic_contract, topic_meta_contract};
use crate::components::app::{Route, BOARDS, QUOTE_COLLECTION, READING_WIDTH};
use crate::components::conversation::emoji_picker::EmojiPicker;
use crate::components::conversation::image_composer::{
    open_file_input, restore_pending_uploads, ComposerAttachment, ComposerAttachmentState,
    ImageComposerPanel, MarkdownToolbar, RichMessageBody,
};
use crate::i18n::{t, tf};
use crate::util::image_processing::ImageMode;
use crate::util::mentions::{MentionAutocomplete, MentionDirectory};
use dioxus::prelude::*;
use freenet_stdlib::prelude::serde_json;
use fora_core::board_state::content::PollResultsVisibility;
use fora_core::board_state::images::ImageRef;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::KeySetId;
use serde::{Deserialize, Serialize};

const COMPOSE_BODY_ID: &str = "compose-topic-body";
const COMPOSE_IMAGE_INPUT_ID: &str = "compose-topic-image-input";

/// Sentinel key in `BoardData::topic_drafts` for saved new-topic drafts.
fn saved_drafts_key() -> MessageId {
    let mut b = [0u8; 32];
    b[31] = 1;
    MessageId::from_bytes(b)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct SavedTopicDraft {
    title: String,
    body: String,
    saved_at: i64,
}

fn load_saved_drafts(owner: KeySetId) -> Vec<SavedTopicDraft> {
    let raw = BOARDS
        .read()
        .map
        .get(&owner)
        .map(|b| b.topic_draft(&saved_drafts_key()))
        .unwrap_or_default();
    if raw.is_empty() {
        return Vec::new();
    }
    serde_json::from_str(&raw).unwrap_or_default()
}

fn persist_saved_drafts(owner: KeySetId, drafts: &[SavedTopicDraft]) {
    let encoded = if drafts.is_empty() {
        String::new()
    } else {
        serde_json::to_string(drafts).unwrap_or_default()
    };
    BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            board.set_topic_draft(saved_drafts_key(), &encoded);
        }
    });
    spawn(async {
        let _ = save_boards_to_delegate().await;
    });
}

#[component]
pub fn ComposeTopicModal(
    open: Signal<bool>,
    owner: ReadSignal<KeySetId>,
    board_id: ReadSignal<String>,
    sections: ReadSignal<Vec<(MessageId, String)>>,
    initial_section: ReadSignal<Option<MessageId>>,
    #[props(default)] on_navigate: Option<EventHandler<Option<MessageId>>>,
) -> Element {
    let mut title = use_signal(String::new);
    let mut topic_icon = use_signal(String::new);
    let mut tags_input = use_signal(String::new);
    let mut ephemeral_ttl_ms = use_signal(|| 0i64);
    let mut ephemeral_mode = use_signal(|| fora_ephemeral_core::EphemeralModeV1::TopicFromCreation);
    let mut ephemeral_keep_op = use_signal(|| false);
    let mut body = use_signal(String::new);
    let mut section_value = use_signal(String::new);
    let mut auto_moderated = use_signal(|| false);
    let mut initial_post_pow_bits = use_signal(|| 0u8);
    let mut pow_progress = use_signal(|| None::<crate::util::pow_miner::PowProgress>);
    let mut pow_cancel = use_signal(|| None::<std::rc::Rc<std::cell::Cell<bool>>>);
    let mut show_preview = use_signal(|| false);
    let mut show_emoji = use_signal(|| false);
    let mut additional_open = use_signal(|| false);
    let mut poll_enabled = use_signal(|| false);
    let mut poll_options = use_signal(|| vec![String::new(), String::new()]);
    let mut poll_multiselect = use_signal(|| false);
    let mut poll_days = use_signal(|| "0".to_string());
    let mut poll_results = use_signal(|| PollResultsVisibility::Always);
    let mut attachments = use_signal(Vec::<ComposerAttachment>::new);
    let next_att_id = use_signal(|| 0u64);
    let image_mode = use_signal(|| ImageMode::StripMetadata);
    let mut busy = use_signal(|| false);
    let mut auto_send = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut mention_autocomplete = use_signal(|| None::<MentionAutocomplete>);
    let mut primed = use_signal(|| false);
    let mut drafts_rev = use_signal(|| 0u64);
    let mut section_signal = use_signal(move || *initial_section.peek());
    let navigator = navigator();

    let mut close_composer = move || {
        if let Some(flag) = pow_cancel.peek().as_ref() {
            flag.set(true);
        }
        pow_cancel.set(None);
        pow_progress.set(None);
        auto_send.set(false);
        open.set(false);
    };

    let mut trigger_publish = {
        move || {
            let cur_owner = *owner.peek();
            let cur_board_id = board_id.peek().clone();
            let has_sections = !sections.peek().is_empty();
            let can_auto_section = BOARDS
                .peek()
                .map
                .get(&cur_owner)
                .is_some_and(|b| {
                    !crate::components::app::view_as_member()
                        && !b.spectator
                        && (b.is_active_owner() || b.is_active_admin())
                });
            if *busy.peek() || (!has_sections && !can_auto_section) {
                return;
            }
            let raw_subject = title.peek().trim().to_string();
            if raw_subject.is_empty() {
                error.set(Some(t("Add a title before sending.")));
                return;
            }
            let title_text = crate::components::category_card::combine_topic_icon(
                &topic_icon.peek(),
                &raw_subject,
            );
            let chosen_section = decode_id(&section_value.peek());
            if has_sections && chosen_section.is_none() {
                error.set(Some(t("Choose a section for the topic.")));
                return;
            }
            let with_poll = *poll_enabled.peek();
            let opts: Vec<String> = poll_options
                .peek()
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if with_poll && opts.len() < 2 {
                error.set(Some(t("A poll needs at least two options.")));
                return;
            }
            let still_uploading = attachments
                .peek()
                .iter()
                .any(|att| matches!(att.state, ComposerAttachmentState::Uploading));
            if still_uploading {
                error.set(None);
                auto_send.set(true);
                return;
            }
            let multiselect = *poll_multiselect.peek();
            let days = poll_days
                .peek()
                .trim()
                .parse::<i64>()
                .unwrap_or(0)
                .clamp(0, 365);
            let closes_at = if days > 0 {
                let now_ms = fora_core::board_state::rate_limit::system_time_ms(
                    crate::util::get_current_system_time(),
                );
                Some(now_ms + days * 86_400_000)
            } else {
                None
            };
            let results_visibility = *poll_results.peek();
            let section_auto_allowed = BOARDS
                .peek()
                .map
                .get(&cur_owner)
                .map(|b| {
                    chosen_section
                        .and_then(|sid| b.board_state.sections.section(&sid))
                        .and_then(|s| s.auto_moderated_topics)
                        .unwrap_or(b.board_state.configuration.configuration.auto_moderated_topics)
                })
                .unwrap_or(false);
            let is_auto = *auto_moderated.peek() && section_auto_allowed;
            let initial_pow = if is_auto {
                *initial_post_pow_bits.peek()
            } else {
                0
            };
            let body_text = body.peek().clone();
            let parsed_tags = fora_topic_meta_core::parse_tags_input(&tags_input.peek());
            let chosen_ephemeral_ttl = *ephemeral_ttl_ms.peek();
            let chosen_ephemeral_mode = *ephemeral_mode.peek();
            let chosen_ephemeral_keep_op = *ephemeral_keep_op.peek();
            let ready_images: Vec<ImageRef> = attachments
                .peek()
                .iter()
                .filter_map(ComposerAttachment::ready_image)
                .collect();
            let sent_ids: Vec<String> = attachments.peek().iter().map(|a| a.id.clone()).collect();
            auto_send.set(false);
            busy.set(true);
            error.set(None);
            let cancel_flag = std::rc::Rc::new(std::cell::Cell::new(false));
            pow_cancel.set(Some(cancel_flag.clone()));
            pow_progress.set(None);
            let navigator = navigator;
            spawn(async move {
                let target_section = match chosen_section {
                    Some(sid) => sid,
                    None => {
                        // Flat-mode first topic: transparently create a real "General"
                        // section contract on Freenet so topics stay paginated and
                        // synced across all peers with zero orphans.
                        match topic_contract::create_section_with_options(
                            cur_owner,
                            topic_contract::NewSection {
                                name: "General".to_string(),
                                description: None,
                                icon: Some("💬".to_string()),
                                color: topic_contract::SECTION_COLOR_NONE.to_string(),
                                parent: None,
                                is_group: false,
                                allowed_roles: Vec::new(),
                                hidden: false,
                                images_allowed: true,
                                auto_moderated_topics: None,
                            },
                        )
                        .await
                        {
                            Ok(sid) => sid,
                            Err(message) => {
                                error.set(Some(message));
                                pow_progress.set(None);
                                pow_cancel.set(None);
                                busy.set(false);
                                return;
                            }
                        }
                    }
                };
                if chosen_ephemeral_ttl > 0 {
                    match crate::components::app::ephemeral_contract::create_ephemeral_topic(
                        cur_owner,
                        Some(target_section),
                        title_text.clone(),
                        body_text,
                        chosen_ephemeral_ttl,
                        chosen_ephemeral_mode,
                        chosen_ephemeral_keep_op,
                    )
                    .await
                    {
                        Ok(topic_id) => {
                            crate::util::drafts::clear_topic_draft(&cur_board_id);
                            attachments.set(Vec::new());
                            open.set(false);
                            navigator.push(Route::EphemeralTopic {
                                board_id: cur_board_id,
                                topic_id: bs58::encode(topic_id.as_bytes()).into_string(),
                            });
                        }
                        Err(message) => error.set(Some(message)),
                    }
                    pow_progress.set(None);
                    pow_cancel.set(None);
                    busy.set(false);
                    return;
                }
                match topic_contract::create_topic_with_pow(
                    cur_owner,
                    title_text.clone(),
                    body_text,
                    Some(target_section),
                    is_auto,
                    initial_pow,
                    ready_images,
                    cancel_flag,
                    move |prog| pow_progress.set(Some(prog)),
                )
                .await
                {
                    Ok(topic_id) => {
                        pow_progress.set(None);
                        pow_cancel.set(None);
                        if with_poll {
                            if let Err(err) = topic_contract::send_poll_reply_with_options(
                                cur_owner,
                                topic_id,
                                0,
                                title_text,
                                opts,
                                multiselect,
                                closes_at,
                                results_visibility,
                            )
                            .await
                            {
                                crate::components::app::toasts::show_error(err);
                            }
                        }
                        if !parsed_tags.is_empty() {
                            if let Err(err) = topic_meta_contract::update_topic_meta(
                                cur_owner,
                                topic_id,
                                parsed_tags,
                                None,
                            )
                            .await
                            {
                                crate::components::app::toasts::show_error(err);
                            }
                        }
                        crate::util::pending_uploads::remove_many(cur_owner, &sent_ids);
                        crate::util::drafts::clear_topic_draft(&cur_board_id);
                        attachments.set(Vec::new());
                        open.set(false);
                        navigator.push(Route::Topic {
                            board_id: cur_board_id,
                            topic_id: bs58::encode(topic_id.as_bytes()).into_string(),
                        });
                    }
                    Err(message) => error.set(Some(message)),
                }
                pow_progress.set(None);
                pow_cancel.set(None);
                busy.set(false);
            });
        }
    };

    use_effect(move || {
        let is_open = *open.read();
        let cur_owner = *owner.read();
        let cur_initial_section = *initial_section.read();
        let starting_section = cur_initial_section
            .map(|id| bs58::encode(id.as_bytes()).into_string())
            .or_else(|| {
                sections
                    .read()
                    .first()
                    .map(|(id, _)| bs58::encode(id.as_bytes()).into_string())
            })
            .unwrap_or_default();
        if is_open && !*primed.peek() {
            primed.set(true);
            let cur_bid = board_id.peek().clone();
            let auto_draft = crate::util::drafts::load_topic_draft(&cur_bid);
            title.set(
                auto_draft
                    .as_ref()
                    .map(|d| d.title.clone())
                    .unwrap_or_default(),
            );
            topic_icon.set(String::new());
            tags_input.set(String::new());
            crate::components::app::ephemeral_contract::ensure_board_ephemeral_loaded(cur_owner);
            let default_pol = BOARDS
                .peek()
                .map
                .get(&cur_owner)
                .and_then(|bd| {
                    crate::components::app::ephemeral_contract::effective_policy(
                        bd,
                        decode_id(&starting_section),
                    )
                });
            if let Some(pol) = default_pol {
                ephemeral_ttl_ms.set(pol.default_ttl_ms.unwrap_or(0));
                ephemeral_mode.set(pol.mode);
                ephemeral_keep_op.set(pol.keep_op_forever);
            } else {
                ephemeral_ttl_ms.set(0);
                ephemeral_mode.set(fora_ephemeral_core::EphemeralModeV1::TopicFromCreation);
                ephemeral_keep_op.set(false);
            }
            let quotes = QUOTE_COLLECTION.read().clone();
            if !quotes.is_empty() {
                let mut quoted_text = String::new();
                for q in &quotes {
                    quoted_text.push_str(&format!("> {}: {}\n\n", q.author, q.body));
                }
                body.set(quoted_text);
                QUOTE_COLLECTION.write().clear();
            } else {
                body.set(
                    auto_draft
                        .as_ref()
                        .map(|d| d.body.clone())
                        .unwrap_or_default(),
                );
            }
            auto_moderated.set(false);
            initial_post_pow_bits.set(0);
            pow_progress.set(None);
            if let Some(flag) = pow_cancel.peek().as_ref() {
                flag.set(true);
            }
            pow_cancel.set(None);
            show_preview.set(false);
            show_emoji.set(false);
            additional_open.set(false);
            poll_enabled.set(false);
            poll_options.set(vec![String::new(), String::new()]);
            poll_multiselect.set(false);
            poll_days.set("0".to_string());
            poll_results.set(PollResultsVisibility::Always);
            auto_send.set(false);
            attachments.set(Vec::new());
            restore_pending_uploads(cur_owner, attachments);
            error.set(None);
            mention_autocomplete.set(None);
            section_value.set(starting_section.clone());
            section_signal.set(decode_id(&starting_section));
        }
        if !is_open {
            primed.set(false);
            auto_send.set(false);
            if let Some(flag) = pow_cancel.peek().as_ref() {
                flag.set(true);
            }
            pow_cancel.set(None);
            pow_progress.set(None);
        }
    });

    // Auto-save topic draft locally as the user types so accidental navigation never loses work.
    use_effect(move || {
        if !*open.read() || !*primed.read() {
            return;
        }
        let bid = board_id.read().clone();
        let t_val = title.read().clone();
        let b_val = body.read().clone();
        let sec_val = section_value.read().clone();
        let sec_opt = (!sec_val.is_empty()).then_some(sec_val);
        crate::util::drafts::save_topic_draft(&bid, &t_val, &b_val, sec_opt);
    });

    // Auto-expand Additional Options whenever attachments are added (paste/drop/restore).
    use_effect(move || {
        if !attachments.read().is_empty() && !*additional_open.peek() {
            additional_open.set(true);
        }
    });

    // Auto-send once all pending image uploads finish cleanly.
    use_effect({
        let mut trigger_publish = trigger_publish;
        move || {
            let waiting = *auto_send.read();
            let is_open = *open.read();
            let list = attachments.read();
            if !waiting || !is_open {
                return;
            }
            let any_failed = list
                .iter()
                .any(|att| matches!(att.state, ComposerAttachmentState::Failed(_)));
            if any_failed {
                drop(list);
                auto_send.set(false);
                error.set(Some(
                    t("An image failed to upload. Retry or remove it before sending."),
                ));
                return;
            }
            let any_uploading = list
                .iter()
                .any(|att| matches!(att.state, ComposerAttachmentState::Uploading));
            drop(list);
            if !any_uploading {
                auto_send.set(false);
                trigger_publish();
            }
        }
    });

    // Install Ctrl+V image paste handler while mounted (cleaned up automatically on drop).
    let dragging_files = use_signal(|| false);
    #[cfg(target_arch = "wasm32")]
    {
        let _paste_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_paste_listener(
                open,
                None,
                *owner.peek(),
                section_signal,
                image_mode,
                attachments,
                next_att_id,
            )
        });
        let _drop_guard = use_hook(move || {
            crate::components::conversation::image_composer::install_window_file_drop_listener(
                dragging_files,
                move || {
                    if !*open.peek() {
                        return false;
                    }
                    let cur_owner = *owner.peek();
                    let sec = *section_signal.peek();
                    BOARDS.peek().map.get(&cur_owner).is_some_and(|b| {
                        !b.spectator
                            && b.may_write_content()
                            && b.board_state.configuration.configuration.images_per_message() > 0
                            && sec
                                .and_then(|id| b.board_state.sections.section(&id))
                                .map(|s| s.images_allowed)
                                .unwrap_or(true)
                    })
                },
                move |files| {
                    let cur_owner = *owner.peek();
                    let sec = *section_signal.peek();
                    let mode = *image_mode.peek();
                    crate::components::conversation::image_composer::upload_dropped_forum_files(
                        files,
                        cur_owner,
                        sec,
                        mode,
                        attachments,
                        next_att_id,
                        body,
                        additional_open,
                    );
                    true
                },
            )
        });
    }

    // Fetch public directory metadata lazily when opening the composer on a public board
    // so `+ Additional Options...` knows whether the board is listed in Explore.
    use_effect(move || {
        let cur_owner = *owner.read();
        if *open.read()
            && !*crate::components::app::directory_contract::DIRECTORY_SYNCED.peek()
        {
            let is_pub = BOARDS
                .peek()
                .map
                .get(&cur_owner)
                .is_some_and(|b| !b.is_private());
            if is_pub {
                spawn(async {
                    let _ = crate::components::app::directory_contract::load_directory(false).await;
                });
            }
        }
    });

    // Cancel any in-flight PoW mining immediately if the composer unmounts.
    use_drop(move || {
        if let Ok(slot) = pow_cancel.try_peek() {
            if let Some(flag) = slot.as_ref() {
                flag.set(true);
            }
        }
    });

    let mention_dir = use_memo(move || {
        if !*open.read() {
            return MentionDirectory::default();
        }
        let cur_owner = *owner.read();
        BOARDS
            .read()
            .map
            .get(&cur_owner)
            .map(MentionDirectory::from_board)
            .unwrap_or_default()
    });

    if !*open.read() {
        return rsx! {};
    }

    let owner = *owner.read();
    let board_id = board_id.read().clone();
    let sections = sections.read().clone();

    let width_class = READING_WIDTH.read().container_class();
    let board = BOARDS.read().map.get(&owner).cloned();
    let max_title = board
        .as_ref()
        .map(|b| b.board_state.configuration.configuration.max_title_size)
        .unwrap_or(200);
    let max_message = board
        .as_ref()
        .map(|b| b.board_state.configuration.configuration.max_message_size)
        .unwrap_or(10_000);
    let self_id = board
        .as_ref()
        .map(|b| MemberId::from(&b.self_sk.verifying_key()));

    let mention_context = mention_autocomplete.read().clone();
    let mention_items = mention_context
        .as_ref()
        .map(|ctx| mention_dir.read().search(&ctx.query))
        .unwrap_or_default();

    let selected_section = decode_id(&section_value.read());
    let selected_section_name = selected_section.and_then(|id| {
        sections
            .iter()
            .find(|(sec_id, _)| *sec_id == id)
            .map(|(_, label)| label.clone())
    });
    let section_record = selected_section.and_then(|id| {
        board
            .as_ref()
            .and_then(|b| b.board_state.sections.section(&id).cloned())
    });
    let auto_allowed = section_record
        .as_ref()
        .and_then(|s| s.auto_moderated_topics)
        .unwrap_or_else(|| {
            board
                .as_ref()
                .map(|b| b.board_state.configuration.configuration.auto_moderated_topics)
                .unwrap_or(false)
        });
    let images_allowed = section_record
        .as_ref()
        .map(|s| s.images_allowed)
        .unwrap_or(true)
        && board.as_ref().is_some_and(|b| b.may_write_content());

    let att_count = attachments.read().len();
    let show_extra = *additional_open.read() || att_count > 0 || *poll_enabled.read();
    let _ = drafts_rev.read();
    let saved_drafts = load_saved_drafts(owner);
    let is_public_board = board.as_ref().is_some_and(|b| !b.is_private());
    let board_listed_in_directory = is_public_board
        && crate::components::app::directory_contract::listing_for_board(&owner).is_some();
    let share_dir_for_board =
        crate::components::app::share_directory_activity_for_board(&owner);
    let board_min_post_pow = board
        .as_ref()
        .map(|b| b.board_state.configuration.configuration.min_post_pow_bits)
        .unwrap_or(0);
    let required_creation_pow =
        topic_contract::required_topic_creation_pow(owner, selected_section);

    let (preview_html, preview_images) = if *show_preview.read() {
        let imgs: Vec<ImageRef> = attachments
            .read()
            .iter()
            .filter_map(ComposerAttachment::ready_image)
            .collect();
        let html = mention_dir.read().render_html(&body.read(), self_id);
        (html, imgs)
    } else {
        (String::new(), Vec::new())
    };

    // A2 + B1: Dedicated full-width in-page "Start new topic" view.
    let home_nav = navigator;
    let home_board_id = board_id.clone();
    let home_cb = on_navigate;
    let sec_nav = navigator;
    let sec_board_id = board_id.clone();
    let sec_cb = on_navigate;
    rsx! {
        div { class: "{width_class} py-3 sm:py-4 flex flex-col gap-3",
            // Breadcrumb bar (SMF style)
            div { class: "flex items-center justify-between gap-2 flex-wrap text-xs sm:text-sm",
                div { class: "flex items-center gap-1.5 text-text-muted min-w-0 flex-wrap",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1 text-text-muted hover:text-accent transition-colors",
                        onclick: move |_| {
                            close_composer();
                            if let Some(cb) = home_cb.as_ref() {
                                cb.call(None);
                            }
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
                    if let (Some(sec_id), Some(ref sec_label)) = (selected_section, selected_section_name) {
                        span { "›" }
                        button {
                            r#type: "button",
                            class: "text-text-muted hover:text-accent transition-colors",
                            onclick: move |_| {
                                close_composer();
                                if let Some(cb) = sec_cb.as_ref() {
                                    cb.call(Some(sec_id));
                                }
                                sec_nav.push(Route::PostsInCategory {
                                    board_id: sec_board_id.clone(),
                                    category_id: bs58::encode(sec_id.as_bytes()).into_string(),
                                });
                            },
                            "{sec_label}"
                        }
                    }
                    span { "›" }
                    span { class: "text-text font-medium", {t("Start new topic")} }
                }
                button {
                    r#type: "button",
                    class: "text-xs sm:text-sm text-accent hover:underline flex-shrink-0",
                    onclick: move |_| {
                        close_composer();
                    },
                    {t("← Back to forum")}
                }
            }

            // Main full-width composer container
            crate::components::conversation::image_composer::FileDropOverlay {
                active: *dragging_files.read(),
                title: t("Drop files to attach to this topic"),
                subtitle: t("Images, videos (WebM/MP4), or generic files up to 20 MiB."),
            }
            div { class: "border border-border rounded-none sm:rounded-lg overflow-hidden bg-panel flex flex-col",
                div { class: "px-3 sm:px-4 py-2 bg-surface/70 border-b border-border flex items-center justify-between gap-2",
                    span { class: "text-sm font-semibold text-text", {t("Start new topic")} }
                    span {
                        class: if body.read().len() > max_message {
                            "text-xs text-red-400"
                        } else {
                            "text-xs text-text-muted"
                        },
                        "{body.read().len()}/{max_message}"
                    }
                }

                div { class: "p-3 sm:p-4 flex flex-col gap-3",
                    // Section + Title fields (hidden when board has no sections yet and
                    // owner/admin posts in flat mode, which auto-creates "General").
                    if !sections.is_empty() {
                        div { class: "grid grid-cols-1 sm:grid-cols-[88px_1fr] items-center gap-1.5 sm:gap-3",
                            label {
                                r#for: "compose-topic-section",
                                class: "text-xs font-semibold text-text-muted",
                                {t("Section:")}
                            }
                            select {
                                id: "compose-topic-section",
                                name: "topic_section",
                                class: "w-full sm:max-w-md px-3 py-1.5 bg-surface border border-border rounded-lg text-sm text-text",
                                value: "{section_value}",
                                onchange: move |event| {
                                    let v = event.value();
                                    section_signal.set(decode_id(&v));
                                    section_value.set(v);
                                },
                                for (id, label) in sections.iter() {
                                    option {
                                        key: "{id}",
                                        value: "{bs58::encode(id.as_bytes()).into_string()}",
                                        "{label}"
                                    }
                                }
                            }
                        }
                    }

                    div { class: "grid grid-cols-1 sm:grid-cols-[88px_1fr] items-center gap-1.5 sm:gap-3",
                        div { class: "flex items-center justify-between sm:block",
                            label {
                                r#for: "compose-topic-title",
                                class: "text-xs font-semibold text-text-muted",
                                {t("Subject:")}
                            }
                            span {
                                class: if title.read().len() > max_title {
                                    "sm:hidden text-[11px] text-red-400"
                                } else {
                                    "sm:hidden text-[11px] text-text-muted"
                                },
                                "{title.read().len()}/{max_title}"
                            }
                        }
                        div { class: "flex items-center gap-2",
                            input {
                                id: "compose-topic-title",
                                name: "topic_title",
                                class: "flex-1 min-w-0 px-3 py-1.5 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                                dir: "auto",
                                placeholder: t("Add a title..."),
                                maxlength: max_title as i64,
                                value: "{title}",
                                oninput: move |event| {
                                    let v = event.value().replace(['\n', '\r'], "");
                                    title.set(v);
                                },
                            }
                            span {
                                class: if title.read().len() > max_title {
                                    "hidden sm:inline text-xs text-red-400 flex-shrink-0"
                                } else {
                                    "hidden sm:inline text-xs text-text-muted flex-shrink-0"
                                },
                                "{title.read().len()}/{max_title}"
                            }
                        }
                    }

                    // Classic BitcoinTalk-style Message Icon row
                    div { class: "grid grid-cols-1 sm:grid-cols-[88px_1fr] items-center gap-1.5 sm:gap-3",
                        label {
                            r#for: "compose-topic-icon",
                            class: "text-xs font-semibold text-text-muted",
                            {t("Message icon:")}
                        }
                        div { class: "flex items-center gap-2 flex-wrap",
                            select {
                                id: "compose-topic-icon",
                                name: "topic_icon",
                                class: "px-2.5 py-1.5 bg-surface border border-border rounded-lg text-xs text-text focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                                value: "{topic_icon}",
                                onchange: move |event| topic_icon.set(event.value()),
                                for (emoji, label) in crate::components::category_card::TOPIC_ICON_PRESETS.iter() {
                                    option {
                                        key: "{label}",
                                        value: "{emoji}",
                                        selected: *topic_icon.read() == *emoji,
                                        {if emoji.is_empty() {
                                            t(label)
                                        } else {
                                            format!("{emoji}  {}", t(label))
                                        }}
                                    }
                                }
                            }
                            if !topic_icon.read().is_empty() {
                                span {
                                    class: "inline-flex items-center justify-center w-7 h-7 rounded-md bg-surface border border-border text-base",
                                    "{topic_icon}"
                                }
                            }
                        }
                    }

                    // Optional topic tags (up to 5, comma-separated; E2E-encrypted on private forums)
                    div { class: "grid grid-cols-1 sm:grid-cols-[88px_1fr] items-center gap-1.5 sm:gap-3",
                        label {
                            r#for: "compose-topic-tags",
                            class: "text-xs font-semibold text-text-muted",
                            {t("Tags:")}
                        }
                        div { class: "flex flex-col gap-1",
                            input {
                                id: "compose-topic-tags",
                                name: "topic_tags",
                                class: "w-full sm:max-w-md px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent",
                                placeholder: t("Optional tags, comma-separated (up to 5, e.g. help, guide)"),
                                value: "{tags_input}",
                                oninput: move |event| tags_input.set(event.value()),
                            }
                            {
                                let preview_tags = fora_topic_meta_core::parse_tags_input(&tags_input.read());
                                if !preview_tags.is_empty() {
                                    rsx! {
                                        div { class: "flex items-center gap-1 flex-wrap",
                                            for tg in preview_tags {
                                                span {
                                                    key: "compose-tag-{tg}",
                                                    class: "text-[10px] px-1.5 py-0.5 rounded bg-accent/10 text-accent border border-accent/25",
                                                    "#{tg}"
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    rsx! {}
                                }
                            }
                        }
                    }

                    // Contract-enforced ephemeral expiration (optional per-topic or section/forum policy)
                    {
                        let sec_pol = board.as_ref().and_then(|bd| {
                            crate::components::app::ephemeral_contract::effective_policy(
                                bd,
                                selected_section,
                            )
                        });
                        let max_cap = sec_pol.as_ref().and_then(|p| p.max_ttl_ms);
                        let allow_opt_in = sec_pol
                            .as_ref()
                            .map(|p| p.allow_author_opt_in || p.enabled)
                            .unwrap_or(true);
                        let cur_ttl = *ephemeral_ttl_ms.read();
                        let cur_mode = *ephemeral_mode.read();
                        if allow_opt_in {
                            rsx! {
                                div { class: "grid grid-cols-1 sm:grid-cols-[88px_1fr] items-start gap-1.5 sm:gap-3",
                                    label {
                                        r#for: "compose-topic-ephemeral",
                                        class: "text-xs font-semibold text-text-muted pt-1.5",
                                        {t("Expiration:")}
                                    }
                                    div { class: "flex flex-col gap-2",
                                        div { class: "flex items-center gap-2 flex-wrap",
                                            select {
                                                id: "compose-topic-ephemeral",
                                                class: "px-2.5 py-1.5 bg-surface border border-border rounded-lg text-xs text-text",
                                                value: "{cur_ttl}",
                                                onchange: move |evt| {
                                                    if let Ok(v) = evt.value().parse::<i64>() {
                                                        ephemeral_ttl_ms.set(v);
                                                    }
                                                },
                                                for (ms, lbl) in crate::components::ephemeral_topic_view::EPHEMERAL_TTL_PRESETS.iter() {
                                                    if *ms == 0 {
                                                        if max_cap.is_none() {
                                                            option { key: "ce-ttl-{ms}", value: "0", {t(lbl)} }
                                                        }
                                                    } else if max_cap.is_none_or(|cap| *ms <= cap) {
                                                        option { key: "ce-ttl-{ms}", value: "{ms}", {t(lbl)} }
                                                    }
                                                }
                                            }
                                            if cur_ttl > 0 {
                                                select {
                                                    class: "px-2.5 py-1.5 bg-surface border border-border rounded-lg text-xs text-text",
                                                    value: "{crate::components::ephemeral_topic_view::mode_to_str(cur_mode)}",
                                                    onchange: move |evt| {
                                                        ephemeral_mode.set(
                                                            crate::components::ephemeral_topic_view::str_to_mode(&evt.value()),
                                                        );
                                                    },
                                                    option { value: "creation", {t("Whole topic expires after creation")} }
                                                    option { value: "inactivity", {t("Whole topic expires after inactivity")} }
                                                    option { value: "per_message", {t("Each reply expires after TTL")} }
                                                }
                                            }
                                        }
                                        if cur_ttl > 0 && cur_mode == fora_ephemeral_core::EphemeralModeV1::PerMessage {
                                            label { class: "inline-flex items-center gap-2 text-xs text-text cursor-pointer select-none",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: *ephemeral_keep_op.read(),
                                                    onchange: move |evt| ephemeral_keep_op.set(evt.checked()),
                                                }
                                                span { {t("Keep original post (OP) permanently — only replies expire")} }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            rsx! {}
                        }
                    }

                    // Single-row scrollable toolbar on mobile, wraps cleanly on desktop
                    div { class: "flex items-center gap-1.5 flex-nowrap overflow-x-auto sm:flex-wrap pb-0.5",
                        div { class: "flex items-center gap-1 flex-shrink-0",
                            MarkdownToolbar {
                                textarea_id: COMPOSE_BODY_ID.to_string(),
                                text: body,
                            }
                        }
                        button {
                            r#type: "button",
                            class: "inline-flex items-center justify-center px-2 py-1 text-xs rounded bg-surface hover:bg-surface-hover text-text flex-shrink-0",
                            title: t("Insert emoji"),
                            onclick: move |_| {
                                let next = !*show_emoji.peek();
                                show_emoji.set(next);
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
                                    open_file_input(COMPOSE_IMAGE_INPUT_ID);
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
                                input_id: "compose-topic-file-input".to_string(),
                                on_attached: move |token: String| {
                                    let mut cur = body.peek().clone();
                                    if !cur.is_empty() && !cur.ends_with('\n') {
                                        cur.push('\n');
                                    }
                                    cur.push_str(&token);
                                    cur.push('\n');
                                    body.set(cur);
                                },
                            }
                        }
                        div {
                            class: "ml-auto inline-flex items-center rounded-lg border border-border bg-surface p-0.5 flex-shrink-0",
                            role: "tablist",
                            button {
                                r#type: "button",
                                role: "tab",
                                aria_selected: if !*show_preview.read() { "true" } else { "false" },
                                class: if !*show_preview.read() {
                                    "px-2.5 py-0.5 text-xs font-medium rounded-md bg-accent text-white transition-colors"
                                } else {
                                    "px-2.5 py-0.5 text-xs font-medium rounded-md text-text-muted hover:text-text transition-colors"
                                },
                                onclick: move |_| show_preview.set(false),
                                {t("Write")}
                            }
                            button {
                                r#type: "button",
                                role: "tab",
                                aria_selected: if *show_preview.read() { "true" } else { "false" },
                                class: if *show_preview.read() {
                                    "px-2.5 py-0.5 text-xs font-medium rounded-md bg-accent text-white transition-colors"
                                } else {
                                    "px-2.5 py-0.5 text-xs font-medium rounded-md text-text-muted hover:text-text transition-colors"
                                },
                                onclick: move |_| {
                                    show_emoji.set(false);
                                    show_preview.set(true);
                                },
                                {t("Preview")}
                            }
                        }
                    }

                    // Emoji popover + large resizable full-width textarea (or inline Preview tab)
                    div { class: "relative",
                        if *show_preview.read() {
                            div { class: "w-full px-3 sm:px-4 py-3 bg-surface/60 border border-border rounded-lg min-h-[240px] sm:min-h-[340px]",
                                if !title.read().trim().is_empty() {
                                    h1 { class: "text-lg font-semibold text-text mb-2.5 pb-2 border-b border-border/60", "{title}" }
                                }
                                if preview_html.is_empty() && preview_images.is_empty() {
                                    p { class: "text-xs text-text-muted italic", {t("Nothing to preview yet.")} }
                                } else {
                                    RichMessageBody {
                                        html: preview_html,
                                        images: preview_images,
                                        auto_load: true,
                                    }
                                }
                            }
                        } else {
                            if *show_emoji.read() {
                                div {
                                    class: "fixed inset-0 z-40",
                                    onclick: move |_| show_emoji.set(false),
                                }
                                div { class: "absolute left-0 top-0 z-50",
                                    EmojiPicker {
                                        close_on_select: false,
                                        on_select: move |emoji: String| {
                                            body.with_mut(|text| text.push_str(&emoji));
                                        },
                                        on_close: move |_| show_emoji.set(false),
                                    }
                                }
                            }
                            textarea {
                            id: "{COMPOSE_BODY_ID}",
                            name: "topic_body",
                            aria_label: t("Type your message..."),
                            class: "w-full px-3 sm:px-4 py-2.5 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent resize-y min-h-[240px] sm:min-h-[340px] text-sm leading-relaxed",
                            dir: "auto",
                            placeholder: t("Type your message..."),
                            rows: "12",
                            value: "{body}",
                            oninput: move |event| {
                                body.set(event.value());
                                refresh_mentions(mention_autocomplete);
                            },
                            onclick: move |_| refresh_mentions(mention_autocomplete),
                            onkeyup: move |event| {
                                if !matches!(
                                    event.key(),
                                    Key::ArrowDown | Key::ArrowUp | Key::Enter | Key::Tab | Key::Escape
                                ) {
                                    refresh_mentions(mention_autocomplete);
                                }
                            },
                            onkeydown: {
                                let items = mention_items.clone();
                                let mut trigger_publish = trigger_publish;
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
                                                            COMPOSE_BODY_ID,
                                                            &ctx,
                                                            member,
                                                        );
                                                        body.set(value);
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
                                        trigger_publish();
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
                                            onmousedown: move |event| event.prevent_default(),
                                            onclick: {
                                                let member = member.clone();
                                                let context = context.clone();
                                                move |_| {
                                                    let value = crate::util::mentions::replace_context(
                                                        COMPOSE_BODY_ID,
                                                        &context,
                                                        &member,
                                                    );
                                                    body.set(value);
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

                    if images_allowed {
                        p { class: "text-[11px] text-text-muted",
                            {t("Tip: drag & drop files here or press Ctrl+V to paste images.")}
                        }
                    }

                    // Collapsible "+ Additional Options..." (B1: Images, Poll, Drafts, Moderate replies)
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
                                    {
                                        let mut parts: Vec<String> = Vec::new();
                                        if images_allowed {
                                            parts.push(t("Images"));
                                        }
                                        parts.push(t("Poll"));
                                        parts.push(tf(
                                            "Drafts ({count})",
                                            &[("count", &saved_drafts.len().to_string())],
                                        ));
                                        if auto_allowed {
                                            parts.push(t("Moderate replies"));
                                        }
                                        format!("({})", parts.join(", "))
                                    }
                                }
                            }
                        }

                        // Keep ImageComposerPanel mounted so 📷 Image opens the file picker on first click.
                        if images_allowed {
                            div { class: if show_extra { "mt-2" } else { "hidden" },
                                ImageComposerPanel {
                                    input_id: COMPOSE_IMAGE_INPUT_ID.to_string(),
                                    owner,
                                    section_id: selected_section,
                                    attachments,
                                    next_id: next_att_id,
                                    image_mode,
                                    body_text: body,
                                    handle_local_drop: false,
                                }
                            }
                        }

                        if show_extra {
                            div { class: "mt-3 pt-3 border-t border-border space-y-3",
                                // Checkboxes row (SMF style)
                                div { class: "flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-text",
                                    label { class: "inline-flex items-center gap-1.5 cursor-pointer select-none",
                                        input {
                                            r#type: "checkbox",
                                            checked: *poll_enabled.read(),
                                            onchange: move |e| poll_enabled.set(e.checked()),
                                        }
                                        {t("Attach a poll")}
                                    }
                                    if auto_allowed {
                                        label {
                                            class: "inline-flex items-center gap-1.5 cursor-pointer select-none",
                                            title: t("Let this topic's author delete replies and configure a custom reply PoW. Off by default."),
                                            input {
                                                r#type: "checkbox",
                                                checked: *auto_moderated.read(),
                                                onchange: move |event| {
                                                    let checked = event.checked();
                                                    auto_moderated.set(checked);
                                                    if !checked {
                                                        initial_post_pow_bits.set(0);
                                                    }
                                                },
                                            }
                                            {t("Self-moderated (moderate replies)")}
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-2.5 py-1 text-xs rounded bg-surface hover:bg-surface-hover border border-border text-text",
                                        onclick: move |_| {
                                            let draft_title = title.read().trim().to_string();
                                            let draft_body = body.read().trim().to_string();
                                            if draft_title.is_empty() && draft_body.is_empty() {
                                                crate::components::app::toasts::show_error(
                                                    t("Write something before saving a draft."),
                                                );
                                                return;
                                            }
                                            let mut list = load_saved_drafts(owner);
                                            let now = fora_core::board_state::rate_limit::system_time_ms(
                                                crate::util::get_current_system_time(),
                                            );
                                            list.insert(
                                                0,
                                                SavedTopicDraft {
                                                    title: title.read().clone(),
                                                    body: body.read().clone(),
                                                    saved_at: now,
                                                },
                                            );
                                            list.truncate(15);
                                            persist_saved_drafts(owner, &list);
                                            *drafts_rev.write() += 1;
                                            crate::components::app::toasts::show(t("Draft saved."));
                                        },
                                        {t("Save as draft")}
                                    }
                                }

                                if auto_allowed && *auto_moderated.read() {
                                    div { class: "rounded-lg border border-border bg-surface/50 p-2.5 flex flex-wrap items-center justify-between gap-2 text-xs",
                                        div { class: "min-w-0",
                                            p { class: "font-medium text-text",
                                                {t("Minimum reply PoW for this self-moderated topic")}
                                            }
                                            p { class: "text-[11px] text-text-muted",
                                                {tf("You can raise or lower this anytime after posting. Effective difficulty cannot drop below the forum minimum ({bits}b).", &[("bits", &board_min_post_pow.to_string())])}
                                            }
                                        }
                                        select {
                                            class: "px-2.5 py-1 rounded bg-panel border border-border text-xs text-text",
                                            value: "{initial_post_pow_bits}",
                                            onchange: move |evt| {
                                                if let Ok(bits) = evt.value().parse::<u8>() {
                                                    initial_post_pow_bits.set(bits);
                                                }
                                            },
                                            option {
                                                value: "0",
                                                selected: *initial_post_pow_bits.read() == 0,
                                                {tf("Forum default ({bits}b)", &[("bits", &board_min_post_pow.to_string())])}
                                            }
                                            for preset in crate::util::pow_miner::POST_POW_PRESETS.iter().filter(|p| p.bits > board_min_post_pow) {
                                                option {
                                                    value: "{preset.bits}",
                                                    selected: *initial_post_pow_bits.read() == preset.bits,
                                                    "{preset.label} ({preset.estimate})"
                                                }
                                            }
                                            if board_min_post_pow < 24 {
                                                option {
                                                    value: "24",
                                                    selected: *initial_post_pow_bits.read() == 24,
                                                    {t("Very High (24 bits · ~20–60s)")}
                                                }
                                            }
                                        }
                                    }
                                }

                                // Saved drafts list
                                if !saved_drafts.is_empty() {
                                    div { class: "rounded-lg border border-border bg-surface/50 p-2.5 space-y-1.5",
                                        div { class: "text-[11px] font-medium text-text-muted",
                                            {tf("Saved drafts ({count})", &[("count", &saved_drafts.len().to_string())])}
                                        }
                                        for (idx, draft) in saved_drafts.iter().enumerate() {
                                            {
                                                let d_title = draft.title.clone();
                                                let d_body = draft.body.clone();
                                                let label = if !d_title.trim().is_empty() {
                                                    d_title.clone()
                                                } else {
                                                    d_body.chars().take(60).collect()
                                                };
                                                let draft_label = label.clone();
                                                let draft_saved_at = draft.saved_at;
                                                rsx! {
                                                    div {
                                                        key: "draft-{idx}-{draft.saved_at}",
                                                        class: "flex items-center justify-between gap-2 px-2 py-1 rounded bg-panel border border-border text-xs",
                                                        button {
                                                            r#type: "button",
                                                            class: "flex-1 min-w-0 text-left text-text hover:text-accent truncate",
                                                            onclick: move |_| {
                                                                title.set(d_title.clone());
                                                                body.set(d_body.clone());
                                                            },
                                                            "{label}"
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "text-text-muted hover:text-red-400 px-1",
                                                            title: t("Delete draft"),
                                                            aria_label: t("Delete draft"),
                                                            onclick: move |_| {
                                                                let name = draft_label.clone();
                                                                crate::components::confirm_modal::ask_confirm(
                                                                    t("Delete saved draft?"),
                                                                    tf("Delete the saved draft \"{name}\"? This cannot be undone.", &[("name", &name)]),
                                                                    t("Delete draft"),
                                                                    move || {
                                                                        let mut list = load_saved_drafts(owner);
                                                                        if let Some(pos) = list
                                                                            .iter()
                                                                            .position(|d| d.saved_at == draft_saved_at)
                                                                            .or_else(|| (idx < list.len()).then_some(idx))
                                                                        {
                                                                            list.remove(pos);
                                                                            persist_saved_drafts(owner, &list);
                                                                            if let Ok(mut rev) = drafts_rev.try_write() {
                                                                                *rev += 1;
                                                                            }
                                                                        }
                                                                    },
                                                                );
                                                            },
                                                            "×"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                // Optional poll attached to the new topic
                                if *poll_enabled.read() {
                                    PollBuilderSection {
                                        options: poll_options,
                                        multiselect: poll_multiselect,
                                        days: poll_days,
                                        results: poll_results,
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
                                    {tf("Computing {bits}-bit posting PoW… ({hashes} hashes)", &[("bits", &prog.target_bits.to_string()), ("hashes", &prog.hashes_done.to_string())])}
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
                div { class: "px-3 sm:px-4 py-2.5 bg-surface/60 border-t border-border flex items-center justify-between gap-2 flex-wrap",
                    div { class: "flex items-center gap-2",
                        span { class: "hidden md:inline text-xs text-text-muted",
                            {t("Press Ctrl+Enter to send")}
                        }
                        if required_creation_pow > 0 {
                            span {
                                class: "px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-[11px] text-icon-warn font-medium",
                                title: t("This forum requires client-side Proof-of-Work to create a new topic."),
                                {tf("Requires {bits}b PoW", &[("bits", &required_creation_pow.to_string())])}
                            }
                        }
                    }
                    div { class: "flex items-center gap-2 ml-auto",
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 rounded-lg border border-border text-xs sm:text-sm text-text hover:bg-surface",
                            onclick: move |_| {
                                close_composer();
                            },
                            {t("Cancel")}
                        }
                        button {
                            r#type: "button",
                            class: "px-4 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs sm:text-sm font-medium",
                            disabled: *busy.read()
                                || title.read().trim().is_empty(),
                            onclick: move |_| trigger_publish(),
                            {if *busy.read() {
                                t("Publishing…")
                            } else if *auto_send.read() {
                                t("Waiting for upload…")
                            } else {
                                t("Send Topic")
                            }}
                        }
                    }
                }
            }
        }
    }
}

/// Shared poll builder section used by both new-topic (`ComposeTopicModal`) and
/// reply (`ReplyComposerView`) composers.
#[component]
pub(crate) fn PollBuilderSection(
    #[props(default)] question: Option<Signal<String>>,
    mut options: Signal<Vec<String>>,
    mut multiselect: Signal<bool>,
    mut days: Signal<String>,
    mut results: Signal<PollResultsVisibility>,
    #[props(default)] footer: Option<Element>,
) -> Element {
    rsx! {
        div { class: "border border-border rounded-lg bg-surface/50 p-3 space-y-2",
            if let Some(mut poll_question) = question {
                input {
                    class: "w-full min-w-0 px-3 py-2 bg-panel border border-border rounded-lg text-sm text-text placeholder-text-muted",
                    placeholder: t("Poll question"),
                    value: "{poll_question}",
                    oninput: move |event| poll_question.set(event.value()),
                }
            } else {
                div { class: "flex items-center justify-between gap-2 flex-wrap",
                    span { class: "text-xs font-semibold text-text", {t("Poll options")} }
                    span { class: "text-[11px] text-text-muted", {t("The subject is the question")} }
                }
            }
            for (index, opt) in options.read().iter().enumerate() {
                div { key: "poll-opt-{index}", class: "flex items-center gap-2",
                    input {
                        class: "flex-1 min-w-0 px-3 py-1.5 bg-panel border border-border rounded-lg text-sm text-text placeholder-text-muted",
                        placeholder: tf("Option {n}", &[("n", &(index + 1).to_string())]),
                        value: "{opt}",
                        oninput: move |event| {
                            let val = event.value();
                            options.with_mut(|list| {
                                if let Some(slot) = list.get_mut(index) {
                                    *slot = val;
                                }
                            });
                        },
                    }
                    if options.read().len() > 2 {
                        button {
                            r#type: "button",
                            title: t("Remove option"),
                            aria_label: t("Remove option"),
                            class: "px-2 py-1 text-xs text-text-muted hover:text-red-400 flex-shrink-0",
                            onclick: move |_| {
                                options.with_mut(|list| {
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
                        options.with_mut(|list| {
                            if list.len() < 10 {
                                list.push(String::new());
                            }
                        });
                    },
                    {t("+ Add option")}
                }
                label { class: "flex items-center gap-1.5 text-xs text-text-muted cursor-pointer select-none",
                    input {
                        r#type: "checkbox",
                        checked: *multiselect.read(),
                        onchange: move |e| multiselect.set(e.checked()),
                    }
                    {t("Allow multiple choices")}
                }
            }
            div { class: "flex flex-wrap items-center gap-3 text-xs text-text-muted",
                label { class: "flex items-center gap-1.5",
                    {t("Closes in")}
                    input {
                        r#type: "number",
                        min: "0",
                        max: "365",
                        class: "w-16 px-2 py-1 bg-panel border border-border rounded text-xs text-text",
                        value: "{days}",
                        oninput: move |e| days.set(e.value()),
                    }
                    {t("days (0 = never)")}
                }
                div { class: "flex items-center gap-1 flex-wrap",
                    for (preset_val, preset_label) in [("0", "∞"), ("1", "1d"), ("3", "3d"), ("7", "7d"), ("14", "14d"), ("30", "30d")] {
                        button {
                            key: "poll-preset-{preset_val}",
                            r#type: "button",
                            class: if *days.read() == preset_val {
                                "px-2 py-0.5 rounded bg-accent text-white text-[11px] font-medium"
                            } else {
                                "px-2 py-0.5 rounded bg-panel border border-border text-text-muted hover:text-text text-[11px]"
                            },
                            onclick: move |_| days.set(preset_val.to_string()),
                            "{preset_label}"
                        }
                    }
                }
                label { class: "flex items-center gap-1.5",
                    {t("Results")}
                    select {
                        class: "px-2 py-1 bg-panel border border-border rounded text-xs text-text",
                        value: match *results.read() {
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
                            results.set(vis);
                        },
                        option { value: "always", {t("Always")} }
                        option { value: "after_vote", {t("After voting")} }
                        option { value: "after_close", {t("After close")} }
                    }
                }
            }
            if let Some(footer_el) = footer {
                {footer_el}
            }
        }
    }
}

fn decode_id(value: &str) -> Option<MessageId> {
    let bytes = bs58::decode(value).into_vec().ok()?;
    let bytes = <[u8; 32]>::try_from(bytes).ok()?;
    Some(MessageId::from_bytes(bytes))
}

fn refresh_mentions(mut mention_autocomplete: Signal<Option<MentionAutocomplete>>) {
    #[cfg(target_arch = "wasm32")]
    {
        mention_autocomplete.set(crate::util::mentions::textarea_context(COMPOSE_BODY_ID));
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = &mut mention_autocomplete;
    }
}
