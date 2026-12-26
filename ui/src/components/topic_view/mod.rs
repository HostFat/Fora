//! One discussion backed by a `plaza-topic` contract.

use fora_core::sort::CompactSort;
pub(crate) mod helpers;
mod reply_composer;
mod widgets;

use helpers::{
    author_role_badge, clear_post_selection, format_blockquote, format_full_time, format_time,
    insert_quote_into_reply, read_post_selection, reactor_names_map, scroll_to_element_id,
    short_id, short_topic, AuthorRoleBadges, AuthorStatsLine,
};
use reply_composer::ReplyComposerView;
use widgets::{PollBlock, ReactionBar, TopicPaginationBar};

use crate::components::app::{topic_contract, topic_meta_contract};
use crate::components::app::{
    Route, BOARDS, COMPOSE_REQUEST, CURRENT_BOARD, PENDING_TOPIC_JUMP, QUOTE_COLLECTION,
    READING_WIDTH, SCROLL_TO_GROUP,
};
use crate::components::conversation::image_composer::{
    restore_pending_uploads, ComposerAttachment, ComposerAttachmentState, ImageComposerPanel,
    RichMessageBody,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::avatar::member_avatar_url;
use crate::util::image_processing::ImageMode;
use crate::util::mentions::{MentionAutocomplete, MentionDirectory};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdFlag, LdHome, LdImage, LdImageOff, LdInfo, LdLink, LdPencil, LdQuote, LdReply, LdTrash2,
};
use fora_core::board_state::configuration::EditHistoryPolicy;
use fora_core::board_state::content::{PollContentV1, PollResultsVisibility};
use fora_core::board_state::images::ImageRef;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::reports::ReportReason;
use fora_core::board_state::topics::TopicFlagKind;
use fora_topic_core::TopicPostContentV1;
use std::collections::{BTreeMap, HashMap};

const TOPIC_REPLY_INPUT_ID: &str = "topic-reply-input";
const TOPIC_IMAGE_INPUT_ID: &str = "topic-image-file-input";
const EDIT_TOPIC_IMAGE_INPUT_ID: &str = "edit-topic-image-file-input";
const EDIT_POST_IMAGE_INPUT_ID: &str = "edit-post-image-file-input";

fn attachments_from_images(images: &[ImageRef]) -> Vec<ComposerAttachment> {
    images
        .iter()
        .enumerate()
        .map(|(idx, img)| ComposerAttachment {
            id: format!(
                "existing-{idx}-{}",
                bs58::encode(&img.instance[..6]).into_string()
            ),
            name: if img.alt.trim().is_empty() {
                format!("Image {}", idx + 1)
            } else {
                img.alt.clone()
            },
            alt: img.alt.clone(),
            nsfw: img.nsfw,
            source_bytes: None,
            state: ComposerAttachmentState::Ready(img.clone()),
        })
        .collect()
}

fn ready_images_from_attachments(attachments: &[ComposerAttachment]) -> Vec<ImageRef> {
    attachments
        .iter()
        .filter_map(ComposerAttachment::ready_image)
        .collect()
}

fn retirable_removed_images(original: &[ImageRef], current: &[ImageRef]) -> Vec<ImageRef> {
    original
        .iter()
        .filter(|old| !current.iter().any(|cur| cur.instance == old.instance))
        .filter(|old| {
            crate::util::images::can_retire_blob_for_current_board(old.instance, old.sha256)
        })
        .cloned()
        .collect()
}

async fn retire_removed_image_blobs(removed: Vec<ImageRef>) {
    if removed.is_empty() {
        return;
    }
    let mut retired = 0usize;
    let mut failed = 0usize;
    for img in removed {
        match crate::util::images::retire_in_contract(img.instance).await {
            Ok(()) => {
                if let Some(thumb) = img.thumb {
                    let _ = crate::util::images::retire_in_contract(thumb.instance).await;
                }
                crate::util::owned_images::forget(img.instance);
                retired += 1;
            }
            Err(_) => {
                failed += 1;
            }
        }
    }
    if retired > 0 && failed == 0 {
        crate::components::app::toasts::show(t(
            "Removed image files retired from Freenet.",
        ));
    } else if failed > 0 {
        crate::components::app::toasts::show_error(t(
            "Edit saved, but one or more image files could not be retired from Freenet.",
        ));
    }
}

#[component]
fn EditImagesSection(
    input_id: String,
    owner: fora_core::crypto::KeySetId,
    section_id: Option<MessageId>,
    images_allowed: bool,
    mut attachments: Signal<Vec<ComposerAttachment>>,
    next_id: Signal<u64>,
    image_mode: Signal<ImageMode>,
    body_text: Signal<String>,
    original_images: Vec<ImageRef>,
    mut retire_blobs: Signal<bool>,
) -> Element {
    let current_ready = ready_images_from_attachments(&attachments.read());
    let retirable_removed = retirable_removed_images(&original_images, &current_ready);
    let show_read_only_removals = !images_allowed && !attachments.read().is_empty();

    rsx! {
        div { class: "space-y-2",
            if images_allowed {
                ImageComposerPanel {
                    input_id,
                    owner,
                    section_id,
                    attachments,
                    next_id,
                    image_mode,
                    body_text,
                }
            } else if show_read_only_removals {
                div { class: "rounded-lg border border-border bg-surface/60 p-2.5 space-y-1.5",
                    p { class: "text-[11px] font-medium text-text-muted",
                        {t("Attached images")}
                    }
                    div { class: "flex flex-wrap gap-1.5",
                        for (idx, att) in attachments.read().iter().enumerate() {
                            div {
                                key: "{att.id}",
                                class: "inline-flex items-center gap-1.5 px-2 py-1 rounded-md border border-border bg-panel text-xs text-text",
                                span { class: "truncate max-w-[180px]", "{att.name}" }
                                button {
                                    r#type: "button",
                                    class: "text-text-muted hover:text-icon-danger font-bold",
                                    title: t("Remove image"),
                                    aria_label: t("Remove image"),
                                    onclick: move |_| {
                                        attachments.with_mut(|list| {
                                            if idx < list.len() {
                                                list.remove(idx);
                                            }
                                        });
                                    },
                                    "×"
                                }
                            }
                        }
                    }
                }
            }
            if !retirable_removed.is_empty() {
                label { class: "flex items-start gap-2 rounded-lg border border-amber-500/40 bg-warning-bg px-3 py-2 cursor-pointer text-xs text-warn-fg",
                    input {
                        r#type: "checkbox",
                        class: "mt-0.5 flex-shrink-0",
                        checked: *retire_blobs.read(),
                        onchange: move |evt| retire_blobs.set(evt.checked()),
                    }
                    div { class: "min-w-0",
                        span { class: "block font-medium",
                            {t("Also delete removed image files from Freenet (blob + thumbnail)")}
                        }
                        span { class: "block text-[11px] opacity-85",
                            {t("Permanently retires the image contracts on Freenet (also removes them from any other post reusing the same image).")}
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn TopicView(board_id: String, topic_id: String) -> Element {
    let Ok(bytes) = bs58::decode(&topic_id).into_vec() else {
        return rsx! {
            div { class: "max-w-3xl mx-auto px-4 py-8 text-red-400",
                {t("The topic id in this link is not valid.")}
            }
        };
    };
    let Ok(bytes): Result<[u8; 32], _> = bytes.try_into() else {
        return rsx! {
            div { class: "max-w-3xl mx-auto px-4 py-8 text-red-400",
                {t("The topic id in this link is not valid.")}
            }
        };
    };
    let topic_id_value = MessageId::from_bytes(bytes);
    let route_key = format!("{board_id}:{topic_id}");
    // Rendering via a single-element keyed loop triggers Dioxus's keyed diff,
    // cleanly unmounting the previous topic (cancelling its spawned tasks and
    // resetting all local signals) when navigating directly from Topic A to B.
    rsx! {
        for key in [route_key] {
            div { key: "{key}", class: "contents",
                TopicViewInner {
                    board_id: board_id.clone(),
                    topic_id_value,
                }
            }
        }
    }
}

#[component]
fn TopicViewInner(board_id: String, topic_id_value: MessageId) -> Element {
    let navigator = navigator();
    let board = use_memo(move || {
        let current = CURRENT_BOARD.read();
        let key = current.owner_key?;
        BOARDS
            .read()
            .map
            .get(&key)
            .cloned()
            .map(|board| board.with_merged_topics())
    });
    let mention_dir_memo = use_memo(move || {
        board
            .read()
            .as_ref()
            .map(MentionDirectory::from_board)
            .unwrap_or_default()
    });

    let mut error = use_signal(|| None::<String>);
    let mut reply = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut loaded_part = use_signal(|| None::<u32>);
    let mut load_retry = use_signal(|| 0u64);
    let mut loading_topic = use_signal(|| false);
    let mut synced_authority = use_signal(|| None::<(u32, i64)>);
    let mut marked_read = use_signal(|| 0i64);
    let mut draft_loaded = use_signal(|| false);
    let draft_save_seq = use_signal(|| 0u64);
    let mut earlier_parts = use_signal(Vec::<u32>::new);
    let mut editing_topic = use_signal(|| false);
    let mut edit_title = use_signal(String::new);
    let mut edit_body = use_signal(String::new);
    let mut edit_topic_attachments = use_signal(Vec::<ComposerAttachment>::new);
    let mut edit_topic_orig_images = use_signal(Vec::<ImageRef>::new);
    let mut edit_topic_retire_blobs = use_signal(|| false);
    let edit_topic_next_id = use_signal(|| 0u64);
    let edit_topic_image_mode = use_signal(|| ImageMode::StripMetadata);
    let editing_post = use_signal(|| None::<MessageId>);
    let edit_reply = use_signal(String::new);
    let edit_post_attachments = use_signal(Vec::<ComposerAttachment>::new);
    let edit_post_orig_images = use_signal(Vec::<ImageRef>::new);
    let edit_post_retire_blobs = use_signal(|| false);
    let edit_post_next_id = use_signal(|| 0u64);
    let edit_post_image_mode = use_signal(|| ImageMode::StripMetadata);
    let poll_mode = use_signal(|| false);
    let poll_question = use_signal(String::new);
    let poll_options = use_signal(|| vec![String::new(), String::new()]);
    let poll_multiselect = use_signal(|| false);
    let poll_days = use_signal(|| "0".to_string());
    let poll_results = use_signal(|| PollResultsVisibility::Always);
    let poll_busy = use_signal(|| false);
    let mut move_target = use_signal(|| None::<MessageId>);
    let mut merge_target = use_signal(|| None::<MessageId>);
    let mut attachments = use_signal(Vec::<ComposerAttachment>::new);
    let next_attachment_id = use_signal(|| 0u64);
    let image_mode = use_signal(|| ImageMode::StripMetadata);
    let mut section_signal = use_signal(|| None::<MessageId>);
    let mention_autocomplete = use_signal(|| None::<MentionAutocomplete>);
    let mut autoscrolled = use_signal(|| false);
    let mut reply_page = use_signal(|| 0usize);
    let mut compose_open = use_signal(|| false);
    let mut paste_auto_open_ready = use_signal(|| false);
    let mut auto_send = use_signal(|| false);
    let mut reply_preview = use_signal(|| false);
    let mut reply_emoji = use_signal(|| false);
    let mut mod_panel_open = use_signal(|| false);
    let mut additional_open = use_signal(|| false);
    let mut mobile_post_menu = use_signal(|| None::<MessageId>);
    let mut images_info_pinned = use_signal(|| false);
    let mut images_info_hovered = use_signal(|| false);
    let mut images_info_style = use_signal(String::new);
    let mut pow_progress = use_signal(|| None::<crate::util::pow_miner::PowProgress>);
    let mut pow_cancel = use_signal(|| None::<std::rc::Rc<std::cell::Cell<bool>>>);
    let mut topic_pow_panel_open = use_signal(|| false);
    let mut topic_pow_draft = use_signal(|| 0u8);
    let mut topic_pow_busy = use_signal(|| false);
    let mut initial_unread_cutoff = use_signal(|| None::<i64>);
    let mut selection_quote = use_signal(|| None::<(String, String, f64, f64)>);
    let mut editing_tags = use_signal(|| false);
    let mut tags_draft = use_signal(String::new);
    let mut meta_busy = use_signal(|| false);
    let mut revealed_soft_posts = use_signal(std::collections::HashSet::<MessageId>::new);
    let mut staff_reveal_redacted = use_signal(std::collections::HashSet::<MessageId>::new);
    let mut only_recommended_posts = use_signal(|| false);
    let topic_id_b58_for_draft = bs58::encode(topic_id_value.as_bytes()).into_string();

    let mut trigger_send_reply = move || {
        if *busy.peek() {
            return;
        }
        let Some(owner) = board.peek().as_ref().map(|b| b.owner_vk) else {
            return;
        };
        let still_uploading = attachments
            .peek()
            .iter()
            .any(|att| matches!(att.state, ComposerAttachmentState::Uploading));
        let ready_images: Vec<ImageRef> = attachments
            .peek()
            .iter()
            .filter_map(ComposerAttachment::ready_image)
            .collect();
        let text = reply.peek().clone();
        if still_uploading {
            error.set(None);
            auto_send.set(true);
            return;
        }
        if text.trim().is_empty() && ready_images.is_empty() {
            return;
        }
        let active_part = BOARDS
            .peek()
            .map
            .get(&owner)
            .map(|b| {
                crate::components::app::section_contract::merged_index(
                    owner,
                    &b.board_state.topics,
                )
                .part_of(&topic_id_value)
            })
            .unwrap_or(0);
        let sent_ids: Vec<String> = attachments.peek().iter().map(|a| a.id.clone()).collect();
        auto_send.set(false);
        busy.set(true);
        error.set(None);
        let cancel_flag = std::rc::Rc::new(std::cell::Cell::new(false));
        pow_cancel.set(Some(cancel_flag.clone()));
        pow_progress.set(None);
        let draft_bid_clear = bs58::encode(owner.as_bytes()).into_string();
        let draft_tid_clear = bs58::encode(topic_id_value.as_bytes()).into_string();
        spawn(async move {
            match topic_contract::send_reply_with_pow(
                owner,
                topic_id_value,
                active_part,
                text,
                ready_images,
                cancel_flag,
                move |prog| pow_progress.set(Some(prog)),
            )
            .await
            {
                Ok(()) => {
                    crate::util::pending_uploads::remove_many(owner, &sent_ids);
                    crate::util::drafts::clear_reply_draft(&draft_bid_clear, &draft_tid_clear);
                    reply.set(String::new());
                    attachments.set(Vec::new());
                    compose_open.set(false);
                    reply_preview.set(false);
                    reply_emoji.set(false);
                    BOARDS.with_mut(|boards| {
                        if let Some(board) = boards.map.get_mut(&owner) {
                            board.set_topic_draft(topic_id_value, "");
                        }
                    });
                    spawn(async {
                        let _ =
                            crate::components::app::chat_delegate::save_boards_to_delegate().await;
                    });
                }
                Err(message) => error.set(Some(message)),
            }
            pow_progress.set(None);
            pow_cancel.set(None);
            busy.set(false);
        });
    };

    // Restore persisted pending uploads when the reply composer opens; cancel auto-send and PoW on close.
    use_effect(move || {
        let is_open = *compose_open.read();
        if is_open {
            if let Some(owner) = board.peek().as_ref().map(|b| b.owner_vk) {
                restore_pending_uploads(owner, attachments);
            }
        } else {
            if let Some(flag) = pow_cancel.peek().as_ref() {
                flag.set(true);
            }
            pow_cancel.set(None);
            pow_progress.set(None);
            auto_send.set(false);
        }
    });

    // Cancel any in-flight reply PoW miner if the topic view unmounts.
    use_drop(move || {
        if let Ok(guard) = pow_cancel.try_peek() {
            if let Some(flag) = guard.as_ref() {
                flag.set(true);
            }
        }
    });

    // Auto-expand Additional Options whenever attachments are added (paste/drop/restore).
    use_effect(move || {
        if !attachments.read().is_empty() && !*additional_open.peek() {
            additional_open.set(true);
        }
    });

    // Auto-send reply once all pending image uploads finish cleanly.
    use_effect(move || {
        let waiting = *auto_send.read();
        let is_open = *compose_open.read();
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
            trigger_send_reply();
        }
    });

    let topic_key = bs58::encode(topic_id_value.as_bytes()).into_string();
    let topic_key_for_effect = topic_key.clone();
    use_effect(move || {
        let enabled = crate::util::images::auto_load_for(&topic_key_for_effect);
        crate::util::images::AUTO_LOAD_CURRENT.with_mut(|value| *value = enabled);
    });

    // Listen to TopBar's "Quote in reply" button (`COMPOSE_REQUEST`).
    let mut last_compose_req = use_signal(|| *COMPOSE_REQUEST.read());
    use_effect(move || {
        let req = *COMPOSE_REQUEST.read();
        if req == *last_compose_req.peek() {
            return;
        }
        last_compose_req.set(req);
        let quotes = QUOTE_COLLECTION.read().clone();
        if !quotes.is_empty() {
            let mut prefix = String::new();
            for q in &quotes {
                prefix.push_str(&format_blockquote(&q.author, &q.body));
            }
            let existing = reply.peek().clone();
            reply.set(format!("{prefix}{existing}"));
            QUOTE_COLLECTION.write().clear();
        }
        compose_open.set(true);
    });

    // Install Ctrl+V image paste handler for the reply modal once the active board
    // is resolved (auto-cleaned on unmount when the signal drops).
    #[cfg(target_arch = "wasm32")]
    {
        let mut paste_guard = use_signal(|| {
            None::<
                std::rc::Rc<
                    crate::components::conversation::image_composer::PasteListenerGuard,
                >,
            >
        });
        use_effect(move || {
            let Some(owner) = CURRENT_BOARD.read().owner_key else {
                return;
            };
            if paste_guard.peek().is_none() {
                paste_guard.set(
                    crate::components::conversation::image_composer::install_paste_listener(
                        compose_open,
                        Some(paste_auto_open_ready),
                        owner,
                        section_signal,
                        image_mode,
                        attachments,
                        next_attachment_id,
                    ),
                );
            }
        });
    }

    // Handle an explicit "Jump to last post" request from the topic list:
    // switch to the page holding the target (or last) post and scroll to it.
    use_effect(move || {
        let Some(target) = *PENDING_TOPIC_JUMP.read() else {
            return;
        };
        let Some(board_data) = board.read().clone() else {
            return;
        };
        let owner = board_data.owner_vk;
        if target.board_owner != owner || target.topic_id != topic_id_value {
            return;
        }
        let active_part = board_data.board_state.topics.part_of(&topic_id_value);
        let Some(head) = topic_contract::topic_head(owner, topic_id_value) else {
            return;
        };
        if head.header.is_none() {
            return;
        }
        let Some(part_state) = topic_contract::topic_state(owner, topic_id_value, active_part)
        else {
            return;
        };
        let self_id = MemberId::from(&board_data.self_sk.verifying_key());
        let as_member = crate::components::app::view_as_member();
        let is_owner = !as_member && !board_data.spectator && board_data.is_active_owner();
        let (_, scope_chain) = board_data.board_state.topics.section_of(&topic_id_value);
        let can_moderate =
            is_owner || (!as_member && !board_data.spectator && board_data.can_moderate(&scope_chain));

        let mut posts: Vec<_> = part_state.posts().values().cloned().collect();
        posts.compact_sort_by_key(|post| (post.post.created_at, *post.id().as_bytes()));
        let visible_posts: Vec<_> = posts
            .into_iter()
            .filter(|post| !part_state.is_deleted(post.id()))
            .filter(|post| !part_state.is_split(post.id()))
            .filter(|post| {
                let head_trusted = head.is_trusted(post.post.author);
                part_state.post_is_visible(post, head_trusted)
                    || post.post.author == self_id
                    || is_owner
                    || can_moderate
            })
            .collect();

        // Consume the pending jump now that the topic state is loaded.
        *PENDING_TOPIC_JUMP.write() = None;
        autoscrolled.set(true);

        if visible_posts.is_empty() {
            return;
        }

        let target_idx = target
            .post_id
            .and_then(|pid| visible_posts.iter().position(|p| p.id() == pid))
            .unwrap_or_else(|| visible_posts.len().saturating_sub(1));
        let target_post_id = visible_posts[target_idx].id();
        let replies_per_page = (*crate::components::app::REPLIES_PER_PAGE.peek()).max(1);
        let target_page = target_idx / replies_per_page;
        reply_page.set(target_page);

        #[cfg(target_arch = "wasm32")]
        {
            let dom_id = format!("post-{}", bs58::encode(target_post_id.as_bytes()).into_string());
            spawn(async move {
                crate::util::sleep(std::time::Duration::from_millis(80)).await;
                if !scroll_to_element_id(&dom_id) {
                    crate::util::scroll_conversation_to_bottom("message-scroll");
                }
                crate::util::sleep(std::time::Duration::from_millis(160)).await;
                if !scroll_to_element_id(&dom_id) {
                    crate::util::scroll_conversation_to_bottom("message-scroll");
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = target_post_id;
        }
    });

    // Pin long topics to the latest reply on initial open.
    use_effect(move || {
        if *autoscrolled.read() {
            return;
        }
        let Some(owner) = board.read().as_ref().map(|b| b.owner_vk) else {
            return;
        };
        if PENDING_TOPIC_JUMP
            .peek()
            .as_ref()
            .is_some_and(|j| j.board_owner == owner && j.topic_id == topic_id_value)
        {
            return;
        }
        crate::components::app::mod_overlay_contract::ensure_subscribed_overlays_loaded(owner);
        let has_posts = topic_contract::topic_head(owner, topic_id_value)
            .is_some_and(|head| !head.posts.is_empty());
        if !has_posts {
            return;
        }
        autoscrolled.set(true);
        #[cfg(target_arch = "wasm32")]
        {
            let has_unread_target = initial_unread_cutoff.peek().is_some();
            spawn(async move {
                crate::util::sleep(std::time::Duration::from_millis(80)).await;
                if has_unread_target && scroll_to_element_id("topic-unread-divider") {
                    return;
                }
                crate::util::scroll_conversation_to_bottom("message-scroll");
                crate::util::sleep(std::time::Duration::from_millis(120)).await;
                if has_unread_target && scroll_to_element_id("topic-unread-divider") {
                    return;
                }
                crate::util::scroll_conversation_to_bottom("message-scroll");
            });
        }
    });

    use_effect(move || {
        let (owner, is_spectator, self_id, already_participated, last_read, prev_replies, at, replies) = {
            let board_guard = board.read();
            let Some(merged_board) = board_guard.as_ref() else {
                return;
            };
            let owner = merged_board.owner_vk;
            let is_spectator = merged_board.spectator;
            let self_id = MemberId::from(&merged_board.self_sk.verifying_key());
            let already_participated = merged_board.has_participated_in_topic(&topic_id_value);
            let loaded_latest = topic_contract::latest_loaded_post_at(owner, topic_id_value);
            let loaded_replies = topic_contract::loaded_reply_count(owner, topic_id_value);
            let last_read = merged_board.topic_last_read(&topic_id_value);
            let prev_replies = merged_board.topic_last_read_replies(&topic_id_value);
            // Combine index activity, topic entry creation time, and the latest
            // actually loaded post timestamp so reading a reply before the
            // activity shard catches up never pops the topic back to unread.
            let topics = &merged_board.board_state.topics;
            let activity = topics.activity_for(&topic_id_value);
            let index_at = activity
                .map(|activity| activity.activity.last_activity)
                .or_else(|| {
                    topics
                        .entries
                        .iter()
                        .find(|entry| entry.entry.topic_id == topic_id_value)
                        .map(|entry| entry.entry.created_at)
                })
                .unwrap_or(last_read);
            let index_replies = activity.map(|a| a.activity.reply_count).unwrap_or(0);
            let at = loaded_latest.map_or(index_at, |ts| index_at.max(ts));
            let replies = index_replies.max(loaded_replies);
            (
                owner,
                is_spectator,
                self_id,
                already_participated,
                last_read,
                prev_replies,
                at,
                replies,
            )
        };
        if initial_unread_cutoff.peek().is_none() && last_read > 0 && at > last_read {
            initial_unread_cutoff.set(Some(last_read));
        }
        let needs_reply_watermark = prev_replies.is_none_or(|prev| replies > prev);
        let needs_read_update = (at > last_read && *marked_read.read() < at) || needs_reply_watermark;
        let needs_participated_backfill = !is_spectator
            && !already_participated
            && topic_contract::has_loaded_post_by(owner, topic_id_value, self_id);
        if !needs_read_update && !needs_participated_backfill {
            return;
        }
        if needs_read_update {
            let next_marked = at.max(*marked_read.peek());
            marked_read.set(next_marked);
        }
        BOARDS.with_mut(|boards| {
            if let Some(board) = boards.map.get_mut(&owner) {
                if needs_read_update {
                    board.mark_topic_read_with_replies(topic_id_value, at, replies);
                }
                if needs_participated_backfill {
                    board.mark_topic_participated(topic_id_value);
                }
            }
        });
        spawn(async {
            let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
        });
        if !is_spectator {
            crate::components::app::vault_contract::schedule_vault_publish_lazy();
        }
    });

    {
        let bid_load = board_id.clone();
        let tid_load = topic_id_b58_for_draft.clone();
        use_effect(move || {
            if *draft_loaded.peek() {
                return;
            }
            let Some(owner) = board.read().as_ref().map(|b| b.owner_vk) else {
                return;
            };
            let draft = BOARDS
                .peek()
                .map
                .get(&owner)
                .map(|board| board.topic_draft(&topic_id_value))
                .unwrap_or_default();
            let effective = if !draft.is_empty() {
                draft
            } else {
                crate::util::drafts::load_reply_draft(&bid_load, &tid_load)
            };
            if !effective.is_empty() {
                reply.set(effective);
            }
            draft_loaded.set(true);
        });
    }

    // Mirror reply draft into localStorage for instant resilience against accidental reloads.
    {
        let bid_save = board_id.clone();
        let tid_save = topic_id_b58_for_draft.clone();
        use_effect(move || {
            if !*draft_loaded.read() {
                return;
            }
            let cur = reply.read().clone();
            crate::util::drafts::save_reply_draft(&bid_save, &tid_save, &cur);
        });
    }

    use_effect(move || {
        let _ = *load_retry.read();
        let Some((owner, part_now)) = board
            .read()
            .as_ref()
            .map(|b| (b.owner_vk, b.board_state.topics.part_of(&topic_id_value)))
        else {
            return;
        };
        if *loaded_part.peek() == Some(part_now) {
            return;
        }
        loaded_part.set(Some(part_now));
        loading_topic.set(true);
        error.set(None);
        spawn(async move {
            // Always load part 0 (topic head: title, body, section, flags).
            // When part_now > 0, also load the active append-only post page.
            let parts_to_load: Vec<u32> = if part_now == 0 {
                vec![0]
            } else {
                vec![0, part_now]
            };
            for target_part in parts_to_load {
                for attempt in 0..3 {
                    match topic_contract::load_topic(owner, topic_id_value, target_part).await {
                        Ok(_) => {
                            if let Err(message) = topic_contract::sync_topic_authority(
                                owner,
                                topic_id_value,
                                target_part,
                            )
                            .await
                            {
                                error.set(Some(message));
                            }
                            break;
                        }
                        Err(message) => {
                            dioxus::logger::tracing::warn!(
                                "load_topic failed for part {target_part} (attempt {}): {message}",
                                attempt + 1
                            );
                            if attempt + 1 == 3 {
                                error.set(Some(message));
                                loading_topic.set(false);
                                return;
                            }
                            crate::util::sleep(std::time::Duration::from_secs(1)).await;
                        }
                    }
                }
            }
            loading_topic.set(false);
        });
    });

    // On-demand authority sync: whenever this topic finishes loading OR the
    // board's authority snapshot changes while this topic is open, push the
    // updated root/proofs to this topic's head (and active page) in O(1).
    use_effect(move || {
        let Some(owner) = board.read().as_ref().map(|b| b.owner_vk) else {
            return;
        };
        crate::components::app::mod_overlay_contract::ensure_subscribed_overlays_loaded(owner);
        let Some(auth_hash) = BOARDS
            .read()
            .map
            .get(&owner)
            .map(topic_contract::authority_hash)
        else {
            return;
        };
        let head_ready = topic_contract::topic_head(owner, topic_id_value)
            .is_some_and(|head| head.header.is_some());
        if !head_ready {
            return;
        }
        let part_now = (*loaded_part.read()).unwrap_or(0);
        if part_now > 0 {
            let page_ready = topic_contract::topic_state(owner, topic_id_value, part_now)
                .is_some_and(|page| page.is_loaded());
            if !page_ready {
                return;
            }
        }
        if *synced_authority.peek() == Some((part_now, auth_hash)) {
            return;
        }
        synced_authority.set(Some((part_now, auth_hash)));
        spawn(async move {
            let _ = topic_contract::sync_topic_authority(owner, topic_id_value, 0).await;
            if part_now > 0 {
                let _ =
                    topic_contract::sync_topic_authority(owner, topic_id_value, part_now).await;
            }
        });
    });

    // Lazily load only the member and profile shard buckets for authors and
    // participants present in this topic head, active page, and loaded earlier
    // parts.
    use_effect(move || {
        let Some(owner) = board.read().as_ref().map(|b| b.owner_vk) else {
            return;
        };
        crate::components::app::mod_overlay_contract::ensure_subscribed_overlays_loaded(owner);
        topic_meta_contract::ensure_meta_loaded(owner);
        let part = (*loaded_part.read()).unwrap_or(0);
        let mut ids: Vec<MemberId> = Vec::new();
        if let Some(head) = topic_contract::topic_head(owner, topic_id_value) {
            if let Some(header) = &head.header {
                ids.push(header.header.author);
            }
            for post in head.posts.values() {
                ids.push(post.post.author);
            }
            for participant in &head.participants {
                ids.push(participant.record.member_id);
            }
        }
        if part > 0 {
            if let Some(active) = topic_contract::topic_state(owner, topic_id_value, part) {
                for post in active.posts().values() {
                    ids.push(post.post.author);
                }
                for participant in active.participants() {
                    ids.push(participant.record.member_id);
                }
            }
        }
        for earlier in earlier_parts.read().iter().copied() {
            if let Some(prev) = topic_contract::topic_state(owner, topic_id_value, earlier) {
                for post in prev.posts().values() {
                    ids.push(post.post.author);
                }
            }
        }
        if ids.is_empty() {
            return;
        }
        let mut unique_ids: Vec<MemberId> = Vec::new();
        for id in ids {
            if !unique_ids.contains(&id) {
                unique_ids.push(id);
            }
        }
        crate::util::safe_spawn_local(async move {
            crate::components::app::member_contract::load_member_shards_for(
                owner,
                unique_ids.iter().copied(),
            )
            .await;
            crate::components::app::profile_contract::load_profile_shards_for(
                owner,
                unique_ids.iter().copied(),
            )
            .await;

            // Gentle background retry for any authors whose nickname is still
            // unresolved (e.g. during V4->V5 migration probe queueing or brief
            // network delays) while this board remains open.
            for delay_ms in [6_000_u64, 15_000, 30_000] {
                crate::util::sleep(std::time::Duration::from_millis(delay_ms)).await;
                let still_on_board = CURRENT_BOARD.peek().owner_key == Some(owner);
                if !still_on_board {
                    break;
                }
                let missing: Vec<MemberId> = {
                    let boards = BOARDS.peek();
                    match boards.map.get(&owner) {
                        Some(b) => {
                            let merged = b.clone().with_merged_topics();
                            unique_ids
                                .iter()
                                .copied()
                                .filter(|id| merged.display_nickname(*id).is_none())
                                .collect()
                        }
                        None => Vec::new(),
                    }
                };
                if missing.is_empty() {
                    break;
                }
                crate::components::app::member_contract::load_member_shards_for(
                    owner,
                    missing.iter().copied(),
                )
                .await;
                crate::components::app::profile_contract::load_profile_shards_for(
                    owner,
                    missing,
                )
                .await;
            }
        });
    });

    // Keep `section_signal` synced with the topic's effective section inside an effect
    // instead of mutating a signal during render.
    use_effect(move || {
        let next_section = board
            .read()
            .as_ref()
            .and_then(|b| topic_contract::topic_head(b.owner_vk, topic_id_value))
            .and_then(|head| head.effective_section())
            .map(|section| section.section);
        if *section_signal.peek() != next_section {
            section_signal.set(next_section);
        }
    });

    let Some(board_data) = board.read().clone() else {
        return rsx! {
            div { class: "max-w-3xl mx-auto px-4 py-8 text-text-muted", {t("Loading forum…")} }
        };
    };

    let owner = board_data.owner_vk;
    let part = board_data.board_state.topics.part_of(&topic_id_value);

    let load_err = error.read().clone();
    let is_loading = *loading_topic.read();
    let render_load_state = |board_id: String| -> Element {
        if let Some(msg) = load_err.clone() {
            if !is_loading {
                let nav_back = navigator;
                return rsx! {
                    div { class: "max-w-3xl mx-auto px-4 py-8",
                        div { class: "bg-panel border border-border rounded-xl p-6 flex flex-col gap-4",
                            p { class: "text-sm text-red-400 break-words", "{msg}" }
                            div { class: "flex items-center gap-2 flex-wrap",
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-sm font-medium",
                                    onclick: move |_| {
                                        error.set(None);
                                        loaded_part.set(None);
                                        *load_retry.write() += 1;
                                    },
                                    {t("Retry")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-text text-sm",
                                    onclick: move |_| {
                                        nav_back.push(Route::Posts {
                                            board_id: board_id.clone(),
                                        });
                                    },
                                    {t("Back")}
                                }
                            }
                        }
                    }
                };
            }
        }
        let _tick = crate::components::app::SYNC_TICK.read();
        let _mig_progress = crate::components::app::contract_migration::CONTRACT_MIGRATION_PROGRESS.read();
        let head_cid = topic_contract::topic_instance_id(owner, topic_id_value, 0);
        let topic_cid = topic_contract::topic_instance_id(owner, topic_id_value, part);
        let migrating_topic = crate::components::app::contract_migration::is_probe_active(
            crate::components::app::contract_migration::ContractKind::Topic,
            head_cid,
        ) || (topic_cid != head_cid
            && crate::components::app::contract_migration::is_probe_active(
                crate::components::app::contract_migration::ContractKind::Topic,
                topic_cid,
            ))
            || crate::components::app::contract_migration::board_migration_status(owner).is_some();
        let topic_not_found = {
            let nf = topic_contract::TOPIC_NOT_FOUND.read();
            nf.contains(&head_cid) || nf.contains(&topic_cid)
        };
        if topic_not_found && !migrating_topic && !is_loading {
            let nav_back = navigator;
            let topics_idx = &board_data.board_state.topics;
            let activity = topics_idx.activity_for(&topic_id_value);
            let index_at = activity
                .map(|a| a.activity.last_activity)
                .or_else(|| {
                    topics_idx
                        .entries
                        .iter()
                        .find(|e| e.entry.topic_id == topic_id_value)
                        .map(|e| e.entry.created_at)
                })
                .unwrap_or(0);
            let index_replies = activity.map(|a| a.activity.reply_count).unwrap_or(0);
            let still_unread = index_at > board_data.topic_last_read(&topic_id_value);
            let is_spectator = board_data.spectator;
            return rsx! {
                div { class: "max-w-3xl mx-auto px-4 py-8",
                    div { class: "bg-panel border border-border rounded-xl p-6 flex flex-col gap-4",
                        p { class: "text-sm text-text-muted break-words",
                            {t("This discussion was not found on Freenet. It may be from an older version that is no longer hosted by any peer.")}
                        }
                        div { class: "flex items-center gap-2 flex-wrap",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-sm font-medium cursor-pointer",
                                onclick: move |_| {
                                    topic_contract::reset_topic_retry_state(head_cid);
                                    if topic_cid != head_cid {
                                        topic_contract::reset_topic_retry_state(topic_cid);
                                    }
                                    error.set(None);
                                    loaded_part.set(None);
                                    *load_retry.write() += 1;
                                },
                                {t("Retry")}
                            }
                            if still_unread && !is_spectator {
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-text text-sm cursor-pointer",
                                    onclick: move |_| {
                                        let now = fora_core::board_state::rate_limit::system_time_ms(
                                            crate::util::get_current_system_time(),
                                        );
                                        let mark_at = now.max(index_at);
                                        BOARDS.with_mut(|boards| {
                                            if let Some(b) = boards.map.get_mut(&owner) {
                                                b.mark_topic_read_with_replies(
                                                    topic_id_value,
                                                    mark_at,
                                                    index_replies,
                                                );
                                            }
                                        });
                                        crate::util::safe_spawn_local(async {
                                            let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
                                        });
                                        crate::components::app::vault_contract::schedule_vault_publish();
                                    },
                                    {t("Mark as read")}
                                }
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-text text-sm cursor-pointer",
                                onclick: move |_| {
                                    nav_back.push(Route::Posts {
                                        board_id: board_id.clone(),
                                    });
                                },
                                {t("Back")}
                            }
                        }
                    }
                }
            };
        }
        rsx! {
            div { class: "max-w-3xl mx-auto px-4 py-8 flex items-center gap-2.5 text-text-muted text-sm",
                span { class: "h-4 w-4 flex-shrink-0 animate-spin rounded-full border-2 border-accent border-t-transparent" }
                if migrating_topic {
                    span { {t("Migrating discussion to new version…")} }
                } else {
                    span { {t("Loading topic…")} }
                }
            }
        }
    };

    let head = topic_contract::topic_head(owner, topic_id_value);
    let Some(head) = head else {
        return render_load_state(board_id);
    };
    let Some(header) = head.header.as_ref() else {
        return render_load_state(board_id);
    };
    let head_part_state = topic_contract::TopicPartState::Head(Box::new(head.clone()));
    let state = if part == 0 {
        head_part_state.clone()
    } else {
        let Some(page_state) = topic_contract::topic_state(owner, topic_id_value, part) else {
            return render_load_state(board_id);
        };
        if !page_state.is_loaded() {
            return render_load_state(board_id);
        }
        page_state
    };

    let self_id = MemberId::from(&board_data.self_sk.verifying_key());
    let (header_title, header_body) =
        topic_contract::effective_topic_content(&board_data, &head)
            .unwrap_or((header.header.title.clone(), header.header.body.clone()));
    let title =
        topic_contract::read_text(&board_data, &header_title).unwrap_or_else(|| t("Untitled"));
    let body = topic_contract::read_text(&board_data, &header_body).unwrap_or_default();
    let topic_edited = topic_contract::is_topic_edited(&head);
    let can_participate = !board_data.spectator && board_data.may_write_content();
    let head_is_sealed = head_part_state.is_sealed();
    let is_sealed_page = state.is_sealed();
    let can_edit_topic = can_participate && !head_is_sealed && header.header.author == self_id;
    let op_nickname = board_data.display_nickname(header.header.author);
    let op_nick_missing = op_nickname.is_none();
    let op_nick_loading = op_nick_missing
        && crate::components::app::profile_contract::is_nickname_loading(
            owner,
            header.header.author,
        );
    let op_author_title = if op_nick_loading {
        t("Looking up nickname on Freenet…")
    } else if op_nick_missing {
        t("This member has not published a nickname yet")
    } else {
        String::new()
    };
    let author = op_nickname.unwrap_or_else(|| short_id(header.header.author));
    let op_role = author_role_badge(&board_data, header.header.author);
    let closed = head.is_closed();
    let deleted = head.is_deleted(header.header.id());
    let pinned = head.is_pinned();
    let announced = head.is_announced();
    let hidden = head.is_hidden();
    let is_owner = !crate::components::app::view_as_member()
        && !board_data.spectator
        && board_data.is_active_owner();
    let is_admin = !crate::components::app::view_as_member()
        && !board_data.spectator
        && board_data.is_active_admin();
    let edit_history_policy = board_data
        .board_state
        .configuration
        .configuration
        .edit_history_policy;
    let can_see_edit_history = match edit_history_policy {
        EditHistoryPolicy::Visible => true,
        EditHistoryPolicy::HiddenInUi => is_owner || is_admin,
        EditHistoryPolicy::PurgedOnNetwork => false,
    };
    let can_purge_edit_history = is_owner
        && edit_history_policy == EditHistoryPolicy::PurgedOnNetwork
        && topic_contract::topic_has_unpurged_edit_history(board_data.owner_vk, topic_id_value);
    let now_ms = fora_core::board_state::rate_limit::system_time_ms(
        crate::util::get_current_system_time(),
    );
    let is_banned_on_board = |member: MemberId| {
        board_data.board_state.bans.0.iter().any(|ban| {
            ban.ban.banned_user == member
                && !board_data.board_state.ban_revocations.revoked(&ban.id())
        })
    };
    let banned = head.is_banned_member(self_id, now_ms)
        || state.is_banned_member(self_id, now_ms)
        || is_banned_on_board(self_id);
    let suspended = head.is_suspended_member(self_id, now_ms)
        || state.is_suspended_member(self_id, now_ms);
    let effective_section = head.effective_section();
    let effective_section_id = effective_section.as_ref().map(|section| section.section);
    let scope_chain = effective_section
        .as_ref()
        .map(|section| section.chain.clone())
        .unwrap_or_default();
    let can_moderate = is_owner || board_data.can_moderate(&scope_chain);
    let merged_into = head.merged_into();
    let merged_into_target = merged_into.map(|destination| {
        let dest_id = bs58::encode(destination.as_bytes()).into_string();
        let dest_label = topic_display_label(&board_data, destination, 60);
        let dest_href = format!("#/forum/{board_id}/topic/{dest_id}");
        (dest_label, dest_href)
    });
    let topic_for_flags = topic_id_value;
    let owner_for_flags = board_data.owner_vk;
    let topic_meta = topic_meta_contract::effective_topic_meta(&board_data, topic_id_value);
    let can_edit_meta = topic_meta_contract::can_edit_topic_meta(&board_data, topic_id_value);

    let images_allowed = head
        .section
        .as_ref()
        .map(|section| section.snapshot.images_allowed)
        .unwrap_or(true)
        && head.authority.policy().images_allowed
        && board_data.may_write_content();
    let reactions_enabled = state.authority().policy().reactions_enabled;
    let head_reactions_enabled = head_part_state.authority().policy().reactions_enabled;

    let mention_dir = mention_dir_memo.read();

    let op_overlay = crate::components::app::mod_overlay_contract::evaluate_message_overlays(
        &board_data,
        topic_id_value,
        header.header.id(),
        Some(header.header.author),
        &scope_chain,
    );
    let op_staff_revealed =
        can_moderate && staff_reveal_redacted.read().contains(&header.header.id());
    let op_redaction_rules = {
        let mut r = Vec::new();
        if !op_staff_revealed {
            r.extend(op_overlay.official_redactions.iter().cloned());
        }
        r.extend(op_overlay.soft_redactions.iter().cloned());
        r
    };
    let (body_no_files, op_file_attachments) =
        crate::components::app::file_contract::extract_file_tokens_with_flags(&body);
    let (body_clean, op_attestations) =
        crate::components::app::attestation_contract::extract_verified_attestation_tokens(
            &body_no_files,
        );
    let body_redacted = if op_redaction_rules.is_empty() {
        body_clean.clone()
    } else {
        crate::components::app::mod_overlay_contract::apply_redactions(
            &body_clean,
            &op_redaction_rules,
            "[redacted]",
        )
    };
    let body_html = if body_redacted.trim().is_empty() {
        String::new()
    } else {
        mention_dir.render_html(&body_redacted, Some(self_id))
    };

    let mut posts: Vec<_> = state.posts().values().cloned().collect();
    posts.compact_sort_by_key(|post| (post.post.created_at, *post.id().as_bytes()));
    let visible_posts: Vec<_> = posts
        .into_iter()
        .filter(|post| !state.is_deleted(post.id()))
        .filter(|post| !state.is_split(post.id()))
        .filter(|post| {
            let head_trusted = head.is_trusted(post.post.author);
            state.post_is_visible(post, head_trusted)
                || post.post.author == self_id
                || is_owner
                || can_moderate
        })
        .collect();
    let any_endorsed_posts = !op_overlay.endorsements.is_empty()
        || visible_posts.iter().any(|p| {
            !crate::components::app::mod_overlay_contract::evaluate_message_overlays(
                &board_data,
                topic_id_value,
                p.id(),
                Some(p.post.author),
                &scope_chain,
            )
            .endorsements
            .is_empty()
        });
    let filter_rec_posts = *only_recommended_posts.read();
    let can_open_mod_actions = !board_data.spectator
        && (can_moderate
            || !crate::components::app::mod_overlay_contract::my_writable_overlays(&board_data)
                .is_empty());

    let board_for_reply = board_data.clone();
    let split_navigator = navigator;
    let branch = board_id.clone();

    let auto_load = crate::util::images::auto_load_for(&topic_key);
    let topic_key_for_toggle = topic_key.clone();
    let header_avatar = member_avatar_url(&board_data, header.header.author);
    let header_images = topic_contract::effective_topic_images(&board_data, &head);
    let header_versions = topic_contract::topic_versions(&board_data, &head);
    let header_is_quoted = QUOTE_COLLECTION
        .read()
        .iter()
        .any(|q| q.target == header.header.id());
    let back_section_name = effective_section_id
        .and_then(|sec| topic_contract::section_name(&board_data, &sec));
    let topic_breadcrumbs: Vec<(Option<MessageId>, String, bool)> = {
        let mut crumbs = vec![(None, t("Home"), false)];
        if let Some(sec_id) = effective_section_id {
            let mut chain = Vec::new();
            let mut cur = Some(sec_id);
            let mut guard = 0;
            while let Some(id) = cur {
                guard += 1;
                if guard > 16 {
                    break;
                }
                if let Some(entry) = board_data
                    .board_state
                    .sections
                    .sections
                    .iter()
                    .find(|s| s.section.id == id && !s.section.deleted)
                {
                    let name = topic_contract::section_name(&board_data, &id)
                        .unwrap_or_else(|| entry.section.name.clone());
                    chain.push((Some(id), name, entry.section.is_group));
                    cur = entry.section.parent;
                } else {
                    break;
                }
            }
            chain.reverse();
            crumbs.extend(chain);
        }
        crumbs
    };
    let max_message = board_data
        .board_state
        .configuration
        .configuration
        .max_message_size;

    let head_reactions = topic_contract::reactions_for(&board_data, &head_part_state, header.header.id());
    let head_reactor_names = reactor_names_map(&board_data, &head_reactions);
    let can_reply_here = can_participate && !closed && !banned && !suspended && merged_into.is_none();
    let allow_paste_auto_open = can_reply_here && !*editing_topic.read() && editing_post.read().is_none();
    if *paste_auto_open_ready.peek() != allow_paste_auto_open {
        paste_auto_open_ready.set(allow_paste_auto_open);
    }
    let can_report = can_participate && !banned;
    let is_public_board = !board_data.is_private();
    let (board_min_pow, topic_override_pow, effective_post_pow) =
        topic_contract::topic_post_pow_info(owner, topic_id_value, part);
    let required_reply_pow_bits =
        topic_contract::required_reply_pow(owner, topic_id_value, part);
    let can_manage_topic_pow = header.header.auto_moderated
        && !board_data.spectator
        && (header.header.author == self_id || can_moderate);
    let reading_width = *READING_WIDTH.read();
    let width_class = reading_width.container_class();
    let op_author_id = header.header.author;
    let total_visible_posts = 1 + visible_posts.len();
    let replies_per_page = (*crate::components::app::REPLIES_PER_PAGE.read()).max(1);
    let total_reply_pages = visible_posts.len().div_ceil(replies_per_page).max(1);
    let current_reply_page = (*reply_page.read()).min(total_reply_pages.saturating_sub(1));
    let reply_offset = current_reply_page * replies_per_page;
    let paged_posts: Vec<_> = visible_posts
        .into_iter()
        .skip(reply_offset)
        .take(replies_per_page)
        .collect();

    // A2 + B1: Dedicated full-width in-page Reply composer (SMF/Bitcointalk style).
    if can_reply_here && *compose_open.read() {
        return rsx! {
            div {
                id: "message-scroll",
                class: "flex-1 min-h-0 w-full overflow-y-auto",
                ReplyComposerView {
                    board_id: board_id.clone(),
                    title: title.clone(),
                    section_name: back_section_name.clone(),
                    owner,
                    topic_id: topic_id_value,
                    part,
                    effective_section_id,
                    self_id,
                    max_message,
                    images_allowed,
                    mention_dir: mention_dir.clone(),
                    reply,
                    attachments,
                    next_attachment_id,
                    image_mode,
                    mention_autocomplete,
                    compose_open,
                    auto_send,
                    reply_preview,
                    reply_emoji,
                    poll_mode,
                    poll_question,
                    poll_options,
                    poll_multiselect,
                    poll_days,
                    poll_results,
                    poll_busy,
                    additional_open,
                    draft_save_seq,
                    busy,
                    error,
                    required_pow: required_reply_pow_bits,
                    pow_progress,
                    pow_cancel,
                    on_submit: move |_| trigger_send_reply(),
                }
            }
        };
    }

    rsx! {
        div {
            id: "message-scroll",
            class: "flex-1 min-h-0 w-full overflow-y-auto flex flex-col",
            div { class: "{width_class} py-3 sm:py-4 flex flex-col gap-3 flex-1",
            if let Some(message) = error.read().as_ref() {
                p { class: "text-sm text-red-400", "{message}" }
            }

            // Compact top breadcrumb + action bar (SMF style)
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-2 flex-wrap min-w-0",
                    nav {
                        class: "flex items-center gap-1.5 text-xs sm:text-sm flex-wrap min-w-0",
                        aria_label: t("Breadcrumb"),
                        for (idx, (crumb_id, crumb_name, crumb_is_group)) in topic_breadcrumbs.iter().enumerate() {
                            if idx > 0 {
                                span { class: "text-text-muted", "/" }
                            }
                            button {
                                r#type: "button",
                                class: if idx + 1 == topic_breadcrumbs.len() {
                                    "inline-flex items-center gap-1 font-medium text-accent hover:underline transition-colors"
                                } else {
                                    "inline-flex items-center gap-1 text-text-muted hover:text-accent transition-colors"
                                },
                                onclick: {
                                    let target_id = *crumb_id;
                                    let is_group = *crumb_is_group;
                                    let branch = branch.clone();
                                    move |_| {
                                        if is_group {
                                            *SCROLL_TO_GROUP.write() = target_id;
                                            navigator.push(Route::Posts {
                                                board_id: branch.clone(),
                                            });
                                        } else if let Some(sec_id) = target_id {
                                            navigator.push(Route::PostsInCategory {
                                                board_id: branch.clone(),
                                                category_id: bs58::encode(sec_id.as_bytes()).into_string(),
                                            });
                                        } else {
                                            navigator.push(Route::Posts {
                                                board_id: branch.clone(),
                                            });
                                        }
                                    }
                                },
                                if crumb_id.is_none() {
                                    Ld { icon: LdHome, size: 14, class: "text-accent" }
                                    span { "{crumb_name}" }
                                } else {
                                    "{crumb_name}"
                                }
                            }
                        }
                    }
                    if closed {
                        span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-red-500/12 text-icon-danger", {t("Closed")} }
                    }
                    if pinned {
                        span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-accent/20 text-accent", {t("Pinned")} }
                    }
                    if announced {
                        span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-amber-500/12 text-icon-warn", {t("Announced")} }
                    }
                    if hidden {
                        span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-red-500/12 text-icon-danger", {t("Hidden")} }
                    }
                    if header.header.auto_moderated {
                        span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-amber-500/12 text-icon-warn", {t("Auto-moderated")} }
                    }
                    if effective_post_pow > 0 {
                        span {
                            class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-surface border border-border text-text-muted font-mono",
                            title: tf("Minimum reply PoW: {effective} bits (forum floor: {floor}b, topic override: {override}b)", &[("effective", &effective_post_pow.to_string()), ("floor", &board_min_pow.to_string()), ("override", &topic_override_pow.to_string())]),
                            {tf("PoW {bits}b", &[("bits", &effective_post_pow.to_string())])}
                        }
                    }
                }
                div { class: "flex items-center gap-2 flex-wrap",
                    if is_public_board {
                        button {
                            r#type: "button",
                            class: "inline-flex items-center gap-1 px-2 py-1 rounded border border-border bg-panel hover:bg-surface text-[11px] text-text-muted hover:text-text transition-colors",
                            title: t("Copy public preview link to this topic"),
                            aria_label: t("Copy public preview link"),
                            onclick: {
                                let share_bid = board_id.clone();
                                let share_tid = topic_key.clone();
                                move |_| {
                                    let url = crate::util::freenet_open_url(&format!(
                                        "/view/{share_bid}/topic/{share_tid}"
                                    ));
                                    crate::util::copy_to_clipboard(&url);
                                    crate::components::app::toasts::show(
                                        t("Public preview link copied."),
                                    );
                                }
                            },
                            Ld { icon: LdLink, size: 12 }
                            span { class: "hidden sm:inline", {t("Share")} }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1 px-2 py-1 rounded border border-border bg-panel hover:bg-surface text-[11px] text-text-muted hover:text-text transition-colors",
                        title: t("Export cryptographic proof (.json)"),
                        aria_label: t("Export cryptographic proof"),
                        onclick: {
                            let proof_board = board_data.clone();
                            let proof_head = head.clone();
                            let proof_tid_short = short_topic(topic_id_value);
                            let proof_part = part;
                            move |_| {
                                let mut extra_parts = Vec::new();
                                for p_num in 1..=proof_part {
                                    if let Some(topic_contract::TopicPartState::Page(page_st)) =
                                        topic_contract::topic_state(owner, topic_id_value, p_num)
                                    {
                                        extra_parts.push((p_num, *page_st));
                                    }
                                }
                                match crate::util::thread_proof::build_thread_proof_json(
                                    &proof_board,
                                    owner,
                                    topic_id_value,
                                    &proof_head,
                                    &extra_parts,
                                ) {
                                    Ok(json) => {
                                        let filename = format!("fora-proof-{proof_tid_short}.json");
                                        match crate::util::thread_proof::download_json_file(&filename, &json) {
                                            Ok(()) => crate::components::app::toasts::show(t(
                                                "Cryptographic thread proof exported (.json).",
                                            )),
                                            Err(err) => crate::components::app::toasts::show_error(err),
                                        }
                                    }
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            }
                        },
                        Ld { icon: dioxus_free_icons::icons::ld_icons::LdShieldCheck, size: 12, class: "text-accent" }
                        span { class: "hidden sm:inline", {t("Proof")} }
                    }
                    if any_endorsed_posts || filter_rec_posts {
                        button {
                            r#type: "button",
                            class: if filter_rec_posts {
                                "inline-flex items-center gap-1 px-2 py-1 rounded border border-amber-500 bg-amber-500 text-white text-[11px] font-semibold transition-colors"
                            } else {
                                "inline-flex items-center gap-1 px-2 py-1 rounded border border-amber-500/40 bg-amber-500/10 text-amber-500 hover:bg-amber-500/20 text-[11px] font-medium transition-colors"
                            },
                            onclick: move |_| {
                                let next = !*only_recommended_posts.peek();
                                only_recommended_posts.set(next);
                            },
                            "★ " {t("Recommended only")}
                        }
                    }
                    if can_manage_topic_pow {
                        button {
                            r#type: "button",
                            class: if *topic_pow_panel_open.read() {
                                "px-2 py-1 rounded border border-accent/60 bg-accent/15 text-[11px] text-accent font-medium"
                            } else {
                                "px-2 py-1 rounded border border-border bg-panel hover:bg-surface text-[11px] text-text"
                            },
                            title: t("Raise or lower reply PoW for this self-moderated topic"),
                            onclick: move |_| {
                                let next = !*topic_pow_panel_open.peek();
                                if next {
                                    topic_pow_draft.set(topic_override_pow);
                                }
                                topic_pow_panel_open.set(next);
                            },
                            {t("Topic PoW")}
                        }
                    }
                    {
                        let images_info_open =
                            *images_info_pinned.read() || *images_info_hovered.read();
                        rsx! {
                            div { class: "inline-flex items-center gap-1",
                                button {
                                    id: "topic-images-info-btn",
                                    r#type: "button",
                                    class: if images_info_open {
                                        "inline-flex items-center justify-center w-6 h-6 rounded-full text-accent bg-accent/15 transition-colors cursor-pointer"
                                    } else {
                                        "inline-flex items-center justify-center w-6 h-6 rounded-full text-text-muted hover:text-text hover:bg-surface transition-colors cursor-pointer"
                                    },
                                    title: t("About auto-loading images"),
                                    aria_label: t("About auto-loading images"),
                                    aria_expanded: "{images_info_open}",
                                    onmouseenter: move |_| {
                                        images_info_style.set(crate::util::anchored_popover_style(
                                            "topic-images-info-btn",
                                            240.0,
                                            92.0,
                                            false,
                                        ));
                                        images_info_hovered.set(true);
                                    },
                                    onmouseleave: move |_| {
                                        images_info_hovered.set(false);
                                    },
                                    onclick: move |evt| {
                                        evt.stop_propagation();
                                        let next = !*images_info_pinned.peek();
                                        if next {
                                            images_info_style.set(crate::util::anchored_popover_style(
                                                "topic-images-info-btn",
                                                240.0,
                                                92.0,
                                                false,
                                            ));
                                        }
                                        images_info_pinned.set(next);
                                    },
                                    Ld { icon: LdInfo, size: 14 }
                                }
                                {
                                    let forum_enforced =
                                        crate::util::images::auto_load_enforced_by_forum_or_global();
                                    rsx! {
                                        button {
                                            r#type: "button",
                                            disabled: forum_enforced,
                                            class: if forum_enforced {
                                                "inline-flex items-center justify-center w-7 h-7 rounded-lg border border-accent/60 bg-accent/15 text-accent opacity-85 cursor-default transition-colors"
                                            } else if auto_load {
                                                "inline-flex items-center justify-center w-7 h-7 rounded-lg border border-accent/60 bg-accent/15 text-accent transition-colors cursor-pointer"
                                            } else {
                                                "inline-flex items-center justify-center w-7 h-7 rounded-lg border border-border bg-panel hover:bg-surface text-text-muted hover:text-text transition-colors cursor-pointer"
                                            },
                                            title: if forum_enforced {
                                                t("Auto-load images: On (forum setting)")
                                            } else if auto_load {
                                                t("Auto-load images: On (click to disable)")
                                            } else {
                                                t("Auto-load images: Off (click to enable)")
                                            },
                                            aria_label: t("Toggle auto-load images"),
                                            aria_pressed: "{auto_load}",
                                            onclick: move |_| {
                                                if forum_enforced {
                                                    return;
                                                }
                                                let enabled = !auto_load;
                                                let id = topic_key_for_toggle.clone();
                                                crate::util::images::AUTO_LOAD_TOPICS.with_mut(|topics| {
                                                    topics.insert(id, enabled);
                                                });
                                                crate::util::images::AUTO_LOAD_CURRENT.with_mut(|v| *v = enabled);
                                            },
                                            if auto_load {
                                                Ld { icon: LdImage, size: 15 }
                                            } else {
                                                Ld { icon: LdImageOff, size: 15 }
                                            }
                                        }
                                    }
                                }
                                if *images_info_pinned.read() {
                                    div {
                                        class: "fixed inset-0 z-50",
                                        onclick: move |evt| {
                                            evt.stop_propagation();
                                            images_info_pinned.set(false);
                                            images_info_hovered.set(false);
                                        },
                                    }
                                }
                                if images_info_open {
                                    {
                                        let forum_enforced =
                                            crate::util::images::auto_load_enforced_by_forum_or_global();
                                        rsx! {
                                            div {
                                                class: "w-60 rounded-lg border border-border bg-panel p-2.5 shadow-xl text-xs text-text-muted leading-relaxed pointer-events-none",
                                                style: "{images_info_style}",
                                                p { class: "font-medium text-text mb-0.5",
                                                    {if forum_enforced {
                                                        t("Auto-load images: On (forum setting)")
                                                    } else if auto_load {
                                                        t("Auto-load images: On")
                                                    } else {
                                                        t("Auto-load images: Off")
                                                    }}
                                                }
                                                p {
                                                    {if forum_enforced {
                                                        t("Enabled for every topic in this forum. Change this in Forum Settings.")
                                                    } else {
                                                        t("When enabled, every image in this topic opens automatically without asking first.")
                                                    }}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if is_owner {
                        button {
                            r#type: "button",
                            class: if *mod_panel_open.read() {
                                "px-2.5 py-1 rounded border border-accent/60 bg-accent/15 text-xs text-accent font-medium"
                            } else {
                                "px-2.5 py-1 rounded border border-border bg-panel hover:bg-surface text-xs text-text"
                            },
                            onclick: move |_| {
                                let next = !*mod_panel_open.peek();
                                mod_panel_open.set(next);
                            },
                            {if *mod_panel_open.read() { t("Mod ▴") } else { t("Mod ▾") }}
                        }
                    }
                    if can_reply_here {
                        button {
                            r#type: "button",
                            class: "inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 py-1 bg-accent hover:bg-accent-hover text-white rounded text-xs font-medium transition-colors",
                            title: t("Reply"),
                            aria_label: t("Reply"),
                            onclick: move |_| compose_open.set(true),
                            Ld { icon: LdReply, size: 13 }
                            span { class: "hidden sm:inline", {t("Reply")} }
                        }
                    }
                }
            }

            // Collapsible Topic PoW control (for OP / moderator on auto-moderated topics)
            if can_manage_topic_pow && *topic_pow_panel_open.read() {
                div { class: "border border-border/70 rounded-xl bg-panel px-3 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs",
                    div { class: "min-w-0",
                        p { class: "font-medium text-text",
                            {t("Dynamic Reply PoW (Self-Moderated Topic)")}
                        }
                        p { class: "text-[11px] text-text-muted",
                            {tf("Raise or lower reply PoW at any time. Effective difficulty is max(forum floor {floor}b, topic setting {override}b) = {effective}b. Changes apply to new replies only.", &[("floor", &board_min_pow.to_string()), ("override", &topic_override_pow.to_string()), ("effective", &effective_post_pow.to_string())])}
                        }
                    }
                    div { class: "flex items-center gap-2 flex-wrap",
                        select {
                            class: "px-2 py-1 bg-surface border border-border rounded text-xs text-text",
                            value: "{topic_pow_draft}",
                            disabled: *topic_pow_busy.read(),
                            onchange: move |evt| {
                                if let Ok(bits) = evt.value().parse::<u8>() {
                                    topic_pow_draft.set(bits);
                                }
                            },
                            option {
                                value: "0",
                                selected: *topic_pow_draft.read() == 0,
                                {tf("Forum default ({bits}b)", &[("bits", &board_min_pow.to_string())])}
                            }
                            for preset in crate::util::pow_miner::POST_POW_PRESETS.iter().filter(|p| p.bits > 0) {
                                option {
                                    value: "{preset.bits}",
                                    selected: *topic_pow_draft.read() == preset.bits,
                                    "{preset.label} ({preset.estimate})"
                                }
                            }
                            option {
                                value: "24",
                                selected: *topic_pow_draft.read() == 24,
                                {t("Very High (24 bits · ~20–60s)")}
                            }
                        }
                        button {
                            r#type: "button",
                            disabled: *topic_pow_busy.read(),
                            class: "px-3 py-1 rounded bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-medium",
                            onclick: move |_| {
                                if *topic_pow_busy.peek() {
                                    return;
                                }
                                let bits = *topic_pow_draft.peek();
                                topic_pow_busy.set(true);
                                error.set(None);
                                spawn(async move {
                                    match topic_contract::set_topic_post_pow(
                                        owner,
                                        topic_id_value,
                                        bits,
                                    )
                                    .await
                                    {
                                        Ok(()) => {
                                            crate::components::app::toasts::show(
                                                tf("Topic reply PoW updated to {bits}b (effective {effective}b).", &[("bits", &bits.to_string()), ("effective", &bits.max(board_min_pow).to_string())]),
                                            );
                                            topic_pow_panel_open.set(false);
                                        }
                                        Err(msg) => {
                                            error.set(Some(msg.clone()));
                                            crate::components::app::toasts::show_error(msg);
                                        }
                                    }
                                    topic_pow_busy.set(false);
                                });
                            },
                            {if *topic_pow_busy.read() { t("Saving…") } else { t("Save") }}
                        }
                    }
                }
            }

            // Collapsible compact Moderation strip (owner/mod only; never pushes OP down by default)
            if is_owner && *mod_panel_open.read() {
                div { class: "border border-border/70 rounded-xl bg-panel px-3 py-2.5 flex flex-wrap items-center gap-2 text-xs",
                    {[
                        (if pinned { t("Unpin") } else { t("Pin") }, TopicFlagKind::Pinned, pinned),
                        (if closed { t("Reopen") } else { t("Close") }, TopicFlagKind::Closed, closed),
                        (if announced { t("Unannounce") } else { t("Announce") }, TopicFlagKind::Announced, announced),
                        (if hidden { t("Unhide") } else { t("Hide") }, TopicFlagKind::Hidden, hidden),
                        (t("Approve"), TopicFlagKind::Approved, false),
                    ]
                    .into_iter()
                    .map(|(label, kind, current)| {
                        let owner = owner_for_flags;
                        let topic = topic_for_flags;
                        rsx! {
                            button {
                                key: "{label}",
                                r#type: "button",
                                class: "px-2 py-1 rounded border border-border bg-surface hover:bg-surface-hover text-xs text-text",
                                onclick: move |_| {
                                    spawn(async move {
                                        if let Err(message) =
                                            topic_contract::set_flag(owner, topic, part, kind, !current)
                                                .await
                                        {
                                            error.set(Some(message));
                                        }
                                    });
                                },
                                "{label}"
                            }
                        }
                    })}
                    span { class: "hidden sm:inline text-border", "|" }
                    select {
                        class: "px-2 py-1 bg-surface border border-border rounded text-xs text-text",
                        value: "{(*move_target.read()).or(effective_section_id).map(|id| bs58::encode(id.as_bytes()).into_string()).unwrap_or_default()}",
                        onchange: move |event| {
                            let parsed = bs58::decode(event.value())
                                .into_vec()
                                .ok()
                                .and_then(|bytes| bytes.try_into().ok())
                                .map(MessageId::from_bytes);
                            move_target.set(parsed);
                        },
                        for entry in {
                            let mut secs: Vec<_> = board_data
                                .board_state
                                .sections
                                .sections
                                .iter()
                                .filter(|entry| !entry.section.deleted && !entry.section.is_group)
                                .collect();
                            secs.compact_sort_by_key(|entry| entry.section.display_order_key());
                            secs
                        } {
                            {
                                let id = entry.section.id;
                                let value = bs58::encode(id.as_bytes()).into_string();
                                let label = topic_contract::section_name(&board_data, &id)
                                    .unwrap_or_else(|| t("Section"));
                                rsx! { option { value: "{value}", "{label}" } }
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "px-2 py-1 rounded border border-border bg-surface hover:bg-surface-hover text-xs text-text",
                        onclick: move |_| {
                            let Some(section) = (*move_target.read()).or(effective_section_id)
                            else {
                                return;
                            };
                            let owner = board_data.owner_vk;
                            spawn(async move {
                                if let Err(message) = topic_contract::move_topic(
                                    owner,
                                    topic_id_value,
                                    part,
                                    section,
                                )
                                .await
                                {
                                    error.set(Some(message));
                                }
                            });
                        },
                        {t("Move")}
                    }
                    if board_data.board_state.topics.entries.len() > 1 {
                        select {
                            class: "px-2 py-1 bg-surface border border-border rounded text-xs text-text max-w-[240px]",
                            value: "{(*merge_target.read()).map(|id| bs58::encode(id.as_bytes()).into_string()).unwrap_or_default()}",
                            onchange: move |event| {
                                let parsed = if event.value().is_empty() {
                                    None
                                } else {
                                    bs58::decode(event.value())
                                        .into_vec()
                                        .ok()
                                        .and_then(|bytes| bytes.try_into().ok())
                                        .map(MessageId::from_bytes)
                                };
                                merge_target.set(parsed);
                            },
                            option { value: "", {t("Merge into…")} }
                            for entry in board_data.board_state.topics.entries.iter().filter(|entry| entry.entry.topic_id != topic_id_value) {
                                {
                                    let id = entry.entry.topic_id;
                                    let value = bs58::encode(id.as_bytes()).into_string();
                                    let label = topic_display_label(&board_data, id, 60);
                                    rsx! { option { value: "{value}", "{label}" } }
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "px-2 py-1 rounded border border-border bg-surface hover:bg-surface-hover text-xs text-text",
                            onclick: move |_| {
                                let Some(destination) = *merge_target.read() else {
                                    return;
                                };
                                let owner = board_data.owner_vk;
                                spawn(async move {
                                    if let Err(message) = topic_contract::merge_topic(
                                        owner,
                                        topic_id_value,
                                        part,
                                        destination,
                                    )
                                    .await
                                    {
                                        error.set(Some(message));
                                    }
                                });
                            },
                            {t("Merge")}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "px-2 py-1 rounded border border-border bg-surface hover:bg-surface-hover text-xs text-text",
                        onclick: move |_| {
                            let owner = board_data.owner_vk;
                            spawn(async move {
                                if let Err(message) = topic_contract::continue_topic(
                                    owner,
                                    topic_id_value,
                                    part,
                                )
                                .await
                                {
                                    error.set(Some(message));
                                }
                            });
                        },
                        {t("Continue")}
                    }
                    if can_purge_edit_history {
                        button {
                            r#type: "button",
                            class: "px-2 py-1 rounded border border-red-500/45 bg-error-bg hover:bg-red-500/20 text-xs text-danger-fg font-medium",
                            onclick: move |_| {
                                let owner = board_data.owner_vk;
                                crate::components::confirm_modal::ask_confirm(
                                    t("Purge edit history on this topic?"),
                                    t("Permanently remove all previous edit versions from this topic on Freenet. The \"edited\" indicator will remain visible."),
                                    t("Purge edit history"),
                                    move || {
                                        spawn(async move {
                                            match topic_contract::purge_topic_edit_history(
                                                owner,
                                                topic_id_value,
                                            )
                                            .await
                                            {
                                                Ok(()) => crate::components::app::toasts::show(t(
                                                    "Edit history purged on this topic.",
                                                )),
                                                Err(message) => error.set(Some(message)),
                                            }
                                        });
                                    },
                                );
                            },
                            {t("Purge edit history")}
                        }
                    }
                }
            }

            // Floating "Quote selection" pill when the user highlights text inside a post
            if can_participate {
                if let Some((sel_author, sel_text, sel_x, sel_y)) = selection_quote.read().clone() {
                    button {
                        r#type: "button",
                        class: "fixed z-[60] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-accent hover:bg-accent/90 text-white text-xs font-medium shadow-lg border border-white/15 transition-transform",
                        style: "left: {sel_x}px; top: {sel_y}px;",
                        onmousedown: move |evt| evt.prevent_default(),
                        onclick: move |_| {
                            insert_quote_into_reply(reply, &sel_author, &sel_text);
                            selection_quote.set(None);
                            clear_post_selection();
                        },
                        Ld { icon: LdQuote, size: 12 }
                        span { {t("Quote selection")} }
                    }
                }
            }

            // Unified classic forum thread container (SMF/Bitcointalk 2-col desktop, 1-col mobile)
            div {
                class: "border border-border/70 rounded-xl divide-y divide-border/60 bg-panel",
                onmouseup: move |_| {
                    if can_participate {
                        selection_quote.set(read_post_selection());
                    }
                },
                onkeyup: move |_| {
                    if can_participate {
                        selection_quote.set(read_post_selection());
                    }
                },
                // SMF-style table header strip
                div { class: "bg-thread-head rounded-t-xl px-3 sm:px-4 py-2 flex items-center justify-between gap-2 text-xs font-semibold",
                    div { class: "flex items-center gap-3 min-w-0",
                        span { class: "hidden md:inline-block md:w-40 lg:w-44 flex-shrink-0 opacity-80", {t("Author")} }
                        {
                            let (topic_icon_opt, clean_title) =
                                crate::components::category_card::split_topic_icon(&title);
                            rsx! {
                                h1 { class: "min-w-0 break-words leading-snug text-xs sm:text-sm font-semibold flex items-center gap-1.5",
                                    if let Some((icon_glyph, icon_label)) = topic_icon_opt {
                                        span {
                                            class: "inline-flex items-center justify-center text-sm flex-shrink-0",
                                            title: t(icon_label),
                                            "{icon_glyph}"
                                        }
                                    }
                                    span { class: "min-w-0 break-words", {tf("Topic: {title}", &[("title", clean_title)])} }
                                }
                            }
                        }
                    }
                    div { class: "flex items-center gap-2 flex-shrink-0",
                        // Compact inline network delivery confirmation pill inside the topic header
                        {
                            let delivery_cid = topic_contract::topic_instance_id(owner, topic_id_value, part);
                            let delivery = crate::components::app::outbox::delivery_status(delivery_cid);
                            match delivery {
                                Some(crate::components::app::outbox::DeliveryStatus::Sending { sent_at_ms }) => {
                                    let slow = now_ms.saturating_sub(sent_at_ms) >= 15_000;
                                    if slow {
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-amber-500/45 bg-amber-500/15 text-amber-500 hover:bg-amber-500/25 text-[10px] font-medium transition-colors",
                                                title: t("Pending network confirmation…"),
                                                onclick: move |_| {
                                                    crate::util::safe_spawn_local(async move {
                                                        crate::components::app::outbox::retry_contract_now(delivery_cid).await;
                                                    });
                                                },
                                                span { class: "h-2.5 w-2.5 flex-shrink-0 animate-spin rounded-full border border-current border-t-transparent" }
                                                span { {t("Retry")} }
                                            }
                                        }
                                    } else {
                                        rsx! {
                                            span {
                                                class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-border/70 bg-surface/70 text-text-muted text-[10px] font-normal",
                                                title: t("Sending to Freenet node…"),
                                                span { class: "h-2.5 w-2.5 flex-shrink-0 animate-spin rounded-full border border-current border-t-transparent" }
                                                span { class: "hidden sm:inline", {t("Sending…")} }
                                            }
                                        }
                                    }
                                }
                                Some(crate::components::app::outbox::DeliveryStatus::Confirmed { confirmed_at_ms })
                                    if now_ms.saturating_sub(confirmed_at_ms) <= 15_000 =>
                                {
                                    rsx! {
                                        span {
                                            class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 text-emerald-500 text-[10px] font-medium",
                                            title: t("Confirmed on Freenet"),
                                            "✓"
                                            span { class: "hidden sm:inline", {t("Confirmed")} }
                                        }
                                    }
                                }
                                Some(crate::components::app::outbox::DeliveryStatus::Failed { reason }) => {
                                    rsx! {
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-red-500/45 bg-red-500/15 text-red-400 hover:bg-red-500/25 text-[10px] font-medium transition-colors",
                                            title: "{reason}",
                                            onclick: move |_| {
                                                crate::util::safe_spawn_local(async move {
                                                    crate::components::app::outbox::retry_contract_now(delivery_cid).await;
                                                });
                                            },
                                            "⚠"
                                            span { {t("Retry")} }
                                        }
                                    }
                                }
                                _ => rsx! {},
                            }
                        }
                        if initial_unread_cutoff.read().is_some() {
                            button {
                                r#type: "button",
                                class: "px-2 py-0.5 rounded-full bg-accent text-white text-[10px] font-medium hover:bg-accent/85 transition-colors",
                                onclick: move |_| {
                                    let _ = scroll_to_element_id("topic-unread-divider");
                                },
                                {t("Jump to unread")}
                            }
                        }
                        span { class: "text-[11px] font-normal opacity-80 flex-shrink-0",
                            {tf("{count} post(s)", &[("count", &total_visible_posts.to_string())])}
                        }
                    }
                }

                // Topic Tags & Solved status bar
                if !topic_meta.tags.is_empty() || topic_meta.accepted_answer.is_some() || can_edit_meta {
                    div { class: "px-3 sm:px-4 py-2 bg-surface/35 flex items-center justify-between gap-2 flex-wrap text-xs",
                        div { class: "flex items-center gap-1.5 flex-wrap",
                            if topic_meta.accepted_answer.is_some() {
                                span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-500 border border-emerald-500/30 text-[11px] font-semibold",
                                    "✓ " {t("Solved")}
                                }
                            }
                            for tg in topic_meta.tags.iter() {
                                {
                                    let tg_key = crate::components::bookmarks_modal::follow_tag_key(tg);
                                    let tg_followed = crate::components::bookmarks_modal::is_followed(&tg_key);
                                    let tg_norm = tg.trim().trim_start_matches('#').to_lowercase();
                                    let tg_label = tg.clone();
                                    rsx! {
                                        button {
                                            key: "topic-meta-tag-{tg}",
                                            r#type: "button",
                                            class: if tg_followed {
                                                "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-accent/20 text-accent border border-accent/60 text-[11px] font-medium transition-colors"
                                            } else {
                                                "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-accent/10 text-accent border border-accent/25 hover:border-accent/60 text-[11px] transition-colors"
                                            },
                                            title: if tg_followed {
                                                tf("Unfollow #{tag}", &[("tag", &tg_label)])
                                            } else {
                                                tf("Follow #{tag}", &[("tag", &tg_label)])
                                            },
                                            onclick: move |_| {
                                                let added = crate::components::bookmarks_modal::toggle_follow(
                                                    crate::components::bookmarks_modal::SavedFollowV1 {
                                                        id: tg_key.clone(),
                                                        kind: crate::components::bookmarks_modal::FollowKindV1::Tag,
                                                        target: tg_norm.clone(),
                                                        board_id: None,
                                                        board_name: String::new(),
                                                        label: tg_label.clone(),
                                                        saved_at_ms: 0,
                                                        updated_at_ms: 0,
                                                    },
                                                );
                                                crate::components::app::toasts::show(if added {
                                                    tf("Following #{tag}.", &[("tag", &tg_label)])
                                                } else {
                                                    tf("Unfollowed #{tag}.", &[("tag", &tg_label)])
                                                });
                                            },
                                            if tg_followed { "★ " }
                                            "#{tg}"
                                        }
                                    }
                                }
                            }
                            if topic_meta.tags.is_empty() && can_edit_meta && !*editing_tags.read() {
                                span { class: "text-[11px] text-text-muted", {t("No tags yet")} }
                            }
                        }
                        if can_edit_meta {
                            if *editing_tags.read() {
                                div { class: "flex items-center gap-1.5 flex-wrap w-full sm:w-auto",
                                    input {
                                        class: "flex-1 sm:w-60 px-2.5 py-1 rounded-md bg-panel border border-border text-xs text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50",
                                        placeholder: t("Tags, comma-separated (max 5)"),
                                        value: "{tags_draft}",
                                        oninput: move |evt| tags_draft.set(evt.value()),
                                    }
                                    button {
                                        r#type: "button",
                                        disabled: *meta_busy.read(),
                                        class: "px-2.5 py-1 rounded-md bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-medium",
                                        onclick: {
                                            let cur_ans = topic_meta.accepted_answer;
                                            move |_| {
                                                if *meta_busy.peek() {
                                                    return;
                                                }
                                                let parsed = fora_topic_meta_core::parse_tags_input(&tags_draft.peek());
                                                meta_busy.set(true);
                                                spawn(async move {
                                                    match topic_meta_contract::update_topic_meta(
                                                        owner,
                                                        topic_id_value,
                                                        parsed,
                                                        cur_ans,
                                                    )
                                                    .await
                                                    {
                                                        Ok(()) => {
                                                            editing_tags.set(false);
                                                            crate::components::app::toasts::show(t("Topic tags updated."));
                                                        }
                                                        Err(err) => crate::components::app::toasts::show_error(err),
                                                    }
                                                    meta_busy.set(false);
                                                });
                                            }
                                        },
                                        {if *meta_busy.read() { t("Saving…") } else { t("Save") }}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-2 py-1 rounded-md border border-border bg-panel hover:bg-surface text-xs text-text-muted",
                                        onclick: move |_| editing_tags.set(false),
                                        {t("Cancel")}
                                    }
                                }
                            } else {
                                button {
                                    r#type: "button",
                                    class: "px-2 py-0.5 rounded-md border border-border bg-panel hover:bg-surface text-[11px] text-text-muted hover:text-text transition-colors",
                                    onclick: {
                                        let joined = topic_meta.tags.join(", ");
                                        move |_| {
                                            tags_draft.set(joined.clone());
                                            editing_tags.set(true);
                                        }
                                    },
                                    {t("Edit tags")}
                                }
                            }
                        }
                    }
                }

                // Post #1 (Topic OP)
                article {
                    class: "bg-panel flex flex-col md:flex-row",
                    "data-quote-author": "{author}",
                    // Mobile compact author strip
                    div { class: "flex md:hidden items-center justify-between gap-2 px-3 py-2 border-b border-border/50 bg-surface/30 text-xs",
                        div { class: "flex items-center gap-2 min-w-0",
                            button {
                                r#type: "button",
                                class: "cursor-pointer rounded-full flex-shrink-0 focus:outline-none focus:ring-2 focus:ring-accent/50",
                                title: t("View member profile"),
                                aria_label: t("View member profile"),
                                onclick: {
                                    let nav = navigator;
                                    let bid = board_id.clone();
                                    let mk = op_author_id.to_string();
                                    move |_| {
                                        nav.push(Route::Profile {
                                            board_id: bid.clone(),
                                            member_key: mk.clone(),
                                        });
                                    }
                                },
                                img {
                                    src: "{header_avatar}",
                                    alt: "",
                                    class: "w-7 h-7 rounded-full object-cover",
                                }
                            }
                            div { class: "flex flex-col min-w-0 gap-0.5",
                                div { class: "flex items-center gap-1.5 min-w-0",
                                    button {
                                        r#type: "button",
                                        class: "group cursor-pointer font-semibold text-accent text-left min-w-0 max-w-full truncate",
                                        onclick: {
                                            let nav = navigator;
                                            let bid = board_id.clone();
                                            let mk = op_author_id.to_string();
                                            move |_| {
                                                nav.push(Route::Profile {
                                                    board_id: bid.clone(),
                                                    member_key: mk.clone(),
                                                });
                                            }
                                        },
                                        title: if op_author_title.is_empty() { author.clone() } else { op_author_title.clone() },
                                        span {
                                            class: if op_nick_loading { "inline-flex items-center gap-1 font-mono opacity-80 min-w-0 max-w-full" } else { "inline-flex items-center gap-1 min-w-0 max-w-full" },
                                            span { class: "group-hover:underline underline-offset-2 truncate min-w-0", "{author}" }
                                            if op_nick_loading {
                                                span {
                                                    class: "inline-block w-2.5 h-2.5 rounded-full border border-current border-t-transparent animate-spin opacity-75 flex-shrink-0",
                                                    aria_hidden: "true",
                                                }
                                            }
                                        }
                                    }
                                    span { class: "text-[10px] px-1.5 py-0.5 rounded bg-accent/15 text-accent font-medium flex-shrink-0", {t("OP")} }
                                }
                                AuthorRoleBadges { role: op_role.clone(), compact: true }
                                {
                                    let (op_topics, op_replies) =
                                        crate::components::app::profile_contract::stats_for(owner, op_author_id);
                                    let op_inconsistent =
                                        crate::components::app::profile_contract::stats_inconsistency_for(&board_data, op_author_id)
                                            .is_some();
                                    rsx! {
                                        AuthorStatsLine {
                                            topics: op_topics,
                                            replies: op_replies,
                                            inconsistent: op_inconsistent,
                                            compact: true,
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "flex items-center gap-1.5 text-[11px] text-text-muted flex-shrink-0",
                            if header.header.created_at > 0 {
                                span {
                                    title: "{format_full_time(header.header.created_at)}",
                                    "{format_time(header.header.created_at)}"
                                }
                            }
                            if topic_edited {
                                span { class: "italic", "· " {t("edited")} }
                            }
                            span { class: "font-mono", "#1" }
                        }
                    }

                    // Desktop left author sidebar (~176px)
                    aside { class: "hidden md:flex md:flex-col md:w-44 lg:w-48 flex-shrink-0 border-r border-border/70 bg-surface/25 px-3.5 py-3 gap-1.5 min-w-0 overflow-hidden",
                        div { class: "flex items-center gap-1.5 flex-wrap min-w-0",
                            button {
                                r#type: "button",
                                class: "group cursor-pointer text-sm font-semibold text-accent text-left min-w-0 max-w-full [overflow-wrap:anywhere]",
                                onclick: {
                                    let nav = navigator;
                                    let bid = board_id.clone();
                                    let mk = op_author_id.to_string();
                                    move |_| {
                                        nav.push(Route::Profile {
                                            board_id: bid.clone(),
                                            member_key: mk.clone(),
                                        });
                                    }
                                },
                                title: if op_author_title.is_empty() { author.clone() } else { op_author_title.clone() },
                                span {
                                    class: if op_nick_loading { "inline font-mono opacity-80 [overflow-wrap:anywhere]" } else { "inline [overflow-wrap:anywhere]" },
                                    span { class: "group-hover:underline underline-offset-2 [overflow-wrap:anywhere]", "{author}" }
                                    if op_nick_loading {
                                        span {
                                            class: "inline-block ml-1 align-middle w-2.5 h-2.5 rounded-full border border-current border-t-transparent animate-spin opacity-75",
                                            aria_hidden: "true",
                                        }
                                    }
                                }
                            }
                            span { class: "text-[10px] px-1.5 py-0.5 rounded bg-accent/15 text-accent font-medium flex-shrink-0", {t("OP")} }
                        }
                        AuthorRoleBadges { role: op_role.clone(), compact: false }
                        button {
                            r#type: "button",
                            class: "cursor-pointer rounded-full my-1 w-fit focus:outline-none focus:ring-2 focus:ring-accent/50",
                            title: t("View member profile"),
                            aria_label: t("View member profile"),
                            onclick: {
                                let nav = navigator;
                                let bid = board_id.clone();
                                let mk = op_author_id.to_string();
                                move |_| {
                                    nav.push(Route::Profile {
                                        board_id: bid.clone(),
                                        member_key: mk.clone(),
                                    });
                                }
                            },
                            img {
                                src: "{header_avatar}",
                                alt: "",
                                class: "w-12 h-12 rounded-full object-cover",
                            }
                        }
                        {
                            let (op_topics, op_replies) =
                                crate::components::app::profile_contract::stats_for(owner, op_author_id);
                            let op_inconsistent =
                                crate::components::app::profile_contract::stats_inconsistency_for(&board_data, op_author_id)
                                    .is_some();
                            rsx! {
                                AuthorStatsLine {
                                    topics: op_topics,
                                    replies: op_replies,
                                    inconsistent: op_inconsistent,
                                    compact: false,
                                }
                            }
                        }
                        if header.header.author != self_id {
                            {
                                let fa_bid = board_id.clone();
                                let fa_mid = header.header.author.to_string();
                                let fa_id = crate::components::bookmarks_modal::follow_author_key(&fa_bid, &fa_mid);
                                let fa_followed = crate::components::bookmarks_modal::is_followed(&fa_id);
                                let fa_board_name = board_data.display_name();
                                let fa_name = author.clone();
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: if fa_followed {
                                            "mt-1 inline-flex items-center justify-center gap-1 px-2 py-0.5 w-fit max-w-full rounded-full border border-accent/60 bg-accent/15 text-accent text-[11px] font-medium transition-colors cursor-pointer"
                                        } else {
                                            "mt-1 inline-flex items-center justify-center gap-1 px-2 py-0.5 w-fit max-w-full rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text text-[11px] transition-colors cursor-pointer"
                                        },
                                        title: if fa_followed {
                                            tf("Unfollow {author}", &[("author", &fa_name)])
                                        } else {
                                            tf("Follow {author}", &[("author", &fa_name)])
                                        },
                                        aria_label: if fa_followed {
                                            tf("Unfollow {author}", &[("author", &fa_name)])
                                        } else {
                                            tf("Follow {author}", &[("author", &fa_name)])
                                        },
                                        onclick: move |_| {
                                            let added = crate::components::bookmarks_modal::toggle_follow(
                                                crate::components::bookmarks_modal::SavedFollowV1 {
                                                    id: fa_id.clone(),
                                                    kind: crate::components::bookmarks_modal::FollowKindV1::Author,
                                                    target: fa_mid.clone(),
                                                    board_id: Some(fa_bid.clone()),
                                                    board_name: fa_board_name.clone(),
                                                    label: fa_name.clone(),
                                                    saved_at_ms: 0,
                                                    updated_at_ms: 0,
                                                },
                                            );
                                            crate::components::app::toasts::show(if added {
                                                tf("Following {author}.", &[("author", &fa_name)])
                                            } else {
                                                tf("Unfollowed {author}.", &[("author", &fa_name)])
                                            });
                                        },
                                        Ld { icon: dioxus_free_icons::icons::ld_icons::LdUserPlus, size: 12 }
                                        span { class: "truncate",
                                            {if fa_followed { t("Following author") } else { t("Follow author") }}
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Right message column (full remaining width)
                    div { class: "flex-1 min-w-0 flex flex-col",
                        // Desktop compact header row (timestamp, inline actions, #1)
                        div { class: "hidden md:flex items-center justify-between gap-2 px-4 py-1.5 border-b border-border/50 text-xs",
                            div { class: "flex items-center gap-1.5 text-[11px] text-text-muted min-w-0",
                                if header.header.created_at > 0 {
                                    span {
                                        title: "{format_full_time(header.header.created_at)}",
                                        "{format_full_time(header.header.created_at)}"
                                    }
                                }
                                if topic_edited {
                                    span { class: "italic", "· " {t("edited")} }
                                }
                                for end in op_overlay.endorsements.iter() {
                                    {
                                        let lbl = if end.is_team {
                                            tf("Recommended by team {name}", &[("name", &end.overlay_name)])
                                        } else {
                                            tf("Recommended by {name}", &[("name", &end.overlay_name)])
                                        };
                                        rsx! {
                                            span {
                                                key: "op-end-{end.founder_id_b58}",
                                                class: "px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-amber-500 text-[10px] font-semibold",
                                                title: end.label.clone().unwrap_or_default(),
                                                "★ {lbl}"
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "flex items-center gap-1.5 flex-shrink-0",
                                {
                                    let ft_bid = board_id.clone();
                                    let ft_tid = bs58::encode(topic_id_value.as_bytes()).into_string();
                                    let ft_id = crate::components::bookmarks_modal::follow_topic_key(&ft_bid, &ft_tid);
                                    let ft_followed = crate::components::bookmarks_modal::is_followed(&ft_id);
                                    let ft_board_name = board_data.display_name();
                                    let ft_title = title.clone();
                                    let bm_bid = board_id.clone();
                                    let bm_tid = ft_tid.clone();
                                    let bm_id = crate::components::bookmarks_modal::bookmark_key(&bm_bid, &bm_tid, None);
                                    let saved = crate::components::bookmarks_modal::is_bookmarked(&bm_id);
                                    let bm_board_name = ft_board_name.clone();
                                    let bm_title = title.clone();
                                    let bm_excerpt: String = body.chars().take(160).collect();
                                    rsx! {
                                        button {
                                            r#type: "button",
                                            class: if ft_followed {
                                                "inline-flex items-center gap-1 px-2 py-0.5 text-xs rounded border border-accent/60 bg-accent/15 text-accent font-medium transition-colors cursor-pointer"
                                            } else {
                                                "inline-flex items-center gap-1 px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text-muted hover:text-text transition-colors cursor-pointer"
                                            },
                                            title: if ft_followed { t("Unfollow topic") } else { t("Follow topic") },
                                            aria_label: if ft_followed { t("Unfollow topic") } else { t("Follow topic") },
                                            onclick: move |_| {
                                                let added = crate::components::bookmarks_modal::toggle_follow(
                                                    crate::components::bookmarks_modal::SavedFollowV1 {
                                                        id: ft_id.clone(),
                                                        kind: crate::components::bookmarks_modal::FollowKindV1::Topic,
                                                        target: ft_tid.clone(),
                                                        board_id: Some(ft_bid.clone()),
                                                        board_name: ft_board_name.clone(),
                                                        label: ft_title.clone(),
                                                        saved_at_ms: 0,
                                                        updated_at_ms: 0,
                                                    },
                                                );
                                                crate::components::app::toasts::show(if added {
                                                    t("Following this topic.")
                                                } else {
                                                    t("Unfollowed this topic.")
                                                });
                                            },
                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdBell, size: 12 }
                                            span { {if ft_followed { t("Following") } else { t("Follow") }} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: if saved {
                                                "inline-flex items-center justify-center px-1.5 py-1 text-xs rounded border border-accent/60 bg-accent/15 text-accent transition-colors cursor-pointer"
                                            } else {
                                                "inline-flex items-center justify-center px-1.5 py-1 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text-muted hover:text-text transition-colors cursor-pointer"
                                            },
                                            title: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                            aria_label: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                            onclick: move |_| {
                                                let added = crate::components::bookmarks_modal::toggle_bookmark(
                                                    crate::components::bookmarks_modal::SavedBookmarkV1 {
                                                        id: bm_id.clone(),
                                                        board_id: bm_bid.clone(),
                                                        board_name: bm_board_name.clone(),
                                                        topic_id: bm_tid.clone(),
                                                        post_id: None,
                                                        title: bm_title.clone(),
                                                        excerpt: bm_excerpt.clone(),
                                                        note: String::new(),
                                                        saved_at_ms: fora_core::board_state::rate_limit::system_time_ms(
                                                            crate::util::get_current_system_time(),
                                                        ),
                                                        updated_at_ms: 0,
                                                    },
                                                );
                                                crate::components::app::toasts::show(if added {
                                                    t("Saved to Bookmarks.")
                                                } else {
                                                    t("Removed from Bookmarks.")
                                                });
                                            },
                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdBookmark, size: 12 }
                                        }
                                    }
                                }
                                if can_report {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center justify-center px-1.5 py-1 text-xs rounded border border-border bg-surface text-text-muted hover:text-icon-danger hover:border-red-500/40 transition-colors cursor-pointer",
                                        title: t("Report topic"),
                                        aria_label: t("Report topic"),
                                        onclick: move |_| {
                                            let owner = board_data.owner_vk;
                                            crate::components::confirm_modal::ask_confirm_with_input(
                                                t("Report topic"),
                                                t("Why are you reporting this topic?"),
                                                t("Report"),
                                                t("Reason"),
                                                t("Why are you reporting this topic?"),
                                                move |reason| {
                                                    let reason = reason.trim().to_string();
                                                    if reason.is_empty() {
                                                        crate::components::app::toasts::show_error(
                                                            t("Please enter a reason for the report."),
                                                        );
                                                        return;
                                                    }
                                                    spawn(async move {
                                                        match topic_contract::report_post(
                                                            owner,
                                                            topic_id_value,
                                                            None,
                                                            ReportReason::Other,
                                                            reason,
                                                        )
                                                        .await
                                                        {
                                                            Ok(()) => {
                                                                crate::components::app::toasts::show(
                                                                    t("Report submitted."),
                                                                );
                                                            }
                                                            Err(e) => {
                                                                crate::components::app::toasts::show_error(
                                                                    tf("Could not submit report: {err}", &[("err", &e)]),
                                                                );
                                                            }
                                                        }
                                                    });
                                                },
                                            );
                                        },
                                        Ld { icon: LdFlag, size: 12 }
                                    }
                                }
                                if can_open_mod_actions {
                                    button {
                                        r#type: "button",
                                        class: "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text",
                                        onclick: {
                                            let target = crate::components::mod_overlay_modal::PostRedactionTarget {
                                                owner,
                                                topic_id: topic_id_value,
                                                message_id: header.header.id(),
                                                author_id: Some(header.header.author),
                                                author_name: author.clone(),
                                                scope_chain: scope_chain.clone(),
                                                post_body: body.clone(),
                                                is_topic_op: true,
                                            };
                                            move |_| crate::components::mod_overlay_modal::open_post_redaction_modal(target.clone())
                                        },
                                        {t("Moderate / Redact")}
                                    }
                                }
                                if can_reply_here {
                                    button {
                                        r#type: "button",
                                        class: if header_is_quoted {
                                            "px-2 py-0.5 text-xs rounded border border-accent bg-accent/15 text-accent"
                                        } else {
                                            "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text"
                                        },
                                        title: t("Quote topic"),
                                        onclick: {
                                            let q_author = author.clone();
                                            let q_body = if body.trim().is_empty() { title.clone() } else { body.clone() };
                                            move |_| {
                                                insert_quote_into_reply(reply, &q_author, &q_body);
                                            }
                                        },
                                        {t("Quote")}
                                    }
                                }
                                if can_edit_topic {
                                    button {
                                        r#type: "button",
                                        class: "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text",
                                        onclick: {
                                            let orig_title = title.clone();
                                            let orig_body = body.clone();
                                            let orig_imgs = header_images.clone();
                                            move |_| {
                                                edit_title.set(orig_title.clone());
                                                edit_body.set(orig_body.clone());
                                                edit_topic_orig_images.set(orig_imgs.clone());
                                                edit_topic_attachments.set(attachments_from_images(&orig_imgs));
                                                edit_topic_retire_blobs.set(false);
                                                editing_topic.set(true);
                                            }
                                        },
                                        {t("Edit")}
                                    }
                                    if !deleted {
                                        button {
                                            r#type: "button",
                                            class: "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-red-500/15 text-red-400",
                                            onclick: {
                                                let header_id = header.header.id();
                                                let delete_nav = split_navigator;
                                                let delete_board = board_id.clone();
                                                move |_| {
                                                    let delete_nav = delete_nav;
                                                    let delete_board = delete_board.clone();
                                                    crate::components::confirm_modal::ask_confirm(
                                                        t("Delete topic?"),
                                                        t("Delete this topic? It will be moved to the forum trash and removed from the topic list."),
                                                        t("Delete topic"),
                                                        move || {
                                                            spawn(async move {
                                                                match topic_contract::delete_post(
                                                                    owner,
                                                                    topic_id_value,
                                                                    0,
                                                                    header_id,
                                                                )
                                                                .await
                                                                {
                                                                    Ok(()) => {
                                                                        delete_nav.push(Route::Posts {
                                                                            board_id: delete_board,
                                                                        });
                                                                    }
                                                                    Err(message) => {
                                                                        if let Ok(mut err) = error.try_write() {
                                                                            *err = Some(message.clone());
                                                                        }
                                                                        crate::components::app::toasts::show_error(message);
                                                                    }
                                                                }
                                                            });
                                                        },
                                                    );
                                                }
                                            },
                                            {t("Delete")}
                                        }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "px-1.5 py-0.5 text-xs rounded text-text-muted hover:text-text hover:bg-surface font-mono",
                                    title: t("Copy topic link"),
                                    onclick: {
                                        let bid = board_id.clone();
                                        let tid = topic_key.clone();
                                        move |_| {
                                            let url = crate::util::freenet_open_url(&format!(
                                                "/forum/{bid}/topic/{tid}"
                                            ));
                                            crate::util::copy_to_clipboard(&url);
                                            crate::components::app::toasts::show(t("Link copied"));
                                        }
                                    },
                                    "#1"
                                }
                            }
                        }

                        // Message body
                        div { class: "px-3 py-3 sm:px-4 sm:py-3.5 flex-1 min-w-0",
                            if let Some((ref dest_label, ref dest_href)) = merged_into_target {
                                a {
                                    href: "{dest_href}",
                                    class: "inline-block mb-2 text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-amber-500/12 text-icon-warn hover:underline",
                                    {tf("Merged into {dest}", &[("dest", dest_label)])}
                                }
                            }
                            if part > 0 {
                                div { class: "mb-2 flex items-center gap-2 flex-wrap text-xs text-text-muted",
                                    span { {tf("Part {part}. Earlier posts are in previous parts.", &[("part", &(part + 1).to_string())])} }
                                    {
                                        let next_earlier = (0..part)
                                            .rev()
                                            .find(|candidate| !earlier_parts.read().contains(candidate));
                                        if let Some(previous) = next_earlier {
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "text-xs text-accent hover:underline font-medium",
                                                    onclick: move |_| {
                                                        let owner = board_data.owner_vk;
                                                        spawn(async move {
                                                            match topic_contract::load_topic(owner, topic_id_value, previous).await {
                                                                Ok(_) => {
                                                                    earlier_parts.with_mut(|parts| {
                                                                        if !parts.contains(&previous) {
                                                                            parts.push(previous);
                                                                            parts.compact_sort();
                                                                        }
                                                                    });
                                                                }
                                                                Err(message) => error.set(Some(message)),
                                                            }
                                                        });
                                                    },
                                                    {t("Load earlier posts")}
                                                }
                                            }
                                        } else {
                                            rsx! {}
                                        }
                                    }
                                }
                            }
                            if !body_html.is_empty() || !header_images.is_empty() {
                                RichMessageBody {
                                    html: body_html,
                                    images: header_images.clone(),
                                    auto_load,
                                }
                            }
                            if !op_overlay.official_redactions.is_empty() {
                                div { class: "mt-2 flex items-center gap-2 flex-wrap text-[11px] text-amber-500",
                                    span {
                                        "✂️ "
                                        {tf(
                                            "Partially redacted by {actor}",
                                            &[("actor", &op_overlay.official_redactions[0].actor_name)],
                                        )}
                                    }
                                    if can_moderate {
                                        button {
                                            r#type: "button",
                                            class: "underline hover:text-text",
                                            onclick: {
                                                let hid = header.header.id();
                                                move |_| {
                                                    staff_reveal_redacted.with_mut(|s| {
                                                        if !s.insert(hid) {
                                                            s.remove(&hid);
                                                        }
                                                    });
                                                }
                                            },
                                            if op_staff_revealed { {t("Staff: Hide original")} } else { {t("Staff: View original")} }
                                        }
                                    }
                                }
                            }
                            for (n_idx, note) in op_overlay.notes.iter().enumerate() {
                                {
                                    let attribution = if note.is_official {
                                        tf("Official mod note by {actor}", &[("actor", &note.actor_name)])
                                    } else if note.is_team {
                                        tf(
                                            "Mod note by team {overlay} ({actor})",
                                            &[
                                                ("overlay", note.overlay_name.as_deref().unwrap_or("")),
                                                ("actor", &note.actor_name),
                                            ],
                                        )
                                    } else {
                                        tf("Mod note by {actor}", &[("actor", &note.actor_name)])
                                    };
                                    rsx! {
                                        div {
                                            key: "op-mod-note-{n_idx}",
                                            class: if note.is_official {
                                                "mt-2.5 rounded-lg border border-amber-500/35 bg-amber-500/8 px-3 py-2 text-xs"
                                            } else {
                                                "mt-2.5 rounded-lg border border-border bg-surface/60 px-3 py-2 text-xs"
                                            },
                                            p { class: "font-semibold text-[11px] text-amber-500", "{attribution}" }
                                            p { class: "text-text mt-0.5 whitespace-pre-wrap break-words", "{note.note}" }
                                        }
                                    }
                                }
                            }
                            if !op_file_attachments.is_empty() {
                                crate::components::file_attachments::FileAttachmentCards {
                                    owner,
                                    attachments: op_file_attachments.clone(),
                                }
                            }
                            if !op_attestations.is_empty() {
                                div { class: "mt-2 flex flex-col gap-1.5",
                                    for (a_idx, att) in op_attestations.iter().enumerate() {
                                        div { key: "op-att-{a_idx}",
                                            crate::components::file_attachments::AttestationCard {
                                                payload: att.clone(),
                                            }
                                        }
                                    }
                                }
                            }
                            if can_see_edit_history && header_versions.len() > 1 {
                                details { class: "mt-3 text-xs text-text-muted",
                                    summary { class: "cursor-pointer hover:text-text select-none",
                                        {tf("View {count} versions", &[("count", &header_versions.len().to_string())])}
                                    }
                                    div { class: "mt-2 space-y-2 border-l-2 border-border pl-3",
                                        for (v_idx, (ts, v_title, v_body)) in header_versions.iter().enumerate() {
                                            div { key: "topic-ver-{v_idx}", class: "bg-surface border border-border rounded-lg p-2",
                                                div { class: "text-[11px] text-text-muted",
                                                    "v{v_idx + 1} · {format_full_time(*ts)}"
                                                }
                                                div { class: "font-medium text-text mt-0.5", "{v_title}" }
                                                if !v_body.trim().is_empty() {
                                                    p { class: "text-text whitespace-pre-wrap mt-0.5", "{v_body}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if deleted {
                                p { class: "mt-3 text-sm text-red-400", {t("This topic was deleted.")} }
                            }
                            if can_edit_topic && *editing_topic.read() {
                                div { class: "mt-4 flex flex-col gap-2",
                                    input {
                                        class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text",
                                        placeholder: t("Topic title"),
                                        value: "{edit_title}",
                                        oninput: move |event| edit_title.set(event.value()),
                                    }
                                    textarea {
                                        class: "w-full min-h-32 px-3 py-2 bg-surface border border-border rounded-lg text-text resize-y",
                                        placeholder: t("Topic body"),
                                        value: "{edit_body}",
                                        oninput: move |event| edit_body.set(event.value()),
                                    }
                                    EditImagesSection {
                                        input_id: EDIT_TOPIC_IMAGE_INPUT_ID.to_string(),
                                        owner,
                                        section_id: effective_section_id,
                                        images_allowed,
                                        attachments: edit_topic_attachments,
                                        next_id: edit_topic_next_id,
                                        image_mode: edit_topic_image_mode,
                                        body_text: edit_body,
                                        original_images: edit_topic_orig_images.read().clone(),
                                        retire_blobs: edit_topic_retire_blobs,
                                    }
                                    div { class: "flex justify-end gap-2",
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 rounded-lg border border-border text-sm text-text",
                                            onclick: move |_| editing_topic.set(false),
                                            {t("Cancel")}
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 rounded-lg bg-accent text-white text-sm disabled:opacity-50",
                                            disabled: *busy.read()
                                                || edit_topic_attachments.read().iter().any(|a| matches!(a.state, ComposerAttachmentState::Uploading)),
                                            onclick: move |_| {
                                                if *busy.peek() {
                                                    return;
                                                }
                                                let title = edit_title.read().clone();
                                                let body = edit_body.read().clone();
                                                let orig_imgs = edit_topic_orig_images.peek().clone();
                                                let cur_imgs = ready_images_from_attachments(&edit_topic_attachments.peek());
                                                let images_arg = if cur_imgs != orig_imgs {
                                                    Some(cur_imgs.clone())
                                                } else {
                                                    None
                                                };
                                                let should_retire = *edit_topic_retire_blobs.peek();
                                                let to_retire = if should_retire {
                                                    retirable_removed_images(&orig_imgs, &cur_imgs)
                                                } else {
                                                    Vec::new()
                                                };
                                                let owner = owner;
                                                busy.set(true);
                                                error.set(None);
                                                spawn(async move {
                                                    match topic_contract::edit_topic(
                                                        owner,
                                                        topic_id_value,
                                                        part,
                                                        title,
                                                        body,
                                                        images_arg,
                                                    )
                                                    .await
                                                    {
                                                        Ok(()) => {
                                                            editing_topic.set(false);
                                                            if !to_retire.is_empty() {
                                                                retire_removed_image_blobs(to_retire).await;
                                                            }
                                                        }
                                                        Err(message) => error.set(Some(message)),
                                                    }
                                                    busy.set(false);
                                                });
                                            },
                                            {if *busy.read() { t("Saving…") } else { t("Save topic") }}
                                        }
                                    }
                                }
                            }
                        }

                        // Compact post footer (Desktop: reactions only; Mobile: reactions + compact actions)
                        {
                            let op_has_visible_reactions = head_reactions_enabled
                                && ((can_participate && !head_is_sealed && header.header.author != self_id)
                                    || head_reactions.values().any(|m| !m.is_empty()));
                            let op_footer_class = if op_has_visible_reactions {
                                "px-3 sm:px-4 pb-2.5 pt-1 flex items-center gap-1.5 flex-wrap"
                            } else {
                                "px-3 sm:px-4 pb-2.5 pt-1 flex md:hidden items-center gap-1.5 flex-wrap"
                            };
                            rsx! {
                        div { class: "{op_footer_class}",
                            ReactionBar {
                                reactions: head_reactions,
                                member_names: head_reactor_names,
                                reactions_enabled: head_reactions_enabled,
                                can_react: can_participate && !head_is_sealed,
                                is_own_post: header.header.author == self_id,
                                owner: board_data.owner_vk,
                                topic_id: topic_id_value,
                                part: 0,
                                target: header.header.id(),
                                self_id,
                            }
                            {
                                let bm_bid = board_id.clone();
                                let bm_tid = bs58::encode(topic_id_value.as_bytes()).into_string();
                                let bm_id = crate::components::bookmarks_modal::bookmark_key(&bm_bid, &bm_tid, None);
                                let saved = crate::components::bookmarks_modal::is_bookmarked(&bm_id);
                                let bm_board_name = board_data
                                    .board_state
                                    .configuration
                                    .configuration
                                    .display
                                    .name
                                    .as_public_bytes()
                                    .map(|b| String::from_utf8_lossy(b).trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| t("Forum"));
                                let bm_title = title.clone();
                                let bm_excerpt: String = body.chars().take(160).collect();
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: if saved {
                                            "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-accent transition-colors"
                                        } else {
                                            "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text transition-colors"
                                        },
                                        title: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                        aria_label: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                        onclick: move |_| {
                                            let added = crate::components::bookmarks_modal::toggle_bookmark(
                                                crate::components::bookmarks_modal::SavedBookmarkV1 {
                                                    id: bm_id.clone(),
                                                    board_id: bm_bid.clone(),
                                                    board_name: bm_board_name.clone(),
                                                    topic_id: bm_tid.clone(),
                                                    post_id: None,
                                                    title: bm_title.clone(),
                                                    excerpt: bm_excerpt.clone(),
                                                    note: String::new(),
                                                    saved_at_ms: fora_core::board_state::rate_limit::system_time_ms(
                                                        crate::util::get_current_system_time(),
                                                    ),
                                                    updated_at_ms: 0,
                                                },
                                            );
                                            crate::components::app::toasts::show(if added {
                                                t("Saved to Bookmarks.")
                                            } else {
                                                t("Removed from Bookmarks.")
                                            });
                                        },
                                        Ld { icon: dioxus_free_icons::icons::ld_icons::LdBookmark, size: 12 }
                                    }
                                }
                            }
                            {
                                let ft_bid = board_id.clone();
                                let ft_tid = bs58::encode(topic_id_value.as_bytes()).into_string();
                                let ft_id = crate::components::bookmarks_modal::follow_topic_key(&ft_bid, &ft_tid);
                                let ft_followed = crate::components::bookmarks_modal::is_followed(&ft_id);
                                let ft_board_name = board_data.display_name();
                                let ft_title = title.clone();
                                let fa_bid = board_id.clone();
                                let fa_mid = header.header.author.to_string();
                                let fa_id = crate::components::bookmarks_modal::follow_author_key(&fa_bid, &fa_mid);
                                let fa_followed = crate::components::bookmarks_modal::is_followed(&fa_id);
                                let fa_board_name = ft_board_name.clone();
                                let fa_name = author.clone();
                                let show_follow_author = header.header.author != self_id;
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: if ft_followed {
                                            "md:hidden inline-flex items-center justify-center gap-1 h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-accent text-[11px] font-medium transition-colors"
                                        } else {
                                            "md:hidden inline-flex items-center justify-center gap-1 h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text text-[11px] transition-colors"
                                        },
                                        title: if ft_followed { t("Unfollow topic") } else { t("Follow topic") },
                                        aria_label: if ft_followed { t("Unfollow topic") } else { t("Follow topic") },
                                        onclick: move |_| {
                                            let added = crate::components::bookmarks_modal::toggle_follow(
                                                crate::components::bookmarks_modal::SavedFollowV1 {
                                                    id: ft_id.clone(),
                                                    kind: crate::components::bookmarks_modal::FollowKindV1::Topic,
                                                    target: ft_tid.clone(),
                                                    board_id: Some(ft_bid.clone()),
                                                    board_name: ft_board_name.clone(),
                                                    label: ft_title.clone(),
                                                    saved_at_ms: 0,
                                                    updated_at_ms: 0,
                                                },
                                            );
                                            crate::components::app::toasts::show(if added {
                                                t("Following this topic.")
                                            } else {
                                                t("Unfollowed this topic.")
                                            });
                                        },
                                        Ld { icon: dioxus_free_icons::icons::ld_icons::LdBell, size: 12 }
                                        span { class: "hidden sm:inline",
                                            {if ft_followed { t("Following") } else { t("Follow") }}
                                        }
                                    }
                                    if show_follow_author {
                                        button {
                                            r#type: "button",
                                            class: if fa_followed {
                                                "md:hidden inline-flex items-center justify-center gap-1 h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-accent text-[11px] font-medium transition-colors"
                                            } else {
                                                "md:hidden inline-flex items-center justify-center gap-1 h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text text-[11px] transition-colors"
                                            },
                                            title: if fa_followed {
                                                tf("Unfollow {author}", &[("author", &fa_name)])
                                            } else {
                                                tf("Follow {author}", &[("author", &fa_name)])
                                            },
                                            aria_label: if fa_followed {
                                                tf("Unfollow {author}", &[("author", &fa_name)])
                                            } else {
                                                tf("Follow {author}", &[("author", &fa_name)])
                                            },
                                            onclick: move |_| {
                                                let added = crate::components::bookmarks_modal::toggle_follow(
                                                    crate::components::bookmarks_modal::SavedFollowV1 {
                                                        id: fa_id.clone(),
                                                        kind: crate::components::bookmarks_modal::FollowKindV1::Author,
                                                        target: fa_mid.clone(),
                                                        board_id: Some(fa_bid.clone()),
                                                        board_name: fa_board_name.clone(),
                                                        label: fa_name.clone(),
                                                        saved_at_ms: 0,
                                                        updated_at_ms: 0,
                                                    },
                                                );
                                                crate::components::app::toasts::show(if added {
                                                    tf("Following {author}.", &[("author", &fa_name)])
                                                } else {
                                                    tf("Unfollowed {author}.", &[("author", &fa_name)])
                                                });
                                            },
                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdUserPlus, size: 12 }
                                        }
                                    }
                                }
                            }
                            if can_reply_here {
                                button {
                                    r#type: "button",
                                    class: if header_is_quoted {
                                        "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-accent transition-colors"
                                    } else {
                                        "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text transition-colors"
                                    },
                                    title: t("Quote"),
                                    aria_label: t("Quote"),
                                    onclick: {
                                        let q_author = author.clone();
                                        let q_body = if body.trim().is_empty() { title.clone() } else { body.clone() };
                                        move |_| {
                                            insert_quote_into_reply(reply, &q_author, &q_body);
                                        }
                                    },
                                    Ld { icon: LdQuote, size: 12 }
                                }
                            }
                            if can_report {
                                button {
                                    r#type: "button",
                                    class: "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:text-icon-danger hover:border-red-500/40 transition-colors",
                                    title: t("Report topic"),
                                    aria_label: t("Report topic"),
                                    onclick: move |_| {
                                        let owner = board_data.owner_vk;
                                        crate::components::confirm_modal::ask_confirm_with_input(
                                            t("Report topic"),
                                            t("Why are you reporting this topic?"),
                                            t("Report"),
                                            t("Reason"),
                                            t("Why are you reporting this topic?"),
                                            move |reason| {
                                                let reason = reason.trim().to_string();
                                                if reason.is_empty() {
                                                    crate::components::app::toasts::show_error(
                                                        t("Please enter a reason for the report."),
                                                    );
                                                    return;
                                                }
                                                spawn(async move {
                                                    match topic_contract::report_post(
                                                        owner,
                                                        topic_id_value,
                                                        None,
                                                        ReportReason::Other,
                                                        reason,
                                                    )
                                                    .await
                                                    {
                                                        Ok(()) => {
                                                            crate::components::app::toasts::show(
                                                                t("Report submitted."),
                                                            );
                                                        }
                                                        Err(e) => {
                                                            crate::components::app::toasts::show_error(
                                                                tf("Could not submit report: {err}", &[("err", &e)]),
                                                            );
                                                        }
                                                    }
                                                });
                                            },
                                        );
                                    },
                                    Ld { icon: LdFlag, size: 12 }
                                }
                            }
                            if can_edit_topic {
                                div { class: "md:hidden flex items-center gap-1.5 text-xs ml-auto",
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-accent hover:border-accent/50 transition-colors",
                                        title: t("Edit"),
                                        aria_label: t("Edit"),
                                        onclick: {
                                            let orig_title = title.clone();
                                            let orig_body = body.clone();
                                            let orig_imgs = header_images.clone();
                                            move |_| {
                                                edit_title.set(orig_title.clone());
                                                edit_body.set(orig_body.clone());
                                                edit_topic_orig_images.set(orig_imgs.clone());
                                                edit_topic_attachments.set(attachments_from_images(&orig_imgs));
                                                edit_topic_retire_blobs.set(false);
                                                editing_topic.set(true);
                                            }
                                        },
                                        Ld { icon: LdPencil, size: 12 }
                                    }
                                    if !deleted {
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-icon-danger hover:border-red-500/40 transition-colors",
                                            title: t("Delete"),
                                            aria_label: t("Delete"),
                                            onclick: {
                                                let header_id = header.header.id();
                                                let delete_nav = split_navigator;
                                                let delete_board = board_id.clone();
                                                move |_| {
                                                    let delete_nav = delete_nav;
                                                    let delete_board = delete_board.clone();
                                                    crate::components::confirm_modal::ask_confirm(
                                                        t("Delete topic?"),
                                                        t("Delete this topic? It will be moved to the forum trash and removed from the topic list."),
                                                        t("Delete topic"),
                                                        move || {
                                                            spawn(async move {
                                                                match topic_contract::delete_post(
                                                                    owner,
                                                                    topic_id_value,
                                                                    0,
                                                                    header_id,
                                                                )
                                                                .await
                                                                {
                                                                    Ok(()) => {
                                                                        delete_nav.push(Route::Posts {
                                                                            board_id: delete_board,
                                                                        });
                                                                    }
                                                                    Err(message) => {
                                                                        if let Ok(mut err) = error.try_write() {
                                                                            *err = Some(message.clone());
                                                                        }
                                                                        crate::components::app::toasts::show_error(message);
                                                                    }
                                                                }
                                                            });
                                                        },
                                                    );
                                                }
                                            },
                                            Ld { icon: LdTrash2, size: 12 }
                                        }
                                    }
                                }
                            }
                        }
                            }
                        }
                    }
                }

                // Pinned Q&A Accepted Solution callout right under the OP
                if let Some(ans_id) = topic_meta.accepted_answer {
                    {
                        let ans_b58 = bs58::encode(ans_id.as_bytes()).into_string();
                        let ans_dom_id = format!("post-{ans_b58}");
                        let ans_post = state.posts().get(&ans_id).cloned();
                        let ans_author = ans_post
                            .as_ref()
                            .map(|p| {
                                board_data
                                    .display_nickname(p.post.author)
                                    .unwrap_or_else(|| short_id(p.post.author))
                            });
                        let ans_excerpt: Option<String> = ans_post.as_ref().and_then(|_| {
                            let sealed = topic_contract::effective_post_content(&board_data, &state, ans_id)?;
                            match topic_contract::read_post_content(&board_data, &sealed)? {
                                TopicPostContentV1::Text(text) => {
                                    let cleaned = crate::util::mentions::readable_mentions(&text);
                                    let trimmed = cleaned.trim();
                                    if trimmed.is_empty() {
                                        None
                                    } else {
                                        Some(trimmed.chars().take(240).collect())
                                    }
                                }
                                _ => None,
                            }
                        });
                        rsx! {
                            div { class: "px-3 sm:px-4 py-3 bg-emerald-500/8 border-l-2 border-l-emerald-500/60 flex flex-col gap-1.5",
                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                    div { class: "flex items-center gap-2 text-xs font-semibold text-emerald-500",
                                        span { "✓ " {t("Accepted solution")} }
                                        if let Some(ref who) = ans_author {
                                            span { class: "text-text-muted font-normal",
                                                {tf("by {author}", &[("author", who)])}
                                            }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-2.5 py-0.5 rounded-md bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-medium transition-colors",
                                        onclick: move |_| {
                                            let _ = scroll_to_element_id(&ans_dom_id);
                                        },
                                        {t("Jump to solution")}
                                    }
                                }
                                if let Some(ref snippet) = ans_excerpt {
                                    p { class: "text-xs text-text line-clamp-3 break-words", "{snippet}" }
                                }
                            }
                        }
                    }
                }

            for previous in earlier_parts.read().iter().copied().filter(|&p| p < part) {
                if let Some(previous_state) =
                    topic_contract::topic_state(owner, topic_id_value, previous)
                {
                    div {
                        key: "earlier-part-{previous}",
                        class: "bg-surface border border-border rounded-xl p-4",
                        div { class: "flex items-center gap-2",
                            h3 { class: "text-sm font-semibold text-text",
                                {tf("Part {part}", &[("part", &(previous + 1).to_string())])}
                            }
                            if previous_state.is_sealed() {
                                span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-panel border border-border text-text-muted",
                                    {t("Sealed")}
                                }
                            }
                        }
                        div { class: "mt-2 flex flex-col gap-2",
                            {
                                let mut previous_posts: Vec<_> = previous_state
                                    .posts()
                                    .values()
                                    .filter(|post| {
                                        !previous_state.is_deleted(post.id())
                                            && !previous_state.is_split(post.id())
                                            && (previous_state.post_is_visible(
                                                post,
                                                head.is_trusted(post.post.author),
                                            ) || post.post.author == self_id
                                                || is_owner
                                                || can_moderate)
                                    })
                                    .cloned()
                                    .collect();
                                previous_posts.compact_sort_by_key(|post| (post.post.created_at, *post.id().as_bytes()));
                                rsx! {
                                    for post in previous_posts {
                                        {
                                            let author = board_data
                                                .display_nickname(post.post.author)
                                                .unwrap_or_else(|| short_id(post.post.author));
                                            let sealed_content = topic_contract::effective_post_content(
                                                &board_data,
                                                &previous_state,
                                                post.id(),
                                            );
                                            let decoded = sealed_content.as_ref().and_then(|sealed| {
                                                topic_contract::read_post_content(&board_data, sealed)
                                            });
                                            let (html, poll_title) = match &decoded {
                                                Some(TopicPostContentV1::Text(text)) if !text.trim().is_empty() => {
                                                    (mention_dir.render_html(text, Some(self_id)), None)
                                                }
                                                Some(TopicPostContentV1::Poll(poll)) => {
                                                    (String::new(), Some(poll.title.clone()))
                                                }
                                                _ => (String::new(), None),
                                            };
                                            let post_images = topic_contract::effective_post_images(&board_data, &previous_state, post.id());
                                            let prev_avatar = member_avatar_url(&board_for_reply, post.post.author);
                                            rsx! {
                                                div { class: "bg-panel border border-border rounded-lg px-3 py-2",
                                                    div { class: "flex items-center gap-2",
                                                        img {
                                                            src: "{prev_avatar}",
                                                            alt: "",
                                                            class: "w-6 h-6 rounded-full flex-shrink-0",
                                                        }
                                                        span { class: "text-sm font-medium text-text", "{author}" }
                                                        span {
                                                            class: "text-[11px] text-text-muted",
                                                            title: "{format_full_time(post.post.created_at)}",
                                                            "{format_time(post.post.created_at)}"
                                                        }
                                                    }
                                                    if !html.is_empty() || !post_images.is_empty() {
                                                        RichMessageBody {
                                                            html,
                                                            images: post_images,
                                                            auto_load,
                                                            extra_class: "mt-1".to_string(),
                                                        }
                                                    } else if let Some(poll_title) = poll_title {
                                                        div { class: "mt-1 prose-message text-text",
                                                            p { {tf("[Poll: {title}]", &[("title", &poll_title)])} }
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

                if total_reply_pages > 1 {
                    TopicPaginationBar {
                        current_page: current_reply_page,
                        total_pages: total_reply_pages,
                        compact: true,
                        on_page: move |p| reply_page.set(p),
                    }
                }

                if paged_posts.is_empty() {
                    div { class: "px-4 py-4 text-xs text-text-muted", {t("No replies yet.")} }
                } else {
                    {
                        let unread_cutoff_val = *initial_unread_cutoff.read();
                        let first_unread_id = unread_cutoff_val.and_then(|cutoff| {
                            paged_posts
                                .iter()
                                .find(|p| p.post.created_at > cutoff)
                                .map(|p| p.id())
                        });
                        rsx! {
                    for (reply_idx, post) in paged_posts.into_iter().enumerate() {
                        {
                            let post_num = reply_offset + reply_idx + 2;
                            let show_unread_divider = first_unread_id == Some(post.id());
                            let row_bg = if post_num.is_multiple_of(2) {
                                "bg-surface/40"
                            } else {
                                "bg-panel"
                            };
                            let post_value = post.post.clone();
                            let id = post.id();
                            let post_dom_id = format!("post-{}", bs58::encode(id.as_bytes()).into_string());
                            let is_accepted_solution = topic_meta.accepted_answer == Some(id);
                            let article_class = if is_accepted_solution {
                                format!("{row_bg} flex flex-col md:flex-row border-l-2 border-l-emerald-500/60")
                            } else {
                                format!("{row_bg} flex flex-col md:flex-row")
                            };
                            let post_author_id = post_value.author;
                            let is_op_author = post_author_id == op_author_id;
                            let post_nickname = board_for_reply.display_nickname(post_value.author);
                            let post_nick_missing = post_nickname.is_none();
                            let post_nick_loading = post_nick_missing
                                && crate::components::app::profile_contract::is_nickname_loading(
                                    board_for_reply.owner_vk,
                                    post_value.author,
                                );
                            let post_author_title = if post_nick_loading {
                                t("Looking up nickname on Freenet…")
                            } else if post_nick_missing {
                                t("This member has not published a nickname yet")
                            } else {
                                String::new()
                            };
                            let author =
                                post_nickname.unwrap_or_else(|| short_id(post_value.author));
                            let post_role = author_role_badge(&board_for_reply, post_value.author);
                            let sealed_content = topic_contract::effective_post_content(
                                &board_for_reply,
                                &state,
                                id,
                            );
                            let decoded = sealed_content.as_ref().and_then(|sealed| {
                                topic_contract::read_post_content(&board_for_reply, sealed)
                            });
                            let content = match &decoded {
                                Some(TopicPostContentV1::Text(text)) => text.clone(),
                                _ => String::new(),
                            };
                            let (content_no_files, post_file_attachments) =
                                crate::components::app::file_contract::extract_file_tokens_with_flags(&content);
                            let (content_clean, post_attestations) =
                                crate::components::app::attestation_contract::extract_verified_attestation_tokens(
                                    &content_no_files,
                                );
                            let post_overlay = crate::components::app::mod_overlay_contract::evaluate_message_overlays(
                                &board_for_reply,
                                topic_id_value,
                                id,
                                Some(post_value.author),
                                &scope_chain,
                            );
                            let post_staff_revealed =
                                can_moderate && staff_reveal_redacted.read().contains(&id);
                            let post_redaction_rules = {
                                let mut r = Vec::new();
                                if !post_staff_revealed {
                                    r.extend(post_overlay.official_redactions.iter().cloned());
                                }
                                r.extend(post_overlay.soft_redactions.iter().cloned());
                                r
                            };
                            let content_redacted = if post_redaction_rules.is_empty() {
                                content_clean.clone()
                            } else {
                                crate::components::app::mod_overlay_contract::apply_redactions(
                                    &content_clean,
                                    &post_redaction_rules,
                                    "[redacted]",
                                )
                            };
                            let content_html = if content_redacted.trim().is_empty() {
                                String::new()
                            } else {
                                mention_dir.render_html(&content_redacted, Some(self_id))
                            };
                            let poll = match &decoded {
                                Some(TopicPostContentV1::Poll(poll)) => Some(poll.clone()),
                                _ => None,
                            };
                            let has_poll = poll.is_some();
                            let post_edited = topic_contract::is_post_edited(&state, id);
                            let post_images = topic_contract::effective_post_images(&board_for_reply, &state, id);
                            let post_images_for_edit = post_images.clone();
                            let post_images_for_edit_m = post_images.clone();
                            let post_images_for_edit_mod = post_images.clone();
                            let mut edit_post_attachments = edit_post_attachments;
                            let mut edit_post_orig_images = edit_post_orig_images;
                            let mut edit_post_retire_blobs = edit_post_retire_blobs;
                            let can_delete = can_participate
                                && (post_value.author == self_id
                                    || is_owner
                                    || can_moderate
                                    || (header.header.auto_moderated && op_author_id == self_id));
                            let can_edit = can_participate
                                && !is_sealed_page
                                && (post_value.author == self_id || is_owner);
                            let pending = !state.post_is_visible(&post, head.is_trusted(post_value.author));
                            let author_banned =
                                head.is_banned_member(post_value.author, now_ms)
                                    || state.is_banned_member(post_value.author, now_ms)
                                    || board_for_reply.board_state.bans.0.iter().any(|ban| {
                                        ban.ban.banned_user == post_value.author
                                            && !board_for_reply
                                                .board_state
                                                .ban_revocations
                                                .revoked(&ban.id())
                                    });
                            let owner = board_for_reply.owner_vk;
                            let mut editing_post = editing_post;
                            let mut edit_reply = edit_reply;
                            let content_for_edit = content.clone();
                            let content_for_edit_m = content.clone();
                            let navigator_split = split_navigator;
                            let navigator_split_m = split_navigator;
                            let navigator_prof = split_navigator;
                            let navigator_prof_m = split_navigator;
                            let navigator_prof_av = split_navigator;
                            let navigator_prof_av_m = split_navigator;
                            let split_board = board_id.clone();
                            let split_board_m = board_id.clone();
                            let prof_board = board_id.clone();
                            let prof_board_m = board_id.clone();
                            let prof_board_av = board_id.clone();
                            let prof_board_av_m = board_id.clone();
                            let post_reactions = topic_contract::reactions_for(&board_for_reply, &state, id);
                            let post_reactor_names = reactor_names_map(&board_for_reply, &post_reactions);
                            let post_avatar = member_avatar_url(&board_for_reply, post_value.author);
                            let post_versions = topic_contract::post_versions(&board_for_reply, &state, id);
                            let post_is_quoted = QUOTE_COLLECTION
                                .read()
                                .iter()
                                .any(|q| q.target == id);
                            let q_author = author.clone();
                            let q_body = content.clone();
                            let q_author_m = author.clone();
                            let q_body_m = content.clone();
                            let is_own_reply = post_value.author == self_id;
                            let show_inline_mobile_edit = is_own_reply && can_edit && !has_poll;
                            let show_inline_mobile_delete = is_own_reply && can_delete;
                            let mod_menu_edit = !is_own_reply && can_edit && !has_poll;
                            let mod_menu_delete = !is_own_reply && can_delete;
                            let has_extra_mod_actions = (pending && can_moderate)
                                || mod_menu_edit
                                || mod_menu_delete
                                || (is_owner && !has_poll);
                            let mobile_menu_open = *mobile_post_menu.read() == Some(id);
                            let is_reply_soft_hidden = post_overlay.is_soft_hidden
                                && !revealed_soft_posts.read().contains(&id);
                            let filtered_out_by_rec =
                                filter_rec_posts && post_overlay.endorsements.is_empty();

                            if filtered_out_by_rec || (is_reply_soft_hidden && post_overlay.hide_stubs) {
                                rsx! {}
                            } else if is_reply_soft_hidden {
                                let attribution = post_overlay
                                    .hidden_signals
                                    .iter()
                                    .map(|h| {
                                        if h.is_team {
                                            tf("team {name}", &[("name", &h.overlay_name)])
                                        } else {
                                            h.overlay_name.clone()
                                        }
                                    })
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                rsx! {
                                    div {
                                        key: "soft-hidden-post-{id}",
                                        class: "px-4 py-2 text-xs text-text-muted bg-surface/35 flex items-center justify-between gap-2 flex-wrap",
                                        span {
                                            {tf(
                                                "Message #{num} hidden by {by}",
                                                &[("num", &post_num.to_string()), ("by", &attribution)],
                                            )}
                                        }
                                        button {
                                            r#type: "button",
                                            class: "text-accent hover:underline font-medium",
                                            onclick: move |_| {
                                                revealed_soft_posts.write().insert(id);
                                            },
                                            {t("Show")}
                                        }
                                    }
                                }
                            } else {
                            rsx! {
                                div {
                                    key: "{id}",
                                    class: "contents",
                                    if show_unread_divider {
                                        div {
                                            id: "topic-unread-divider",
                                            class: "flex items-center gap-2 px-4 py-1.5 bg-accent-soft/60 text-accent text-[11px] font-semibold",
                                            div { class: "flex-1 h-px bg-accent/40" }
                                            span { {t("New messages")} }
                                            div { class: "flex-1 h-px bg-accent/40" }
                                        }
                                    }
                                    article {
                                        id: "{post_dom_id}",
                                        class: "{article_class}",
                                        "data-quote-author": "{author}",

                                    // Mobile compact top author strip
                                    div { class: "flex md:hidden items-center justify-between gap-2 px-3 py-2 border-b border-border/50 bg-surface/30 text-xs",
                                        div { class: "flex items-center gap-2 min-w-0",
                                            button {
                                                r#type: "button",
                                                class: "cursor-pointer rounded-full flex-shrink-0 focus:outline-none focus:ring-2 focus:ring-accent/50",
                                                title: t("View member profile"),
                                                aria_label: t("View member profile"),
                                                onclick: move |_| {
                                                    navigator_prof_av_m.push(Route::Profile {
                                                        board_id: prof_board_av_m.clone(),
                                                        member_key: post_author_id.to_string(),
                                                    });
                                                },
                                                img {
                                                    src: "{post_avatar}",
                                                    alt: "",
                                                    class: "w-7 h-7 rounded-full object-cover",
                                                }
                                            }
                                            div { class: "flex flex-col min-w-0 gap-0.5",
                                                div { class: "flex items-center gap-1.5 min-w-0 flex-wrap",
                                                    button {
                                                        r#type: "button",
                                                        class: "group cursor-pointer font-semibold text-accent text-left min-w-0 max-w-full truncate",
                                                        onclick: move |_| {
                                                            navigator_prof_m.push(Route::Profile {
                                                                board_id: prof_board_m.clone(),
                                                                member_key: post_author_id.to_string(),
                                                            });
                                                        },
                                                        title: if post_author_title.is_empty() { author.clone() } else { post_author_title.clone() },
                                                        span {
                                                            class: if post_nick_loading { "inline-flex items-center gap-1 font-mono opacity-80 min-w-0 max-w-full" } else { "inline-flex items-center gap-1 min-w-0 max-w-full" },
                                                            span { class: "group-hover:underline underline-offset-2 truncate min-w-0", "{author}" }
                                                            if post_nick_loading {
                                                                span {
                                                                    class: "inline-block w-2.5 h-2.5 rounded-full border border-current border-t-transparent animate-spin opacity-75 flex-shrink-0",
                                                                    aria_hidden: "true",
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if is_op_author {
                                                        span { class: "text-[10px] px-1 py-0.5 rounded bg-accent/15 text-accent font-medium", {t("OP")} }
                                                    }
                                                    if is_accepted_solution {
                                                        span { class: "text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-500 border border-emerald-500/30 font-semibold", "✓ " {t("Solution")} }
                                                    }
                                                    if pending {
                                                        span { class: "text-[10px] px-1 py-0.5 rounded bg-amber-500/12 text-icon-warn", {t("Pending")} }
                                                    }
                                                    if author_banned {
                                                        span { class: "text-[10px] px-1 py-0.5 rounded bg-red-500/12 text-icon-danger", {t("Banned")} }
                                                    }
                                                }
                                                AuthorRoleBadges { role: post_role.clone(), compact: true }
                                                {
                                                    let (post_topics, post_replies) =
                                                        crate::components::app::profile_contract::stats_for(owner, post_author_id);
                                                    let post_inconsistent =
                                                        crate::components::app::profile_contract::stats_inconsistency_for(&board_data, post_author_id)
                                                            .is_some();
                                                    rsx! {
                                                        AuthorStatsLine {
                                                            topics: post_topics,
                                                            replies: post_replies,
                                                            inconsistent: post_inconsistent,
                                                            compact: true,
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "flex items-center gap-1.5 text-[11px] text-text-muted flex-shrink-0",
                                            span {
                                                title: "{format_full_time(post_value.created_at)}",
                                                "{format_time(post_value.created_at)}"
                                            }
                                            span { class: "font-mono", "#{post_num}" }
                                        }
                                    }

                                    // Desktop left author column (~176px)
                                    aside { class: "hidden md:flex md:flex-col md:w-44 lg:w-48 flex-shrink-0 border-r border-border/70 bg-surface/25 px-3.5 py-3 gap-1.5 min-w-0 overflow-hidden",
                                        div { class: "flex items-center gap-1.5 flex-wrap min-w-0",
                                            button {
                                                r#type: "button",
                                                class: "group cursor-pointer text-sm font-semibold text-accent text-left min-w-0 max-w-full [overflow-wrap:anywhere]",
                                                onclick: move |_| {
                                                    navigator_prof.push(Route::Profile {
                                                        board_id: prof_board.clone(),
                                                        member_key: post_author_id.to_string(),
                                                    });
                                                },
                                                title: if post_author_title.is_empty() { author.clone() } else { post_author_title.clone() },
                                                span {
                                                    class: if post_nick_loading { "inline font-mono opacity-80 [overflow-wrap:anywhere]" } else { "inline [overflow-wrap:anywhere]" },
                                                    span { class: "group-hover:underline underline-offset-2 [overflow-wrap:anywhere]", "{author}" }
                                                    if post_nick_loading {
                                                        span {
                                                            class: "inline-block ml-1 align-middle w-2.5 h-2.5 rounded-full border border-current border-t-transparent animate-spin opacity-75",
                                                            aria_hidden: "true",
                                                        }
                                                    }
                                                }
                                            }
                                            if is_op_author {
                                                span { class: "text-[10px] px-1.5 py-0.5 rounded bg-accent/15 text-accent font-medium flex-shrink-0", {t("OP")} }
                                            }
                                        }
                                        AuthorRoleBadges { role: post_role.clone(), compact: false }
                                        button {
                                            r#type: "button",
                                            class: "cursor-pointer rounded-full my-1 w-fit focus:outline-none focus:ring-2 focus:ring-accent/50",
                                            title: t("View member profile"),
                                            aria_label: t("View member profile"),
                                            onclick: move |_| {
                                                navigator_prof_av.push(Route::Profile {
                                                    board_id: prof_board_av.clone(),
                                                    member_key: post_author_id.to_string(),
                                                });
                                            },
                                            img {
                                                src: "{post_avatar}",
                                                alt: "",
                                                class: "w-11 h-11 rounded-full object-cover",
                                            }
                                        }
                                        {
                                            let (post_topics, post_replies) =
                                                crate::components::app::profile_contract::stats_for(owner, post_author_id);
                                            let post_inconsistent =
                                                crate::components::app::profile_contract::stats_inconsistency_for(&board_data, post_author_id)
                                                    .is_some();
                                            rsx! {
                                                AuthorStatsLine {
                                                    topics: post_topics,
                                                    replies: post_replies,
                                                    inconsistent: post_inconsistent,
                                                    compact: false,
                                                }
                                            }
                                        }
                                        if post_author_id != self_id {
                                            {
                                                let fa_bid = board_id.clone();
                                                let fa_mid = post_author_id.to_string();
                                                let fa_id = crate::components::bookmarks_modal::follow_author_key(&fa_bid, &fa_mid);
                                                let fa_followed = crate::components::bookmarks_modal::is_followed(&fa_id);
                                                let fa_board_name = board_data.display_name();
                                                let fa_name = author.clone();
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: if fa_followed {
                                                            "mt-1 inline-flex items-center justify-center gap-1 px-2 py-0.5 w-fit max-w-full rounded-full border border-accent/60 bg-accent/15 text-accent text-[11px] font-medium transition-colors cursor-pointer"
                                                        } else {
                                                            "mt-1 inline-flex items-center justify-center gap-1 px-2 py-0.5 w-fit max-w-full rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text text-[11px] transition-colors cursor-pointer"
                                                        },
                                                        title: if fa_followed {
                                                            tf("Unfollow {author}", &[("author", &fa_name)])
                                                        } else {
                                                            tf("Follow {author}", &[("author", &fa_name)])
                                                        },
                                                        aria_label: if fa_followed {
                                                            tf("Unfollow {author}", &[("author", &fa_name)])
                                                        } else {
                                                            tf("Follow {author}", &[("author", &fa_name)])
                                                        },
                                                        onclick: move |_| {
                                                            let added = crate::components::bookmarks_modal::toggle_follow(
                                                                crate::components::bookmarks_modal::SavedFollowV1 {
                                                                    id: fa_id.clone(),
                                                                    kind: crate::components::bookmarks_modal::FollowKindV1::Author,
                                                                    target: fa_mid.clone(),
                                                                    board_id: Some(fa_bid.clone()),
                                                                    board_name: fa_board_name.clone(),
                                                                    label: fa_name.clone(),
                                                                    saved_at_ms: 0,
                                                                    updated_at_ms: 0,
                                                                },
                                                            );
                                                            crate::components::app::toasts::show(if added {
                                                                tf("Following {author}.", &[("author", &fa_name)])
                                                            } else {
                                                                tf("Unfollowed {author}.", &[("author", &fa_name)])
                                                            });
                                                        },
                                                        Ld { icon: dioxus_free_icons::icons::ld_icons::LdUserPlus, size: 12 }
                                                        span { class: "truncate",
                                                            {if fa_followed { t("Following author") } else { t("Follow author") }}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if author_banned {
                                            span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-red-500/12 text-icon-danger w-fit", {t("Banned")} }
                                        }
                                    }

                                    // Right message column
                                    div { class: "flex-1 min-w-0 flex flex-col",
                                        // Desktop compact header bar
                                        div { class: "hidden md:flex items-center justify-between gap-2 px-4 py-1.5 border-b border-border/50 text-xs",
                                            div { class: "flex items-center gap-1.5 text-[11px] text-text-muted min-w-0 flex-wrap",
                                                span { class: "font-medium text-text/80 truncate max-w-md", {tf("Re: {title}", &[("title", &title)])} }
                                                span { "·" }
                                                span {
                                                    title: "{format_full_time(post_value.created_at)}",
                                                    "{format_full_time(post_value.created_at)}"
                                                }
                                                if post_edited {
                                                    span { class: "italic", "· " {t("edited")} }
                                                }
                                                if pending {
                                                    span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-amber-500/12 text-icon-warn", {t("Pending approval")} }
                                                }
                                                if is_accepted_solution {
                                                    span { class: "text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-500 border border-emerald-500/30 font-semibold", "✓ " {t("Accepted solution")} }
                                                }
                                                for end in post_overlay.endorsements.iter() {
                                                    {
                                                        let lbl = if end.is_team {
                                                            tf("Recommended by team {name}", &[("name", &end.overlay_name)])
                                                        } else {
                                                            tf("Recommended by {name}", &[("name", &end.overlay_name)])
                                                        };
                                                        rsx! {
                                                            span {
                                                                key: "reply-end-{id}-{end.founder_id_b58}",
                                                                class: "text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-500 border border-amber-500/30 font-semibold",
                                                                title: end.label.clone().unwrap_or_default(),
                                                                "★ {lbl}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            div { class: "flex items-center gap-1.5 flex-shrink-0",
                                                {
                                                    let bm_bid = board_id.clone();
                                                    let bm_tid = bs58::encode(topic_id_value.as_bytes()).into_string();
                                                    let bm_pid = bs58::encode(id.as_bytes()).into_string();
                                                    let bm_id = crate::components::bookmarks_modal::bookmark_key(
                                                        &bm_bid,
                                                        &bm_tid,
                                                        Some(&bm_pid),
                                                    );
                                                    let saved = crate::components::bookmarks_modal::is_bookmarked(&bm_id);
                                                    let bm_board_name = board_data.display_name();
                                                    let bm_title = format!("Re: {title}");
                                                    let bm_excerpt: String = content.chars().take(160).collect();
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: if saved {
                                                                "inline-flex items-center justify-center px-1.5 py-1 text-xs rounded border border-accent/60 bg-accent/15 text-accent transition-colors cursor-pointer"
                                                            } else {
                                                                "inline-flex items-center justify-center px-1.5 py-1 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text-muted hover:text-text transition-colors cursor-pointer"
                                                            },
                                                            title: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                                            aria_label: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                                            onclick: move |_| {
                                                                let added = crate::components::bookmarks_modal::toggle_bookmark(
                                                                    crate::components::bookmarks_modal::SavedBookmarkV1 {
                                                                        id: bm_id.clone(),
                                                                        board_id: bm_bid.clone(),
                                                                        board_name: bm_board_name.clone(),
                                                                        topic_id: bm_tid.clone(),
                                                                        post_id: Some(bm_pid.clone()),
                                                                        title: bm_title.clone(),
                                                                        excerpt: bm_excerpt.clone(),
                                                                        note: String::new(),
                                                                        saved_at_ms: fora_core::board_state::rate_limit::system_time_ms(
                                                                            crate::util::get_current_system_time(),
                                                                        ),
                                                                        updated_at_ms: 0,
                                                                    },
                                                                );
                                                                crate::components::app::toasts::show(if added {
                                                                    t("Saved to Bookmarks.")
                                                                } else {
                                                                    t("Removed from Bookmarks.")
                                                                });
                                                            },
                                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdBookmark, size: 12 }
                                                        }
                                                    }
                                                }
                                                if can_report {
                                                    button {
                                                        r#type: "button",
                                                        class: "inline-flex items-center justify-center px-1.5 py-1 text-xs rounded border border-border bg-surface text-text-muted hover:text-icon-danger hover:border-red-500/40 transition-colors cursor-pointer",
                                                        title: t("Report reply"),
                                                        aria_label: t("Report reply"),
                                                        onclick: move |_| {
                                                            let owner = owner;
                                                            crate::components::confirm_modal::ask_confirm_with_input(
                                                                t("Report reply"),
                                                                t("Why are you reporting this reply?"),
                                                                t("Report"),
                                                                t("Reason"),
                                                                t("Why are you reporting this reply?"),
                                                                move |reason| {
                                                                    let reason = reason.trim().to_string();
                                                                    if reason.is_empty() {
                                                                        crate::components::app::toasts::show_error(
                                                                            t("Please enter a reason for the report."),
                                                                        );
                                                                        return;
                                                                    }
                                                                    spawn(async move {
                                                                        match topic_contract::report_post(
                                                                            owner, topic_id_value, Some(id), ReportReason::Other, reason,
                                                                        ).await {
                                                                            Ok(()) => {
                                                                                crate::components::app::toasts::show(
                                                                                    t("Report submitted."),
                                                                                );
                                                                            }
                                                                            Err(e) => {
                                                                                crate::components::app::toasts::show_error(
                                                                                    tf("Could not submit report: {err}", &[("err", &e)]),
                                                                                );
                                                                            }
                                                                        }
                                                                    });
                                                                },
                                                            );
                                                        },
                                                        Ld { icon: LdFlag, size: 12 }
                                                    }
                                                }
                                                if can_open_mod_actions && !has_poll {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text",
                                                        onclick: {
                                                            let target = crate::components::mod_overlay_modal::PostRedactionTarget {
                                                                owner,
                                                                topic_id: topic_id_value,
                                                                message_id: id,
                                                                author_id: Some(post_value.author),
                                                                author_name: author.clone(),
                                                                scope_chain: scope_chain.clone(),
                                                                post_body: content.clone(),
                                                                is_topic_op: false,
                                                            };
                                                            move |_| crate::components::mod_overlay_modal::open_post_redaction_modal(target.clone())
                                                        },
                                                        {t("Moderate / Redact")}
                                                    }
                                                }
                                                if can_edit_meta && !has_poll {
                                                button {
                                                    r#type: "button",
                                                    disabled: *meta_busy.read(),
                                                    class: if is_accepted_solution {
                                                        "inline-flex items-center gap-1 h-6 px-2 rounded-full border border-emerald-500/50 bg-emerald-500/15 text-emerald-500 hover:bg-emerald-500/25 text-[11px] font-medium transition-colors"
                                                    } else {
                                                        "inline-flex items-center gap-1 h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-emerald-500/50 hover:text-emerald-500 text-[11px] transition-colors"
                                                    },
                                                    title: if is_accepted_solution {
                                                        t("Remove accepted solution mark")
                                                    } else {
                                                        t("Mark this reply as the accepted solution")
                                                    },
                                                    onclick: {
                                                        let cur_tags = topic_meta.tags.clone();
                                                        let next_ans = if is_accepted_solution { None } else { Some(id) };
                                                        move |_| {
                                                            if *meta_busy.peek() {
                                                                return;
                                                            }
                                                            let tags_to_keep = cur_tags.clone();
                                                            meta_busy.set(true);
                                                            spawn(async move {
                                                                match topic_meta_contract::update_topic_meta(
                                                                    owner,
                                                                    topic_id_value,
                                                                    tags_to_keep,
                                                                    next_ans,
                                                                )
                                                                .await
                                                                {
                                                                    Ok(()) => {
                                                                        crate::components::app::toasts::show(
                                                                            if next_ans.is_some() {
                                                                                t("Marked as accepted solution.")
                                                                            } else {
                                                                                t("Removed accepted solution mark.")
                                                                            },
                                                                        );
                                                                    }
                                                                    Err(err) => {
                                                                        crate::components::app::toasts::show_error(err);
                                                                    }
                                                                }
                                                                meta_busy.set(false);
                                                            });
                                                        }
                                                    },
                                                    if is_accepted_solution {
                                                        "✓ " {t("Solution")}
                                                    } else {
                                                        "✓ " {t("Mark as solution")}
                                                    }
                                                }
                                            }
                                            if can_reply_here && !has_poll {
                                                    button {
                                                        r#type: "button",
                                                        class: if post_is_quoted {
                                                            "px-2 py-0.5 text-xs rounded border border-accent bg-accent/15 text-accent"
                                                        } else {
                                                            "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text"
                                                        },
                                                        title: t("Quote reply"),
                                                        onclick: move |_| {
                                                            insert_quote_into_reply(reply, &q_author, &q_body);
                                                        },
                                                        {t("Quote")}
                                                    }
                                                }
                                                if pending && can_moderate {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-0.5 text-xs rounded border border-emerald-500/40 bg-emerald-500/10 text-emerald-400 hover:bg-emerald-500/20",
                                                        onclick: move |_| {
                                                            let owner = owner;
                                                            spawn(async move {
                                                                if let Err(message) = topic_contract::approve_post(
                                                                    owner, topic_id_value, part, id, true,
                                                                ).await {
                                                                    error.set(Some(message));
                                                                }
                                                            });
                                                        },
                                                        {t("Approve")}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-0.5 text-xs rounded border border-red-500/40 bg-red-500/10 text-red-400 hover:bg-red-500/20",
                                                        onclick: move |_| {
                                                            let owner = owner;
                                                            spawn(async move {
                                                                if let Err(message) = topic_contract::approve_post(
                                                                    owner, topic_id_value, part, id, false,
                                                                ).await {
                                                                    error.set(Some(message));
                                                                }
                                                            });
                                                        },
                                                        {t("Reject")}
                                                    }
                                                }
                                                if can_edit && !has_poll {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-text",
                                                        onclick: move |_| {
                                                            edit_reply.set(content_for_edit.clone());
                                                            edit_post_orig_images.set(post_images_for_edit.clone());
                                                            edit_post_attachments.set(attachments_from_images(&post_images_for_edit));
                                                            edit_post_retire_blobs.set(false);
                                                            editing_post.set(Some(id));
                                                        },
                                                        {t("Edit")}
                                                    }
                                                }
                                                if can_delete {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-red-500/15 text-red-400",
                                                        onclick: move |_| {
                                                            let owner = owner;
                                                            crate::components::confirm_modal::ask_confirm(
                                                                t("Delete reply?"),
                                                                t("Delete this reply? It will be moved to the forum trash."),
                                                                t("Delete reply"),
                                                                move || {
                                                                    spawn(async move {
                                                                        if let Err(message) = topic_contract::delete_post(
                                                                            owner, topic_id_value, part, id,
                                                                        ).await {
                                                                            if let Ok(mut err) = error.try_write() {
                                                                                *err = Some(message.clone());
                                                                            }
                                                                            crate::components::app::toasts::show_error(message);
                                                                        }
                                                                    });
                                                                },
                                                            );
                                                        },
                                                        {t("Delete")}
                                                    }
                                                }
                                                if is_owner && !has_poll {
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-0.5 text-xs rounded border border-border bg-surface hover:bg-surface-hover text-accent",
                                                        onclick: move |_| {
                                                            let owner = board_for_reply.owner_vk;
                                                            let section = effective_section_id;
                                                            let navigator = navigator_split;
                                                            let board_id = split_board.clone();
                                                            crate::components::confirm_modal::ask_confirm_with_input(
                                                                t("Split reply"),
                                                                t("Move this reply into a new topic."),
                                                                t("Split"),
                                                                t("New topic title"),
                                                                t("Topic title"),
                                                                move |title| {
                                                                    let title = title.trim().to_string();
                                                                    if title.is_empty() {
                                                                        crate::components::app::toasts::show_error(
                                                                            t("Please enter a title for the new topic."),
                                                                        );
                                                                        return;
                                                                    }
                                                                    spawn(async move {
                                                                        match topic_contract::split_reply(
                                                                            owner, topic_id_value, part, id, title, section,
                                                                        ).await {
                                                                            Ok(new_topic) => {
                                                                                navigator.push(Route::Topic {
                                                                                    board_id,
                                                                                    topic_id: bs58::encode(new_topic.as_bytes()).into_string(),
                                                                                });
                                                                            }
                                                                            Err(message) => {
                                                                                if let Ok(mut err) = error.try_write() {
                                                                                    *err = Some(message.clone());
                                                                                }
                                                                                crate::components::app::toasts::show_error(message);
                                                                            }
                                                                        }
                                                                    });
                                                                },
                                                            );
                                                        },
                                                        {t("Split")}
                                                    }
                                                }
                                                span { class: "text-[11px] font-mono text-text-muted pl-1", "#{post_num}" }
                                            }
                                        }

                                        // Message body (full width)
                                        div { class: "px-3 py-3 sm:px-4 sm:py-3.5 flex-1 min-w-0",
                                            if !content_html.is_empty() || !post_images.is_empty() {
                                                RichMessageBody {
                                                    html: content_html,
                                                    images: post_images,
                                                    auto_load,
                                                }
                                            }
                                            if !post_overlay.official_redactions.is_empty() {
                                                div { class: "mt-2 flex items-center gap-2 flex-wrap text-[11px] text-amber-500",
                                                    span {
                                                        "✂️ "
                                                        {tf(
                                                            "Partially redacted by {actor}",
                                                            &[("actor", &post_overlay.official_redactions[0].actor_name)],
                                                        )}
                                                    }
                                                    if can_moderate {
                                                        button {
                                                            r#type: "button",
                                                            class: "underline hover:text-text",
                                                            onclick: move |_| {
                                                                staff_reveal_redacted.with_mut(|s| {
                                                                    if !s.insert(id) {
                                                                        s.remove(&id);
                                                                    }
                                                                });
                                                            },
                                                            if post_staff_revealed { {t("Staff: Hide original")} } else { {t("Staff: View original")} }
                                                        }
                                                    }
                                                }
                                            }
                                            for (n_idx, note) in post_overlay.notes.iter().enumerate() {
                                                {
                                                    let attribution = if note.is_official {
                                                        tf("Official mod note by {actor}", &[("actor", &note.actor_name)])
                                                    } else if note.is_team {
                                                        tf(
                                                            "Mod note by team {overlay} ({actor})",
                                                            &[
                                                                ("overlay", note.overlay_name.as_deref().unwrap_or("")),
                                                                ("actor", &note.actor_name),
                                                            ],
                                                        )
                                                    } else {
                                                        tf("Mod note by {actor}", &[("actor", &note.actor_name)])
                                                    };
                                                    rsx! {
                                                        div {
                                                            key: "reply-mod-note-{id}-{n_idx}",
                                                            class: if note.is_official {
                                                                "mt-2 rounded-lg border border-amber-500/35 bg-amber-500/8 px-3 py-2 text-xs"
                                                            } else {
                                                                "mt-2 rounded-lg border border-border bg-surface/60 px-3 py-2 text-xs"
                                                            },
                                                            p { class: "font-semibold text-[11px] text-amber-500", "{attribution}" }
                                                            p { class: "text-text mt-0.5 whitespace-pre-wrap break-words", "{note.note}" }
                                                        }
                                                    }
                                                }
                                            }
                                            if !post_file_attachments.is_empty() {
                                                crate::components::file_attachments::FileAttachmentCards {
                                                    owner,
                                                    attachments: post_file_attachments.clone(),
                                                }
                                            }
                                            if !post_attestations.is_empty() {
                                                div { class: "mt-2 flex flex-col gap-1.5",
                                                    for (a_idx, att) in post_attestations.iter().enumerate() {
                                                        div { key: "post-att-{id}-{a_idx}",
                                                            crate::components::file_attachments::AttestationCard {
                                                                payload: att.clone(),
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if can_see_edit_history && post_versions.len() > 1 {
                                                details { class: "mt-2 text-xs text-text-muted",
                                                    summary { class: "cursor-pointer hover:text-text select-none",
                                                        {tf("View {count} versions", &[("count", &post_versions.len().to_string())])}
                                                    }
                                                    div { class: "mt-1.5 space-y-1.5 border-l-2 border-border pl-3",
                                                        for (v_idx, (ts, v_text)) in post_versions.iter().enumerate() {
                                                            div { key: "post-ver-{id}-{v_idx}", class: "bg-surface border border-border rounded p-2",
                                                                div { class: "text-[11px] text-text-muted",
                                                                    "v{v_idx + 1} · {format_full_time(*ts)}"
                                                                }
                                                                p { class: "text-text whitespace-pre-wrap mt-0.5", "{v_text}" }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if let Some(poll) = poll {
                                                PollBlock {
                                                    poll,
                                                    counts: topic_contract::poll_votes(&board_for_reply, &state, id),
                                                    owner: board_for_reply.owner_vk,
                                                    topic_id: topic_id_value,
                                                    part,
                                                    poll_id: id,
                                                    self_id,
                                                    can_edit,
                                                    can_participate: can_participate && !is_sealed_page,
                                                    edited: post_edited,
                                                }
                                            }
                                            if *editing_post.read() == Some(id) {
                                                div { class: "mt-3 flex flex-col gap-2",
                                                    textarea {
                                                        class: "w-full min-h-28 px-3 py-2 bg-surface border border-border rounded-lg text-text resize-y",
                                                        placeholder: t("Edit reply"),
                                                        value: "{edit_reply}",
                                                        oninput: move |event| edit_reply.set(event.value()),
                                                    }
                                                    EditImagesSection {
                                                        input_id: format!("{EDIT_POST_IMAGE_INPUT_ID}-{id}"),
                                                        owner,
                                                        section_id: effective_section_id,
                                                        images_allowed,
                                                        attachments: edit_post_attachments,
                                                        next_id: edit_post_next_id,
                                                        image_mode: edit_post_image_mode,
                                                        body_text: edit_reply,
                                                        original_images: edit_post_orig_images.read().clone(),
                                                        retire_blobs: edit_post_retire_blobs,
                                                    }
                                                    div { class: "flex justify-end gap-2",
                                                        button {
                                                            r#type: "button",
                                                            class: "px-3 py-1.5 rounded-lg border border-border text-sm text-text",
                                                            onclick: move |_| editing_post.set(None),
                                                            {t("Cancel")}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "px-3 py-1.5 rounded-lg bg-accent text-white text-sm disabled:opacity-50",
                                                            disabled: *busy.read()
                                                                || edit_post_attachments.read().iter().any(|a| matches!(a.state, ComposerAttachmentState::Uploading)),
                                                            onclick: move |_| {
                                                                if *busy.peek() {
                                                                    return;
                                                                }
                                                                let text = edit_reply.read().clone();
                                                                let orig_imgs = edit_post_orig_images.peek().clone();
                                                                let cur_imgs = ready_images_from_attachments(&edit_post_attachments.peek());
                                                                let images_arg = if cur_imgs != orig_imgs {
                                                                    Some(cur_imgs.clone())
                                                                } else {
                                                                    None
                                                                };
                                                                let should_retire = *edit_post_retire_blobs.peek();
                                                                let to_retire = if should_retire {
                                                                    retirable_removed_images(&orig_imgs, &cur_imgs)
                                                                } else {
                                                                    Vec::new()
                                                                };
                                                                let owner = owner;
                                                                busy.set(true);
                                                                error.set(None);
                                                                spawn(async move {
                                                                    match topic_contract::edit_post(
                                                                        owner,
                                                                        topic_id_value,
                                                                        part,
                                                                        id,
                                                                        text,
                                                                        images_arg,
                                                                    ).await {
                                                                        Ok(()) => {
                                                                            editing_post.set(None);
                                                                            if !to_retire.is_empty() {
                                                                                retire_removed_image_blobs(to_retire).await;
                                                                            }
                                                                        }
                                                                        Err(message) => error.set(Some(message)),
                                                                    }
                                                                    busy.set(false);
                                                                });
                                                            },
                                                            {if *busy.read() { t("Saving…") } else { t("Save reply") }}
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        // Compact footer (Desktop: reactions only; Mobile: reactions + compact actions)
                                        {
                                            let post_has_visible_reactions = reactions_enabled
                                                && ((can_participate && !is_sealed_page && post_author_id != self_id)
                                                    || post_reactions.values().any(|m| !m.is_empty()));
                                            let post_footer_class = if post_has_visible_reactions {
                                                "px-3 sm:px-4 pb-2.5 pt-1 flex items-center gap-1.5 flex-wrap relative"
                                            } else {
                                                "px-3 sm:px-4 pb-2.5 pt-1 flex md:hidden items-center gap-1.5 flex-wrap relative"
                                            };
                                            rsx! {
                                        div { class: "{post_footer_class}",
                                            ReactionBar {
                                                reactions: post_reactions,
                                                member_names: post_reactor_names,
                                                reactions_enabled,
                                                can_react: can_participate && !is_sealed_page,
                                                is_own_post: post_author_id == self_id,
                                                owner: board_for_reply.owner_vk,
                                                topic_id: topic_id_value,
                                                part,
                                                target: id,
                                                self_id,
                                            }
                                            {
                                                let bm_bid = board_id.clone();
                                                let bm_tid = bs58::encode(topic_id_value.as_bytes()).into_string();
                                                let bm_pid = bs58::encode(id.as_bytes()).into_string();
                                                let bm_id = crate::components::bookmarks_modal::bookmark_key(
                                                    &bm_bid,
                                                    &bm_tid,
                                                    Some(&bm_pid),
                                                );
                                                let saved = crate::components::bookmarks_modal::is_bookmarked(&bm_id);
                                                let bm_board_name = board_for_reply
                                                    .board_state
                                                    .configuration
                                                    .configuration
                                                    .display
                                                    .name
                                                    .as_public_bytes()
                                                    .map(|b| String::from_utf8_lossy(b).trim().to_string())
                                                    .filter(|s| !s.is_empty())
                                                    .unwrap_or_else(|| t("Forum"));
                                                let bm_title = format!("Re: {title}");
                                                let bm_excerpt: String = content.chars().take(160).collect();
                                                let fa_bid = board_id.clone();
                                                let fa_mid = post_author_id.to_string();
                                                let fa_id = crate::components::bookmarks_modal::follow_author_key(&fa_bid, &fa_mid);
                                                let fa_followed = crate::components::bookmarks_modal::is_followed(&fa_id);
                                                let fa_board_name = bm_board_name.clone();
                                                let fa_name = author.clone();
                                                let show_follow_author = post_author_id != self_id;
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: if saved {
                                                            "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-accent transition-colors"
                                                        } else {
                                                            "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text transition-colors"
                                                        },
                                                        title: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                                        aria_label: if saved { t("Remove bookmark") } else { t("Bookmark") },
                                                        onclick: move |_| {
                                                            let added = crate::components::bookmarks_modal::toggle_bookmark(
                                                                crate::components::bookmarks_modal::SavedBookmarkV1 {
                                                                    id: bm_id.clone(),
                                                                    board_id: bm_bid.clone(),
                                                                    board_name: bm_board_name.clone(),
                                                                    topic_id: bm_tid.clone(),
                                                                    post_id: Some(bm_pid.clone()),
                                                                    title: bm_title.clone(),
                                                                    excerpt: bm_excerpt.clone(),
                                                                    note: String::new(),
                                                                    saved_at_ms: fora_core::board_state::rate_limit::system_time_ms(
                                                                        crate::util::get_current_system_time(),
                                                                    ),
                                                                    updated_at_ms: 0,
                                                                },
                                                            );
                                                            crate::components::app::toasts::show(if added {
                                                                t("Saved to Bookmarks.")
                                                            } else {
                                                                t("Removed from Bookmarks.")
                                                            });
                                                        },
                                                        Ld { icon: dioxus_free_icons::icons::ld_icons::LdBookmark, size: 12 }
                                                    }
                                                    if show_follow_author {
                                                        button {
                                                            r#type: "button",
                                                            class: if fa_followed {
                                                                "md:hidden inline-flex items-center justify-center gap-1 h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-accent text-[11px] font-medium transition-colors"
                                                            } else {
                                                                "md:hidden inline-flex items-center justify-center gap-1 h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text text-[11px] transition-colors"
                                                            },
                                                            title: if fa_followed {
                                                                tf("Unfollow {author}", &[("author", &fa_name)])
                                                            } else {
                                                                tf("Follow {author}", &[("author", &fa_name)])
                                                            },
                                                            aria_label: if fa_followed {
                                                                tf("Unfollow {author}", &[("author", &fa_name)])
                                                            } else {
                                                                tf("Follow {author}", &[("author", &fa_name)])
                                                            },
                                                            onclick: move |_| {
                                                                let added = crate::components::bookmarks_modal::toggle_follow(
                                                                    crate::components::bookmarks_modal::SavedFollowV1 {
                                                                        id: fa_id.clone(),
                                                                        kind: crate::components::bookmarks_modal::FollowKindV1::Author,
                                                                        target: fa_mid.clone(),
                                                                        board_id: Some(fa_bid.clone()),
                                                                        board_name: fa_board_name.clone(),
                                                                        label: fa_name.clone(),
                                                                        saved_at_ms: 0,
                                                                        updated_at_ms: 0,
                                                                    },
                                                                );
                                                                crate::components::app::toasts::show(if added {
                                                                    tf("Following {author}.", &[("author", &fa_name)])
                                                                } else {
                                                                    tf("Unfollowed {author}.", &[("author", &fa_name)])
                                                                });
                                                            },
                                                            Ld { icon: dioxus_free_icons::icons::ld_icons::LdUserPlus, size: 12 }
                                                        }
                                                    }
                                                }
                                            }
                                            if can_edit_meta && !has_poll {
                                                button {
                                                    r#type: "button",
                                                    disabled: *meta_busy.read(),
                                                    class: if is_accepted_solution {
                                                        "md:hidden inline-flex items-center gap-1 h-6 px-2 rounded-full border border-emerald-500/50 bg-emerald-500/15 text-emerald-500 hover:bg-emerald-500/25 text-[11px] font-medium transition-colors"
                                                    } else {
                                                        "md:hidden inline-flex items-center gap-1 h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-emerald-500/50 hover:text-emerald-500 text-[11px] transition-colors"
                                                    },
                                                    title: if is_accepted_solution {
                                                        t("Remove accepted solution mark")
                                                    } else {
                                                        t("Mark this reply as the accepted solution")
                                                    },
                                                    onclick: {
                                                        let cur_tags = topic_meta.tags.clone();
                                                        let next_ans = if is_accepted_solution { None } else { Some(id) };
                                                        move |_| {
                                                            if *meta_busy.peek() {
                                                                return;
                                                            }
                                                            let tags_to_keep = cur_tags.clone();
                                                            meta_busy.set(true);
                                                            spawn(async move {
                                                                match topic_meta_contract::update_topic_meta(
                                                                    owner,
                                                                    topic_id_value,
                                                                    tags_to_keep,
                                                                    next_ans,
                                                                )
                                                                .await
                                                                {
                                                                    Ok(()) => {
                                                                        crate::components::app::toasts::show(
                                                                            if next_ans.is_some() {
                                                                                t("Marked as accepted solution.")
                                                                            } else {
                                                                                t("Removed accepted solution mark.")
                                                                            },
                                                                        );
                                                                    }
                                                                    Err(err) => {
                                                                        crate::components::app::toasts::show_error(err);
                                                                    }
                                                                }
                                                                meta_busy.set(false);
                                                            });
                                                        }
                                                    },
                                                    if is_accepted_solution {
                                                        "✓ " {t("Solution")}
                                                    } else {
                                                        "✓ " {t("Mark as solution")}
                                                    }
                                                }
                                            }
                                            if can_reply_here && !has_poll {
                                                button {
                                                    r#type: "button",
                                                    class: if post_is_quoted {
                                                        "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-accent/60 bg-accent/15 text-accent transition-colors"
                                                    } else {
                                                        "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:border-accent/50 hover:text-text transition-colors"
                                                    },
                                                    title: t("Quote"),
                                                    aria_label: t("Quote"),
                                                    onclick: move |_| {
                                                        insert_quote_into_reply(reply, &q_author_m, &q_body_m);
                                                    },
                                                    Ld { icon: LdQuote, size: 12 }
                                                }
                                            }
                                            if can_report {
                                                button {
                                                    r#type: "button",
                                                    class: "md:hidden inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-text-muted hover:text-icon-danger hover:border-red-500/40 transition-colors",
                                                    title: t("Report reply"),
                                                    aria_label: t("Report reply"),
                                                    onclick: move |_| {
                                                        let owner = owner;
                                                        crate::components::confirm_modal::ask_confirm_with_input(
                                                            t("Report reply"),
                                                            t("Why are you reporting this reply?"),
                                                            t("Report"),
                                                            t("Reason"),
                                                            t("Why are you reporting this reply?"),
                                                            move |reason| {
                                                                let reason = reason.trim().to_string();
                                                                if reason.is_empty() {
                                                                    crate::components::app::toasts::show_error(
                                                                        t("Please enter a reason for the report."),
                                                                    );
                                                                    return;
                                                                }
                                                                spawn(async move {
                                                                    match topic_contract::report_post(
                                                                        owner, topic_id_value, Some(id), ReportReason::Other, reason,
                                                                    ).await {
                                                                        Ok(()) => {
                                                                            crate::components::app::toasts::show(
                                                                                t("Report submitted."),
                                                                            );
                                                                        }
                                                                        Err(e) => {
                                                                            crate::components::app::toasts::show_error(
                                                                                tf("Could not submit report: {err}", &[("err", &e)]),
                                                                            );
                                                                        }
                                                                    }
                                                                });
                                                            },
                                                        );
                                                    },
                                                    Ld { icon: LdFlag, size: 12 }
                                                }
                                            }
                                            if show_inline_mobile_edit || show_inline_mobile_delete || has_extra_mod_actions {
                                                div { class: "md:hidden flex items-center gap-1.5 text-xs ml-auto",
                                                    if show_inline_mobile_edit {
                                                        button {
                                                            r#type: "button",
                                                            class: "inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-accent hover:border-accent/50 transition-colors",
                                                            title: t("Edit"),
                                                            aria_label: t("Edit"),
                                                            onclick: {
                                                                let content_inline = content_for_edit_m.clone();
                                                                let imgs_inline = post_images_for_edit_m.clone();
                                                                move |_| {
                                                                    edit_reply.set(content_inline.clone());
                                                                    edit_post_orig_images.set(imgs_inline.clone());
                                                                    edit_post_attachments.set(attachments_from_images(&imgs_inline));
                                                                    edit_post_retire_blobs.set(false);
                                                                    editing_post.set(Some(id));
                                                                }
                                                            },
                                                            Ld { icon: LdPencil, size: 12 }
                                                        }
                                                    }
                                                    if show_inline_mobile_delete {
                                                        button {
                                                            r#type: "button",
                                                            class: "inline-flex items-center justify-center h-6 px-2 rounded-full border border-border bg-surface text-icon-danger hover:border-red-500/40 transition-colors",
                                                            title: t("Delete"),
                                                            aria_label: t("Delete"),
                                                            onclick: move |_| {
                                                                crate::components::confirm_modal::ask_confirm(
                                                                    t("Delete reply?"),
                                                                    t("Delete this reply? It will be moved to the forum trash."),
                                                                    t("Delete reply"),
                                                                    move || {
                                                                        spawn(async move {
                                                                            if let Err(message) = topic_contract::delete_post(
                                                                                owner, topic_id_value, part, id,
                                                                            ).await {
                                                                                if let Ok(mut err) = error.try_write() {
                                                                                    *err = Some(message.clone());
                                                                                }
                                                                                crate::components::app::toasts::show_error(message);
                                                                            }
                                                                        });
                                                                    },
                                                                );
                                                            },
                                                            Ld { icon: LdTrash2, size: 12 }
                                                        }
                                                    }
                                                    if has_extra_mod_actions {
                                                        div { class: "relative",
                                                            button {
                                                                r#type: "button",
                                                                class: "inline-flex items-center h-6 px-2 rounded-full bg-surface border border-border text-xs text-text-muted",
                                                                onclick: move |evt| {
                                                                    evt.stop_propagation();
                                                                    if *mobile_post_menu.peek() == Some(id) {
                                                                        mobile_post_menu.set(None);
                                                                    } else {
                                                                        mobile_post_menu.set(Some(id));
                                                                    }
                                                                },
                                                                {t("Mod ▾")}
                                                            }
                                                            if mobile_menu_open {
                                                                div {
                                                                    class: "fixed inset-0 z-20",
                                                                    onclick: move |evt| {
                                                                        evt.stop_propagation();
                                                                        mobile_post_menu.set(None);
                                                                    },
                                                                }
                                                                div { class: "absolute end-0 bottom-full mb-1 z-30 bg-panel border border-border rounded-lg shadow-lg p-1.5 flex flex-col gap-1 min-w-32 max-w-[calc(100vw-1rem)] text-xs",
                                                                    if pending && can_moderate {
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "text-left px-2 py-1 rounded hover:bg-surface text-icon-success",
                                                                            onclick: move |_| {
                                                                                mobile_post_menu.set(None);
                                                                                spawn(async move {
                                                                                    if let Err(message) = topic_contract::approve_post(
                                                                                        owner, topic_id_value, part, id, true,
                                                                                    ).await {
                                                                                        error.set(Some(message));
                                                                                    }
                                                                                });
                                                                            },
                                                                            {t("Approve")}
                                                                        }
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "text-left px-2 py-1 rounded hover:bg-surface text-icon-danger",
                                                                            onclick: move |_| {
                                                                                mobile_post_menu.set(None);
                                                                                spawn(async move {
                                                                                    if let Err(message) = topic_contract::approve_post(
                                                                                        owner, topic_id_value, part, id, false,
                                                                                    ).await {
                                                                                        error.set(Some(message));
                                                                                    }
                                                                                });
                                                                            },
                                                                            {t("Reject")}
                                                                        }
                                                                    }
                                                                    if mod_menu_edit {
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "text-left px-2 py-1 rounded hover:bg-surface text-text",
                                                                            onclick: {
                                                                                let content_mod = content_for_edit_m.clone();
                                                                                let imgs_mod = post_images_for_edit_mod.clone();
                                                                                move |_| {
                                                                                    mobile_post_menu.set(None);
                                                                                    edit_reply.set(content_mod.clone());
                                                                                    edit_post_orig_images.set(imgs_mod.clone());
                                                                                    edit_post_attachments.set(attachments_from_images(&imgs_mod));
                                                                                    edit_post_retire_blobs.set(false);
                                                                                    editing_post.set(Some(id));
                                                                                }
                                                                            },
                                                                            {t("Edit")}
                                                                        }
                                                                    }
                                                                    if is_owner && !has_poll {
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "text-left px-2 py-1 rounded hover:bg-surface text-accent",
                                                                            onclick: move |_| {
                                                                                mobile_post_menu.set(None);
                                                                                let owner = board_for_reply.owner_vk;
                                                                                let section = effective_section_id;
                                                                                let navigator = navigator_split_m;
                                                                                let board_id = split_board_m.clone();
                                                                                crate::components::confirm_modal::ask_confirm_with_input(
                                                                                    t("Split reply"),
                                                                                    t("Move this reply into a new topic."),
                                                                                    t("Split"),
                                                                                    t("New topic title"),
                                                                                    t("Topic title"),
                                                                                    move |title| {
                                                                                        let title = title.trim().to_string();
                                                                                        if title.is_empty() {
                                                                                            crate::components::app::toasts::show_error(
                                                                                                t("Please enter a title for the new topic."),
                                                                                            );
                                                                                            return;
                                                                                        }
                                                                                        spawn(async move {
                                                                                            match topic_contract::split_reply(
                                                                                                owner, topic_id_value, part, id, title, section,
                                                                                            ).await {
                                                                                                Ok(new_topic) => {
                                                                                                    navigator.push(Route::Topic {
                                                                                                        board_id,
                                                                                                        topic_id: bs58::encode(new_topic.as_bytes()).into_string(),
                                                                                                    });
                                                                                                }
                                                                                                Err(message) => {
                                                                                if let Ok(mut err) = error.try_write() {
                                                                                    *err = Some(message.clone());
                                                                                }
                                                                                crate::components::app::toasts::show_error(message);
                                                                            }
                                                                                            }
                                                                                        });
                                                                                    },
                                                                                );
                                                                            },
                                                                            {t("Split")}
                                                                        }
                                                                    }
                                                                    if mod_menu_delete {
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "text-left px-2 py-1 rounded hover:bg-surface text-icon-danger",
                                                                            onclick: move |_| {
                                                                                mobile_post_menu.set(None);
                                                                                crate::components::confirm_modal::ask_confirm(
                                                                                    t("Delete reply?"),
                                                                                    t("Delete this reply? It will be moved to the forum trash."),
                                                                                    t("Delete reply"),
                                                                                    move || {
                                                                                        spawn(async move {
                                                                                            if let Err(message) = topic_contract::delete_post(
                                                                                                owner, topic_id_value, part, id,
                                                                                            ).await {
                                                                                                if let Ok(mut err) = error.try_write() {
                                                                                                    *err = Some(message.clone());
                                                                                                }
                                                                                                crate::components::app::toasts::show_error(message);
                                                                                            }
                                                                                        });
                                                                                    },
                                                                                );
                                                                            },
                                                                            {t("Delete")}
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
                }
            }

            if banned {
                div { class: "bg-red-500/10 border border-red-500/30 rounded-xl p-4 text-sm text-icon-danger",
                    {t("You are banned from this forum. You can read the topic but not reply.")}
                }
            } else if suspended {
                div { class: "bg-amber-500/10 border border-amber-500/30 rounded-xl p-4 text-sm text-icon-warn",
                    {t("You are suspended. You can read the topic but not reply until the suspension ends.")}
                }
            }

            if let Some((ref dest_label, ref dest_href)) = merged_into_target {
                div { class: "bg-amber-500/10 border border-amber-500/30 rounded-xl p-4 text-sm text-icon-warn",
                    {t("This topic was merged into")}
                    " "
                    a {
                        href: "{dest_href}",
                        class: "underline font-medium hover:text-accent break-words",
                        "{dest_label}"
                    }
                    ". "
                    {t("Replies stay in the original contract.")}
                }
            }

            // Bottom reply pagination bar
            if total_reply_pages > 1 {
                TopicPaginationBar {
                    current_page: current_reply_page,
                    total_pages: total_reply_pages,
                    compact: false,
                    on_page: move |p| reply_page.set(p),
                }
            }

            // Bottom topic bar (Back link)
            div { class: "flex items-center justify-between gap-2 pt-1",
                button {
                    r#type: "button",
                    class: "text-xs sm:text-sm text-accent hover:underline font-medium",
                    onclick: {
                        let branch = branch.clone();
                        let nav = split_navigator;
                        move |_| {
                            if let Some(sec_id) = effective_section_id {
                                nav.push(Route::PostsInCategory {
                                    board_id: branch.clone(),
                                    category_id: bs58::encode(sec_id.as_bytes()).into_string(),
                                });
                            } else {
                                nav.push(Route::Posts {
                                    board_id: branch.clone(),
                                });
                            }
                        }
                    },
                    if let Some(ref sec_name) = back_section_name {
                        {tf("← Back to {section}", &[("section", sec_name)])}
                    } else {
                        {t("← Back to topics")}
                    }
                }
            }

            // Compact Quick Reply (isolated child component so typing never re-renders the thread)
            if can_reply_here {
                QuickReplyBox {
                    owner,
                    topic_id_value,
                    self_id,
                    reply,
                    attachments,
                    busy,
                    compose_open,
                    draft_save_seq,
                    pow_progress,
                    pow_cancel,
                    mention_dir_memo,
                    required_reply_pow_bits,
                    on_send: move |_| trigger_send_reply(),
                }
            }
            }
            crate::components::app::AppFooter {}
        }
    }
}

#[component]
fn QuickReplyBox(
    owner: fora_core::crypto::KeySetId,
    topic_id_value: MessageId,
    self_id: MemberId,
    mut reply: Signal<String>,
    attachments: Signal<Vec<ComposerAttachment>>,
    busy: Signal<bool>,
    mut compose_open: Signal<bool>,
    mut draft_save_seq: Signal<u64>,
    pow_progress: Signal<Option<crate::util::pow_miner::PowProgress>>,
    pow_cancel: Signal<Option<std::rc::Rc<std::cell::Cell<bool>>>>,
    mention_dir_memo: Memo<MentionDirectory>,
    required_reply_pow_bits: u8,
    on_send: EventHandler<()>,
) -> Element {
    let mut quick_preview = use_signal(|| false);
    let mut quick_reply_info_open = use_signal(|| false);

    use_drop(move || {
        if let Ok(text) = reply.try_peek() {
            let needs_update = BOARDS
                .peek()
                .map
                .get(&owner)
                .is_some_and(|board| board.topic_draft(&topic_id_value) != text.as_str());
            if needs_update {
                let text = text.clone();
                BOARDS.with_mut(|boards| {
                    if let Some(board) = boards.map.get_mut(&owner) {
                        board.set_topic_draft(topic_id_value, &text);
                    }
                });
            }
        }
    });

    rsx! {
        div { class: "mt-1 flex flex-col gap-2",
            if *quick_preview.read() {
                {
                    let qr_html = mention_dir_memo.read().render_html(&reply.read(), Some(self_id));
                    rsx! {
                        div { class: "border border-border/70 rounded-xl bg-panel px-3 py-2.5 text-sm",
                            div { class: "text-[11px] font-semibold text-text-muted mb-1", {t("Preview")} }
                            if qr_html.is_empty() {
                                p { class: "text-xs text-text-muted italic", {t("Nothing to preview yet.")} }
                            } else {
                                RichMessageBody {
                                    html: qr_html,
                                    images: Vec::new(),
                                    auto_load: true,
                                }
                            }
                        }
                    }
                }
            }
            textarea {
                id: "topic-quick-reply",
                name: "quick_reply",
                aria_label: t("Write a quick reply…"),
                class: "w-full min-h-[115px] px-3 py-2 bg-surface border border-border rounded-xl text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 focus:border-accent resize-y",
                dir: "auto",
                placeholder: t("Write a quick reply…"),
                rows: "4",
                value: "{reply}",
                oninput: move |event| {
                    let value = event.value();
                    reply.set(value);
                    let seq = draft_save_seq.peek().wrapping_add(1);
                    draft_save_seq.set(seq);
                    spawn(async move {
                        crate::util::sleep(std::time::Duration::from_millis(600)).await;
                        if *draft_save_seq.peek() == seq {
                            let latest = reply.peek().clone();
                            BOARDS.with_mut(|boards| {
                                if let Some(board) = boards.map.get_mut(&owner) {
                                    board.set_topic_draft(topic_id_value, &latest);
                                }
                            });
                            let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
                        }
                    });
                },
                onkeydown: move |event: KeyboardEvent| {
                    if event.key() == Key::Enter
                        && (event.modifiers().ctrl() || event.modifiers().meta())
                    {
                        event.prevent_default();
                        quick_preview.set(false);
                        on_send.call(());
                    }
                },
            }
            if *quick_reply_info_open.read() {
                div { class: "rounded-xl border border-border/70 bg-panel px-3 py-2 text-xs text-text-muted space-y-1.5",
                    p {
                        {t("With")}
                        " "
                        em { class: "text-text not-italic font-medium", {t("Quick Reply")} }
                        " "
                        {t("you can use Markdown and @mentions. Press")}
                        " "
                        kbd { class: "px-1 py-0.5 rounded bg-surface border border-border text-[11px] font-mono text-text", "Ctrl+Enter" }
                        " "
                        {t("to post.")}
                    }
                    button {
                        r#type: "button",
                        class: "text-xs text-accent hover:underline font-medium",
                        onclick: move |_| {
                            quick_reply_info_open.set(false);
                            compose_open.set(true);
                        },
                        {t("Need images or a poll? Open full Reply →")}
                    }
                }
            }
            if let Some(prog) = *pow_progress.read() {
                div { class: "rounded-xl border border-accent/40 bg-accent/10 p-2.5 space-y-1.5",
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
            div { class: "flex items-center justify-between gap-2 flex-wrap",
                div { class: "flex items-center gap-2 flex-wrap",
                    button {
                        r#type: "button",
                        class: "inline-flex items-center justify-center gap-1.5 h-8 sm:h-9 px-2.5 sm:px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text text-xs font-medium transition-colors",
                        title: t("Open full reply editor (images, poll, formatting)"),
                        onclick: move |_| compose_open.set(true),
                        Ld { icon: LdReply, size: 13 }
                        span { {t("Full editor")} }
                    }
                    if required_reply_pow_bits > 0 {
                        span {
                            class: "px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/30 text-[11px] text-icon-warn font-medium",
                            title: t("This discussion requires client-side Proof-of-Work to post a reply."),
                            {tf("Requires {bits}b PoW", &[("bits", &required_reply_pow_bits.to_string())])}
                        }
                    }
                }
                div { class: "flex items-center gap-2 ml-auto",
                    button {
                        r#type: "button",
                        class: if *quick_reply_info_open.read() {
                            "inline-flex items-center justify-center w-8 h-8 sm:w-9 sm:h-9 rounded-lg bg-accent/15 text-accent border border-accent/40 transition-colors"
                        } else {
                            "inline-flex items-center justify-center w-8 h-8 sm:w-9 sm:h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors"
                        },
                        title: t("Quick Reply info"),
                        aria_label: t("Quick Reply info"),
                        aria_expanded: "{quick_reply_info_open}",
                        onclick: move |_| {
                            let next = !*quick_reply_info_open.peek();
                            quick_reply_info_open.set(next);
                        },
                        Ld { icon: LdInfo, size: 15 }
                    }
                    button {
                        r#type: "button",
                        disabled: *busy.read()
                            || (reply.read().trim().is_empty()
                                && !attachments.read().iter().any(|att| {
                                    matches!(att.state, ComposerAttachmentState::Ready(_))
                                })),
                        class: "inline-flex items-center justify-center h-8 sm:h-9 px-4 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs sm:text-sm font-medium transition-colors",
                        onclick: move |_| {
                            quick_preview.set(false);
                            on_send.call(());
                        },
                        {if *busy.read() { t("Posting…") } else { t("Post") }}
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center justify-center h-8 sm:h-9 px-3 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text text-xs sm:text-sm font-medium transition-colors",
                        onclick: move |_| {
                            let next = !*quick_preview.peek();
                            quick_preview.set(next);
                        },
                        {if *quick_preview.read() { t("Hide Preview") } else { t("Preview") }}
                    }
                }
            }
        }
    }
}

fn topic_display_label(
    board_data: &crate::board_data::BoardData,
    id: MessageId,
    max_chars: usize,
) -> String {
    let title = board_data
        .board_state
        .topics
        .entry(&id)
        .and_then(|entry| topic_contract::read_text(board_data, &entry.entry.title))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match title {
        Some(raw) => {
            let mut chars = raw.chars();
            let clipped: String = chars.by_ref().take(max_chars).collect();
            if chars.next().is_some() {
                format!("{clipped}…")
            } else {
                clipped
            }
        }
        None => tf("Topic {id}", &[("id", &short_topic(id))]),
    }
}
