//! Shared rich composer & display widgets:
//! - `TopicThumb`: safe 48×48 thumbnail for topic list rows & owned-image picker
//! - `MarkdownToolbar`: B / I / </> / Link / Quote / List / H buttons
//! - `RichMessageBody`: renders Markdown + mentions + Before / inline `[img=n]` / After images
//! - `ImageComposerPanel`: full image attachment manager (upload, drag & drop,
//!   Ctrl+V paste, format mode, `Your images` reuse + Renew, width/placement/align,
//!   rotate ↺/↻, alt text, NSFW, and `[img=n]` insertion).

use crate::board_data::PendingUpload;
use crate::components::app::{BOARDS, CURRENT_BOARD, UPLOAD_PROGRESS};
use crate::components::conversation::image_attachment::ImageAttachment;
use crate::i18n::{t, tf};
use crate::util::image_processing::{prepare_image, transform, ImageMode, Transform};
use crate::util::images::{request_image, ImageStatus, IMAGES};
use dioxus::html::HasFileData;
use dioxus::prelude::*;
use fora_core::board_state::images::{ImageAlign, ImagePlacement, ImageRef};
use fora_core::board_state::message::MessageId;
use fora_core::crypto::KeySetId;
use fora_topic_core::MAX_IMAGES_PER_POST;
use wasm_bindgen::JsCast;

#[derive(Clone, Debug, PartialEq)]
pub enum ComposerAttachmentState {
    Uploading,
    Ready(ImageRef),
    Failed(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct AttachmentSource {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub animated: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ComposerAttachment {
    pub id: String,
    pub name: String,
    pub alt: String,
    pub nsfw: bool,
    pub source_bytes: Option<std::rc::Rc<AttachmentSource>>,
    pub state: ComposerAttachmentState,
}

impl ComposerAttachment {
    pub fn ready_image(&self) -> Option<ImageRef> {
        match &self.state {
            ComposerAttachmentState::Ready(img) => {
                let mut out = img.clone();
                out.alt = self.alt.clone();
                out.nsfw = self.nsfw;
                Some(out)
            }
            _ => None,
        }
    }
}

/// Small 48×48 thumbnail preview for topic rows and the `Your images` picker.
#[component]
pub fn TopicThumb(image: ImageRef) -> Element {
    let thumb = image.thumb.clone();
    let instance = image.instance;
    let image_sha256 = image.sha256;
    let nsfw = image.nsfw;
    let spoiler = is_spoiler_alt(&image.alt);
    let suppressed = use_memo({
        let thumb = thumb.clone();
        move || {
            if nsfw || spoiler {
                return true;
            }
            let Some(thumb) = thumb.as_ref() else {
                return true;
            };
            if crate::util::images::is_hash_blocked(&image_sha256)
                || crate::util::images::is_hash_blocked(&thumb.sha256)
            {
                return true;
            }
            let Some(key) = CURRENT_BOARD.read().owner_key else {
                return false;
            };
            BOARDS
                .read()
                .map
                .get(&key)
                .map(|board| {
                    board.board_state.image_retirements.is_retired(&instance)
                        || board
                            .board_state
                            .image_retirements
                            .is_hash_denied(&image_sha256)
                        || board
                            .board_state
                            .image_retirements
                            .is_hash_denied(&thumb.sha256)
                })
                .unwrap_or(false)
        }
    });
    let thumb_key = thumb.as_ref().map(|t| (t.instance, t.sha256));
    let mut cached_url = use_signal(|| None::<([u8; 32], String)>);
    use_drop(move || {
        if let Ok(guard) = cached_url.try_peek() {
            if let Some((_, url)) = guard.as_ref() {
                let _ = web_sys::Url::revoke_object_url(url);
            }
        }
    });
    use_effect(move || {
        if *suppressed.read() {
            return;
        }
        let Some((thumb_instance, thumb_sha256)) = thumb_key else {
            return;
        };
        if cached_url
            .peek()
            .as_ref()
            .is_some_and(|(inst, _)| *inst == thumb_instance)
        {
            return;
        }
        let maybe_url = IMAGES.read().get(&thumb_instance).and_then(|entry| {
            if let ImageStatus::Ready(bytes) = &entry.status {
                crate::util::images::image_object_url(bytes, "image/webp")
            } else {
                None
            }
        });
        if let Some(new_url) = maybe_url {
            if let Some((_, old_url)) = cached_url.write().replace((thumb_instance, new_url)) {
                let _ = web_sys::Url::revoke_object_url(&old_url);
            }
        } else {
            request_image(thumb_instance, thumb_sha256);
        }
    });

    if *suppressed.read() {
        return rsx! {};
    }
    let source = cached_url.read().as_ref().and_then(|(inst, url)| {
        thumb_key
            .filter(|(expected, _)| expected == inst)
            .map(|_| url.clone())
    });
    match source.as_ref() {
        Some(src) => rsx! {
            img {
                src: "{src}",
                alt: "",
                class: "w-12 h-12 rounded object-cover flex-shrink-0",
            }
        },
        None => rsx! {
            div { class: "w-12 h-12 rounded bg-surface border border-border flex-shrink-0" }
        },
    }
}

/// Classic Markdown formatting toolbar (`B`, `I`, `</>`, `Link`, `Quote`, `List`, `H`).
#[component]
pub fn MarkdownToolbar(textarea_id: String, mut text: Signal<String>) -> Element {
    let wrap = move |before: &'static str, after: &'static str| {
        let id = textarea_id.clone();
        move |_| {
            let v = crate::util::markdown_wrap(&id, before, after);
            if !v.is_empty() {
                text.set(v);
            }
        }
    };

    rsx! {
        div { class: "flex flex-wrap items-center gap-1",
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs font-bold bg-surface hover:bg-surface-hover rounded text-text",
                title: t("Bold"),
                onclick: wrap("**", "**"),
                "B"
            }
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs italic bg-surface hover:bg-surface-hover rounded text-text",
                title: t("Italic"),
                onclick: wrap("*", "*"),
                "I"
            }
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs bg-surface hover:bg-surface-hover rounded font-mono text-text",
                title: t("Inline code"),
                onclick: wrap("`", "`"),
                "</>"
            }
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs bg-surface hover:bg-surface-hover rounded text-text",
                title: t("Link"),
                onclick: wrap("[", "](https://)"),
                {t("Link")}
            }
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs bg-surface hover:bg-surface-hover rounded text-text",
                title: t("Quote"),
                onclick: wrap("> ", ""),
                {t("Quote")}
            }
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs bg-surface hover:bg-surface-hover rounded text-text",
                title: t("Bullet list"),
                onclick: wrap("- ", ""),
                {t("List")}
            }
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs font-semibold bg-surface hover:bg-surface-hover rounded text-text",
                title: t("Heading"),
                onclick: wrap("## ", ""),
                "H"
            }
            button {
                r#type: "button",
                class: "px-2 py-1 text-xs bg-surface hover:bg-surface-hover rounded text-text",
                title: t("Spoiler"),
                onclick: wrap("||", "||"),
                {t("Spoiler")}
            }
        }
    }
}

/// Split rendered HTML around `[img=N]` tags (1-based) so inline images render
/// right where the author placed them, while remaining `Before`/`After` images
/// appear above or below the text.
#[component]
pub fn RichMessageBody(
    html: String,
    images: Vec<ImageRef>,
    #[props(default)] auto_load: bool,
    #[props(default)] extra_class: String,
) -> Element {
    let (segments, used_inline) = split_html_image_segments(&html, images.len());

    let before_images: Vec<(usize, ImageRef)> = images
        .iter()
        .enumerate()
        .filter(|(idx, img)| !used_inline[*idx] && img.placement == ImagePlacement::Before)
        .map(|(idx, img)| (idx, img.clone()))
        .collect();
    let after_images: Vec<(usize, ImageRef)> = images
        .iter()
        .enumerate()
        .filter(|(idx, img)| !used_inline[*idx] && img.placement != ImagePlacement::Before)
        .map(|(idx, img)| (idx, img.clone()))
        .collect();

    let align_class = |align: ImageAlign| match align {
        ImageAlign::Left => "flex justify-start",
        ImageAlign::Right => "flex justify-end",
        ImageAlign::Center => "flex justify-center",
    };

    rsx! {
        div { class: "{extra_class} space-y-2",
            if !before_images.is_empty() {
                div { class: "flex flex-col gap-2",
                    for (idx, img) in before_images {
                        {
                            let align = align_class(img.align);
                            let inst_key = bs58::encode(&img.instance).into_string();
                            rsx! {
                                div { key: "before-{idx}-{inst_key}", class: "{align}",
                                    ImageAttachment {
                                        key: "{inst_key}",
                                        image: img,
                                        auto_load,
                                        gallery: images.clone(),
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for (seg_idx, seg) in segments.into_iter().enumerate() {
                match seg {
                    Segment::Html(chunk) => rsx! {
                        div {
                            key: "seg-html-{seg_idx}",
                            class: "prose-message text-text",
                            dangerous_inner_html: "{chunk}",
                        }
                    },
                    Segment::Image(img_idx) => {
                        let img = images[img_idx].clone();
                        let align = align_class(img.align);
                        let inst_key = bs58::encode(&img.instance).into_string();
                        rsx! {
                            div { key: "seg-img-{seg_idx}-{inst_key}", class: "{align}",
                                ImageAttachment {
                                    key: "{inst_key}",
                                    image: img,
                                    auto_load,
                                    gallery: images.clone(),
                                }
                            }
                        }
                    }
                }
            }
            if !after_images.is_empty() {
                div { class: "flex flex-col gap-2",
                    for (idx, img) in after_images {
                        {
                            let align = align_class(img.align);
                            let inst_key = bs58::encode(&img.instance).into_string();
                            rsx! {
                                div { key: "after-{idx}-{inst_key}", class: "{align}",
                                    ImageAttachment {
                                        key: "{inst_key}",
                                        image: img,
                                        auto_load,
                                        gallery: images.clone(),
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

#[derive(Debug, PartialEq, Eq)]
enum Segment {
    Html(String),
    Image(usize),
}

/// Split rendered HTML around `[img=N]` markers (1-based) while skipping markers
/// inside HTML `<...>` tags/attributes, `<code>...</code>`, `<pre>...</pre>`,
/// and `<a ...>...</a>` blocks so links and code spans are never corrupted.
fn split_html_image_segments(html: &str, image_count: usize) -> (Vec<Segment>, Vec<bool>) {
    let mut used_inline = vec![false; image_count];
    let mut segments: Vec<Segment> = Vec::new();
    if html.is_empty() {
        return (segments, used_inline);
    }

    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut chunk_start = 0usize;
    let mut skip_depth = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            let mut quote: Option<u8> = None;
            while j < bytes.len() {
                let b = bytes[j];
                match quote {
                    Some(q) => {
                        if b == q {
                            quote = None;
                        }
                    }
                    None => {
                        if b == b'"' || b == b'\'' {
                            quote = Some(b);
                        } else if b == b'>' {
                            break;
                        }
                    }
                }
                j += 1;
            }
            if j >= bytes.len() {
                // Unclosed tag: keep the rest as literal HTML.
                break;
            }
            let inner = html[i + 1..j].trim();
            let is_closing = inner.starts_with('/');
            let is_self_closing = !is_closing && inner.ends_with('/');
            let after_slash = if is_closing {
                inner[1..].trim_start()
            } else {
                inner
            };
            let name_end = after_slash
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric())
                .count();
            let tag_name = &after_slash[..name_end];
            let is_skip_tag = tag_name.eq_ignore_ascii_case("code")
                || tag_name.eq_ignore_ascii_case("pre")
                || tag_name.eq_ignore_ascii_case("a");
            if is_skip_tag && !is_self_closing {
                if is_closing {
                    skip_depth = skip_depth.saturating_sub(1);
                } else {
                    skip_depth += 1;
                }
            }
            i = j + 1;
            continue;
        }

        if skip_depth == 0 && html[i..].starts_with("[img=") {
            let after_tag = &html[i + 5..];
            if let Some(end) = after_tag.find(']') {
                let num_str = &after_tag[..end];
                if !num_str.is_empty() && num_str.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(num) = num_str.parse::<usize>() {
                        if num >= 1 && num <= image_count {
                            if chunk_start < i {
                                segments.push(Segment::Html(html[chunk_start..i].to_string()));
                            }
                            used_inline[num - 1] = true;
                            segments.push(Segment::Image(num - 1));
                            i = i + 5 + end + 1;
                            chunk_start = i;
                            continue;
                        }
                    }
                }
            }
            i += 5;
            continue;
        }

        i += html[i..].chars().next().map_or(1, char::len_utf8);
    }

    if chunk_start < html.len() {
        segments.push(Segment::Html(html[chunk_start..].to_string()));
    }

    (segments, used_inline)
}

pub fn open_file_input(input_id: &str) {
    if let Some(document) = web_sys::window().and_then(|window| window.document()) {
        if let Some(element) = document.get_element_by_id(input_id) {
            if let Ok(input) = element.dyn_into::<web_sys::HtmlInputElement>() {
                input.click();
            }
        }
    }
}

pub fn selected_files_from(input_id: &str) -> Option<Vec<web_sys::File>> {
    let document = web_sys::window()?.document()?;
    let input = document
        .get_element_by_id(input_id)?
        .dyn_into::<web_sys::HtmlInputElement>()
        .ok()?;
    let files = input.files()?;
    let list: Vec<web_sys::File> = (0..files.length())
        .filter_map(|index| files.get(index))
        .collect();
    input.set_value("");
    Some(list)
}

/// Run an upload for an existing `PendingUpload` record, updating `UPLOAD_PROGRESS`,
/// `owned_images`, `pending_uploads`, and the matching `ComposerAttachment` slot.
pub fn run_upload_record(
    owner: KeySetId,
    record: PendingUpload,
    mut attachments: Signal<Vec<ComposerAttachment>>,
    preserve_layout: Option<(u16, ImagePlacement, ImageAlign)>,
) {
    let Some(board_data) = BOARDS.read().map.get(&owner).cloned() else {
        let id = record.id.clone();
        attachments.with_mut(|list| {
            if let Some(slot) = list.iter_mut().find(|item| item.id == id) {
                slot.state = ComposerAttachmentState::Failed(t("Forum is not loaded."));
            }
        });
        return;
    };
    let id = record.id.clone();
    let src_copy = std::rc::Rc::new(AttachmentSource {
        bytes: record.bytes.clone(),
        mime: record.mime.clone(),
        width: record.width,
        height: record.height,
        animated: record.animated,
    });
    spawn(async move {
        let progress_id = id.clone();
        let progress = move |done: usize, total: usize| {
            UPLOAD_PROGRESS
                .write()
                .insert(progress_id.clone(), (done, total));
        };
        let result =
            crate::util::uploads::upload_pending(&board_data, &record, Some(&progress)).await;
        UPLOAD_PROGRESS.write().remove(&id);
        match result {
            Ok((mut image, copy)) => {
                if let Some((display, placement, align)) = preserve_layout {
                    image.display = display;
                    image.placement = placement;
                    image.align = align;
                }
                if let Some(copy) = copy {
                    crate::util::owned_images::record(&image, copy);
                }
                crate::util::pending_uploads::mark_uploaded(owner, &id, image.clone());
                attachments.with_mut(|list| {
                    if let Some(slot) = list.iter_mut().find(|item| item.id == id) {
                        slot.source_bytes = Some(src_copy);
                        slot.state = ComposerAttachmentState::Ready(image);
                    }
                });
            }
            Err(err) => {
                attachments.with_mut(|list| {
                    if let Some(slot) = list.iter_mut().find(|item| item.id == id) {
                        slot.source_bytes = Some(src_copy);
                        slot.state = ComposerAttachmentState::Failed(err);
                    }
                });
            }
        }
    });
}

/// Restore persisted pending uploads for `owner` when a composer opens with an
/// empty attachment list, resuming any entries that have not finished uploading.
pub fn restore_pending_uploads(
    owner: KeySetId,
    mut attachments: Signal<Vec<ComposerAttachment>>,
) {
    if !attachments.peek().is_empty() {
        return;
    }
    let records = crate::util::pending_uploads::list_for(owner);
    if records.is_empty() {
        return;
    }
    let mut restored = Vec::new();
    let mut to_upload = Vec::new();
    for record in records.into_iter().take(MAX_IMAGES_PER_POST) {
        let src = if record.bytes.is_empty() {
            None
        } else {
            Some(std::rc::Rc::new(AttachmentSource {
                bytes: record.bytes.clone(),
                mime: record.mime.clone(),
                width: record.width,
                height: record.height,
                animated: record.animated,
            }))
        };
        if let Some(image) = record.image.clone() {
            restored.push(ComposerAttachment {
                id: record.id,
                name: record.name,
                alt: record.alt,
                nsfw: record.nsfw,
                source_bytes: src,
                state: ComposerAttachmentState::Ready(image),
            });
        } else {
            restored.push(ComposerAttachment {
                id: record.id.clone(),
                name: record.name.clone(),
                alt: record.alt.clone(),
                nsfw: record.nsfw,
                source_bytes: src,
                state: ComposerAttachmentState::Uploading,
            });
            to_upload.push(record);
        }
    }
    attachments.with_mut(|list| list.extend(restored));
    for record in to_upload {
        run_upload_record(owner, record, attachments, None);
    }
}

pub fn upload_files(
    files: Vec<web_sys::File>,
    owner: KeySetId,
    section_id: Option<MessageId>,
    mode: ImageMode,
    attachments: Signal<Vec<ComposerAttachment>>,
    next_id: Signal<u64>,
) {
    upload_files_with_dedup(files, owner, section_id, mode, attachments, next_id, None);
}

fn upload_files_with_dedup(
    files: Vec<web_sys::File>,
    owner: KeySetId,
    section_id: Option<MessageId>,
    mode: ImageMode,
    mut attachments: Signal<Vec<ComposerAttachment>>,
    mut next_id: Signal<u64>,
    dup_notices: Option<Signal<Vec<(String, Vec<crate::util::media_dedup::MediaDuplicateHit>)>>>,
) {
    let Some(board_data) = BOARDS.read().map.get(&owner).cloned() else {
        return;
    };
    let is_private = board_data.board_state.configuration.configuration.privacy_mode
        == fora_core::board_state::privacy::PrivacyMode::Private;
    let secret = board_data.image_upload_secret(section_id.as_ref(), None);
    let now = crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);

    for file in files {
        if attachments.read().len() >= MAX_IMAGES_PER_POST {
            break;
        }
        let counter = *next_id.peek();
        let id = format!("img-{now}-{counter}");
        next_id.set(counter + 1);
        let name = file.name();
        attachments.with_mut(|list| {
            list.push(ComposerAttachment {
                id: id.clone(),
                name: name.clone(),
                alt: name.clone(),
                nsfw: false,
                source_bytes: None,
                state: ComposerAttachmentState::Uploading,
            });
        });
        let dup_sig = dup_notices;
        spawn(async move {
            match prepare_image(&file, mode).await {
                Ok(prepared) => {
                    let sha = crate::util::media_dedup::sha256_bytes(&prepared.bytes);
                    let hits = crate::util::media_dedup::find_media_duplicates(
                        sha,
                        Some((owner, is_private)),
                        None,
                    );
                    let reusable_img = hits
                        .iter()
                        .find_map(|h| h.reusable_image_ref.clone());
                    if !hits.is_empty() {
                        if let Some(mut sig) = dup_sig {
                            sig.with_mut(|list| {
                                list.retain(|(n, _)| n != &name);
                                list.push((name.clone(), hits.clone()));
                            });
                        }
                    }
                    if let Some(existing_img) = reusable_img {
                        let src_copy = std::rc::Rc::new(AttachmentSource {
                            bytes: prepared.bytes,
                            mime: prepared.mime,
                            width: prepared.width,
                            height: prepared.height,
                            animated: prepared.animated,
                        });
                        attachments.with_mut(|list| {
                            if let Some(slot) = list.iter_mut().find(|item| item.id == id) {
                                slot.source_bytes = Some(src_copy);
                                slot.state = ComposerAttachmentState::Ready(existing_img);
                            }
                        });
                        crate::components::app::toasts::show(t(
                            "Reused existing file on Freenet (instant, no re-upload).",
                        ));
                        return;
                    }
                    let record = PendingUpload {
                        id: id.clone(),
                        name: name.clone(),
                        alt: name.clone(),
                        nsfw: false,
                        mime: prepared.mime,
                        width: prepared.width,
                        height: prepared.height,
                        animated: prepared.animated,
                        bytes: prepared.bytes,
                        secret,
                        image: None,
                    };
                    crate::util::pending_uploads::upsert(owner, record.clone());
                    run_upload_record(owner, record, attachments, None);
                }
                Err(err) => {
                    attachments.with_mut(|list| {
                        if let Some(slot) = list.iter_mut().find(|item| item.id == id) {
                            slot.state = ComposerAttachmentState::Failed(err);
                        }
                    });
                }
            }
        });
    }
}

/// Upload a mixed list of image and video files from the picker or drag-and-drop.
/// Images use `fora-blob` (`upload_files`); supported videos (`WebM`, `MP4`, `M4V`,
/// `OGV`, `MOV`) upload via `fora-file-contract` (1 MiB chunks up to 20 MiB) and
/// append a `[fora-file:...]` token directly into `body_text`.
#[allow(clippy::too_many_arguments)]
fn upload_media_files(
    files: Vec<web_sys::File>,
    owner: KeySetId,
    section_id: Option<MessageId>,
    mode: ImageMode,
    attachments: Signal<Vec<ComposerAttachment>>,
    next_id: Signal<u64>,
    mut body_text: Signal<String>,
    mut video_progress: Signal<Option<String>>,
    mut dup_notices: Signal<Vec<(String, Vec<crate::util::media_dedup::MediaDuplicateHit>)>>,
) {
    let is_private = BOARDS
        .peek()
        .map
        .get(&owner)
        .is_some_and(|b| {
            b.board_state.configuration.configuration.privacy_mode
                == fora_core::board_state::privacy::PrivacyMode::Private
        });
    let mut image_files = Vec::new();
    let mut video_files = Vec::new();
    for file in files {
        let fname = file.name();
        let fmime = file.type_();
        if crate::components::app::file_contract::is_video_declared(&fname, &fmime) {
            video_files.push(file);
        } else {
            image_files.push(file);
        }
    }
    if !image_files.is_empty() {
        upload_files_with_dedup(
            image_files,
            owner,
            section_id,
            mode,
            attachments,
            next_id,
            Some(dup_notices),
        );
    }
    for file in video_files {
        let fname = file.name();
        let fmime = file.type_();
        video_progress.set(Some(t("Uploading video…")));
        spawn(async move {
            match crate::util::image_processing::read_file_bytes(&file).await {
                Ok(bytes) => {
                    let Some(verified_vid_mime) =
                        crate::components::app::file_contract::detect_video_mime_from_bytes(
                            &fname, &bytes,
                        )
                    else {
                        crate::components::app::toasts::show_error(t(
                            "Unrecognized or corrupted video file. Supported inline videos: WebM, MP4, M4V, OGV, MOV.",
                        ));
                        video_progress.set(None);
                        return;
                    };
                    let sha = crate::util::media_dedup::sha256_bytes(&bytes);
                    let hits = crate::util::media_dedup::find_media_duplicates(
                        sha,
                        Some((owner, is_private)),
                        None,
                    );
                    let reusable_file = hits.iter().find_map(|h| h.reusable_file.clone());
                    if !hits.is_empty() {
                        dup_notices.with_mut(|list| {
                            list.retain(|(n, _)| n != &fname);
                            list.push((fname.clone(), hits.clone()));
                        });
                    }
                    let thumb_webp =
                        crate::components::app::file_contract::generate_video_thumbnail_webp(
                            &bytes,
                            verified_vid_mime,
                        )
                        .await
                        .map(|(tbytes, _, _)| tbytes);

                    if let Some((existing_att, existing_thumb)) = reusable_file {
                        let final_thumb = if existing_thumb.is_some() {
                            existing_thumb
                        } else if let Some(tbytes) = thumb_webp {
                            crate::components::app::file_contract::upload_file_attachment(
                                owner,
                                "thumb.webp".to_string(),
                                "application/octet-stream".to_string(),
                                tbytes,
                                |_, _| {},
                            )
                            .await
                            .ok()
                        } else {
                            None
                        };
                        let token = if final_thumb.is_some() {
                            crate::components::app::file_contract::encode_file_token_full(
                                &existing_att,
                                final_thumb.as_ref(),
                                false,
                            )
                        } else {
                            crate::components::app::file_contract::encode_file_token(&existing_att)
                        };
                        body_text.with_mut(|cur| {
                            if !cur.is_empty() && !cur.ends_with('\n') {
                                cur.push('\n');
                            }
                            cur.push_str(&token);
                        });
                        crate::components::app::toasts::show(t(
                            "Reused existing file on Freenet (instant, no re-upload).",
                        ));
                        video_progress.set(None);
                        return;
                    }

                    match crate::components::app::file_contract::upload_file_attachment(
                        owner,
                        fname,
                        fmime,
                        bytes,
                        move |done, total| {
                            video_progress.set(Some(tf(
                                "Uploading video ({done}/{total})…",
                                &[("done", &done.to_string()), ("total", &total.to_string())],
                            )));
                        },
                    )
                    .await
                    {
                        Ok(att) => {
                            let thumb_ref = if let Some(tbytes) = thumb_webp {
                                crate::components::app::file_contract::upload_file_attachment(
                                    owner,
                                    "thumb.webp".to_string(),
                                    "application/octet-stream".to_string(),
                                    tbytes,
                                    |_, _| {},
                                )
                                .await
                                .ok()
                            } else {
                                None
                            };
                            let token = if thumb_ref.is_some() {
                                crate::components::app::file_contract::encode_file_token_full(
                                    &att,
                                    thumb_ref.as_ref(),
                                    false,
                                )
                            } else {
                                crate::components::app::file_contract::encode_file_token(&att)
                            };
                            body_text.with_mut(|cur| {
                                if !cur.is_empty() && !cur.ends_with('\n') {
                                    cur.push('\n');
                                }
                                cur.push_str(&token);
                            });
                            crate::components::app::toasts::show(t(
                                "Video attached. Note: videos recorded on phones may retain container metadata.",
                            ));
                        }
                        Err(err) => crate::components::app::toasts::show_error(err),
                    }
                }
                Err(err) => crate::components::app::toasts::show_error(err),
            }
            video_progress.set(None);
        });
    }
}

/// Convert a Dioxus dropped `FileData` into a `web_sys::File` for `upload_files`.
async fn file_from_data(data: &dioxus::html::FileData) -> Option<web_sys::File> {
    let bytes = data.read_bytes().await.ok()?;
    let mime = data.content_type().unwrap_or_else(|| "image/png".to_string());
    let array = js_sys::Uint8Array::from(bytes.as_ref());
    let parts = js_sys::Array::new();
    parts.push(&array.buffer());
    let blob_options = web_sys::BlobPropertyBag::new();
    blob_options.set_type(&mime);
    let blob =
        web_sys::Blob::new_with_buffer_source_sequence_and_options(&parts, &blob_options).ok()?;
    let blobs = js_sys::Array::new();
    blobs.push(&blob);
    let file_options = web_sys::FilePropertyBag::new();
    file_options.set_type(&mime);
    web_sys::File::new_with_blob_sequence_and_options(&blobs.into(), &data.name(), &file_options)
        .ok()
}

/// Guard returned by [`install_paste_listener`]; removes the `paste` listener
/// from `window` automatically when the owning component unmounts.
#[cfg(target_arch = "wasm32")]
pub struct PasteListenerGuard {
    closure: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::ClipboardEvent)>,
}

#[cfg(target_arch = "wasm32")]
impl Drop for PasteListenerGuard {
    fn drop(&mut self) {
        if let Some(window) = web_sys::window() {
            let _ = window.remove_event_listener_with_callback(
                "paste",
                self.closure.as_ref().unchecked_ref(),
            );
        }
    }
}

/// Extract image files from a browser `ClipboardEvent` (`items` first, with
/// `files` fallback for Safari/Firefox or file-manager copies).
#[cfg(target_arch = "wasm32")]
pub fn extract_clipboard_images(evt: &web_sys::ClipboardEvent) -> Vec<web_sys::File> {
    let Some(data) = evt.clipboard_data() else {
        return Vec::new();
    };
    let mut files = Vec::new();
    let items = data.items();
    for i in 0..items.length() {
        if let Some(item) = items.get(i) {
            if item.kind() == "file" && item.type_().starts_with("image/") {
                if let Ok(Some(file)) = item.get_as_file() {
                    files.push(file);
                }
            }
        }
    }
    if files.is_empty() {
        if let Some(file_list) = data.files() {
            for i in 0..file_list.length() {
                if let Some(file) = file_list.get(i) {
                    if file.type_().starts_with("image/") {
                        files.push(file);
                    }
                }
            }
        }
    }
    files
}

/// Read raw bytes, normalized filename, and MIME type from a browser `web_sys::File`.
#[cfg(target_arch = "wasm32")]
pub async fn read_web_file_bytes(
    file: web_sys::File,
) -> Result<(String, String, Vec<u8>), String> {
    let mime = file.type_();
    let mut name = file.name();
    if name.trim().is_empty() {
        let ext = match mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "image/jpeg" | "image/jpg" => "jpg",
            "image/webp" => "webp",
            "image/gif" => "gif",
            "image/avif" => "avif",
            _ => "png",
        };
        name = format!("clipboard-image.{ext}");
    }
    let promise = file.array_buffer();
    let val = wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(|_| "Could not read pasted image from clipboard.".to_string())?;
    let bytes = js_sys::Uint8Array::new(&val).to_vec();
    Ok((name, mime, bytes))
}

/// Install a `window` `paste` listener that invokes `on_files` inside the current
/// Dioxus scope whenever one or more image files are pasted. Calls `prevent_default()`
/// only when `on_files` returns `true` (consumed). Automatically removed on drop.
#[cfg(target_arch = "wasm32")]
pub fn install_window_image_paste_listener(
    mut on_files: impl FnMut(Vec<web_sys::File>) -> bool + 'static,
) -> Option<std::rc::Rc<PasteListenerGuard>> {
    use wasm_bindgen::closure::Closure;
    let window = web_sys::window()?;
    let runtime = dioxus::core::Runtime::current();
    let scope_id = dioxus::core::current_scope_id();
    let closure = Closure::wrap(Box::new(move |evt: web_sys::ClipboardEvent| {
        let files = extract_clipboard_images(&evt);
        if files.is_empty() {
            return;
        }
        let mut handled = false;
        runtime.in_scope(scope_id, || {
            handled = on_files(files);
        });
        if handled {
            evt.prevent_default();
        }
    }) as Box<dyn FnMut(web_sys::ClipboardEvent)>);
    let _ = window.add_event_listener_with_callback("paste", closure.as_ref().unchecked_ref());
    Some(std::rc::Rc::new(PasteListenerGuard { closure }))
}

/// Install a `paste` listener on the window while a composer modal is open (or
/// when `auto_open_ready` allows auto-opening the reply composer) so `Ctrl+V`
/// with an image on the clipboard attaches it automatically.
#[cfg(target_arch = "wasm32")]
pub fn install_paste_listener(
    mut active: Signal<bool>,
    auto_open_ready: Option<Signal<bool>>,
    fallback_owner: KeySetId,
    section_id: Signal<Option<MessageId>>,
    image_mode: Signal<ImageMode>,
    attachments: Signal<Vec<ComposerAttachment>>,
    next_id: Signal<u64>,
) -> Option<std::rc::Rc<PasteListenerGuard>> {
    install_window_image_paste_listener(move |files| {
        let is_active = active.try_peek().map(|v| *v).unwrap_or(false);
        let can_auto_open = !is_active
            && auto_open_ready
                .and_then(|sig| sig.try_peek().ok().map(|v| *v))
                .unwrap_or(false);
        if !is_active && !can_auto_open {
            return false;
        }
        let owner = crate::components::app::CURRENT_BOARD
            .peek()
            .owner_key
            .unwrap_or(fallback_owner);
        let sec = section_id.try_peek().map(|v| *v).unwrap_or(None);
        let images_allowed = BOARDS.peek().map.get(&owner).is_some_and(|b| {
            !b.spectator
                && b.may_write_content()
                && b.board_state.configuration.configuration.images_per_message() > 0
                && sec
                    .and_then(|id| b.board_state.sections.section(&id))
                    .map(|s| s.images_allowed)
                    .unwrap_or(true)
        });
        if !images_allowed {
            return false;
        }
        if can_auto_open {
            active.set(true);
        }
        let mode = image_mode
            .try_peek()
            .map(|v| *v)
            .unwrap_or(ImageMode::StripMetadata);
        upload_files(files, owner, sec, mode, attachments, next_id);
        true
    })
}

#[derive(Clone, Debug, PartialEq)]
struct CropSource {
    id: String,
    name: String,
    source: std::rc::Rc<AttachmentSource>,
    width: u32,
    height: u32,
}

/// Prefix stored inside `ImageRef::alt` to mark a forum image as a click-to-reveal
/// spoiler without changing `ImageRef` wire bytes or re-keying contracts.
pub const FORUM_IMAGE_SPOILER_PREFIX: &str = "[SPOILER] ";

/// Returns `true` when an `ImageRef::alt` string carries the `[SPOILER]` marker.
pub fn is_spoiler_alt(alt: &str) -> bool {
    let trimmed = alt.trim_start();
    trimmed
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("[spoiler]"))
}

/// Strip the `[SPOILER]` prefix (and any immediately following spaces) from an
/// `ImageRef::alt` string for clean display and editing.
pub fn strip_spoiler_alt(alt: &str) -> &str {
    let trimmed = alt.trim_start();
    if trimmed
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("[spoiler]"))
    {
        trimmed[9..].trim_start()
    } else {
        alt
    }
}

/// Apply or remove the `[SPOILER]` marker on an `ImageRef::alt` string.
pub fn set_spoiler_alt(alt: &str, spoiler: bool) -> String {
    let clean = strip_spoiler_alt(alt).trim();
    if spoiler {
        if clean.is_empty() {
            "[SPOILER]".to_string()
        } else {
            format!("{FORUM_IMAGE_SPOILER_PREFIX}{clean}")
        }
    } else {
        clean.to_string()
    }
}

/// Returns `true` if a file's declared MIME type or filename extension matches
/// one of Fora's supported raster image formats (excluding SVG, which is routed
/// as a generic downloadable file attachment for safety).
pub fn is_raster_image_declared(filename: &str, mime: &str) -> bool {
    let m = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if m.starts_with("image/") && m != "image/svg+xml" {
        return true;
    }
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "png"
            | "apng"
            | "jpg"
            | "jpeg"
            | "webp"
            | "gif"
            | "avif"
            | "heic"
            | "heif"
            | "jxl"
            | "bmp"
            | "ico"
    )
}

/// Guard returned by [`install_window_file_drop_listener`]; removes all drag/drop
/// listeners from `window` automatically when the owning component unmounts.
#[cfg(target_arch = "wasm32")]
pub struct FileDropListenerGuard {
    on_enter: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::DragEvent)>,
    on_over: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::DragEvent)>,
    on_leave: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::DragEvent)>,
    on_drop: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::DragEvent)>,
}

#[cfg(target_arch = "wasm32")]
impl Drop for FileDropListenerGuard {
    fn drop(&mut self) {
        if let Some(window) = web_sys::window() {
            let _ = window.remove_event_listener_with_callback(
                "dragenter",
                self.on_enter.as_ref().unchecked_ref(),
            );
            let _ = window.remove_event_listener_with_callback(
                "dragover",
                self.on_over.as_ref().unchecked_ref(),
            );
            let _ = window.remove_event_listener_with_callback(
                "dragleave",
                self.on_leave.as_ref().unchecked_ref(),
            );
            let _ = window.remove_event_listener_with_callback(
                "drop",
                self.on_drop.as_ref().unchecked_ref(),
            );
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn data_transfer_has_files(dt: &web_sys::DataTransfer) -> bool {
    let types = dt.types();
    for i in 0..types.length() {
        if let Some(s) = types.get(i).as_string() {
            if s.eq_ignore_ascii_case("files") {
                return true;
            }
        }
    }
    false
}

#[cfg(target_arch = "wasm32")]
pub fn extract_drag_files(evt: &web_sys::DragEvent) -> Vec<web_sys::File> {
    let Some(data) = evt.data_transfer() else {
        return Vec::new();
    };
    let mut files = Vec::new();
    if let Some(file_list) = data.files() {
        for i in 0..file_list.length() {
            if let Some(file) = file_list.get(i) {
                files.push(file);
            }
        }
    }
    if files.is_empty() {
        let items = data.items();
        for i in 0..items.length() {
            if let Some(item) = items.get(i) {
                if item.kind() == "file" {
                    if let Ok(Some(file)) = item.get_as_file() {
                        files.push(file);
                    }
                }
            }
        }
    }
    files
}

/// Install window-level `dragenter`/`dragover`/`dragleave`/`drop` listeners for
/// OS file drops (ignoring internal text/link/image drags). Sets `dragging_files`
/// while a file is dragged over the viewport and invokes `on_files` inside the
/// owning Dioxus scope on drop. Automatically cleaned up when dropped.
#[cfg(target_arch = "wasm32")]
pub fn install_window_file_drop_listener(
    mut dragging_files: Signal<bool>,
    can_accept: impl Fn() -> bool + 'static,
    on_files: impl FnMut(Vec<web_sys::File>) -> bool + 'static,
) -> Option<std::rc::Rc<FileDropListenerGuard>> {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use wasm_bindgen::closure::Closure;

    let window = web_sys::window()?;
    let runtime = dioxus::core::Runtime::current();
    let scope_id = dioxus::core::current_scope_id();
    let depth = Rc::new(Cell::new(0u32));
    let can_accept = Rc::new(can_accept);
    let on_files = Rc::new(RefCell::new(on_files));

    let on_enter = {
        let depth = depth.clone();
        let can_accept = can_accept.clone();
        let runtime = runtime.clone();
        Closure::wrap(Box::new(move |evt: web_sys::DragEvent| {
            let Some(dt) = evt.data_transfer() else {
                return;
            };
            if !data_transfer_has_files(&dt) {
                return;
            }
            let mut ok = false;
            runtime.in_scope(scope_id, || {
                ok = can_accept();
                if ok {
                    depth.set(depth.get().saturating_add(1));
                    if !*dragging_files.peek() {
                        dragging_files.set(true);
                    }
                }
            });
            if ok {
                evt.prevent_default();
            }
        }) as Box<dyn FnMut(web_sys::DragEvent)>)
    };

    let on_over = {
        let can_accept = can_accept.clone();
        let runtime = runtime.clone();
        Closure::wrap(Box::new(move |evt: web_sys::DragEvent| {
            let Some(dt) = evt.data_transfer() else {
                return;
            };
            if !data_transfer_has_files(&dt) {
                return;
            }
            let mut ok = false;
            runtime.in_scope(scope_id, || {
                ok = can_accept();
                if ok && !*dragging_files.peek() {
                    dragging_files.set(true);
                }
            });
            if ok {
                evt.prevent_default();
                dt.set_drop_effect("copy");
            }
        }) as Box<dyn FnMut(web_sys::DragEvent)>)
    };

    let on_leave = {
        let depth = depth.clone();
        let runtime = runtime.clone();
        Closure::wrap(Box::new(move |evt: web_sys::DragEvent| {
            let left_window = evt.related_target().is_none();
            let next = if left_window {
                0
            } else {
                depth.get().saturating_sub(1)
            };
            depth.set(next);
            if next == 0 {
                runtime.in_scope(scope_id, || {
                    if *dragging_files.peek() {
                        dragging_files.set(false);
                    }
                });
            }
        }) as Box<dyn FnMut(web_sys::DragEvent)>)
    };

    let on_drop = {
        let depth = depth.clone();
        let can_accept = can_accept.clone();
        let on_files = on_files.clone();
        let runtime = runtime.clone();
        Closure::wrap(Box::new(move |evt: web_sys::DragEvent| {
            depth.set(0);
            runtime.in_scope(scope_id, || {
                if *dragging_files.peek() {
                    dragging_files.set(false);
                }
            });
            let Some(dt) = evt.data_transfer() else {
                return;
            };
            if !data_transfer_has_files(&dt) {
                return;
            }
            let files = extract_drag_files(&evt);
            let mut ok = false;
            runtime.in_scope(scope_id, || {
                if can_accept() {
                    ok = true;
                    if !files.is_empty() {
                        let _ = (on_files.borrow_mut())(files);
                    }
                }
            });
            if ok {
                evt.prevent_default();
            }
        }) as Box<dyn FnMut(web_sys::DragEvent)>)
    };

    let _ = window.add_event_listener_with_callback("dragenter", on_enter.as_ref().unchecked_ref());
    let _ = window.add_event_listener_with_callback("dragover", on_over.as_ref().unchecked_ref());
    let _ = window.add_event_listener_with_callback("dragleave", on_leave.as_ref().unchecked_ref());
    let _ = window.add_event_listener_with_callback("drop", on_drop.as_ref().unchecked_ref());

    Some(Rc::new(FileDropListenerGuard {
        on_enter,
        on_over,
        on_leave,
        on_drop,
    }))
}

/// Non-interactive full-viewport visual overlay shown while dragging OS files
/// over an active drop target (`pointer-events-none` prevents `dragleave` flicker).
#[component]
pub fn FileDropOverlay(active: bool, title: String, subtitle: String) -> Element {
    if !active {
        return rsx! {};
    }
    rsx! {
        div {
            class: "fixed inset-0 z-50 pointer-events-none flex items-center justify-center bg-bg/80 backdrop-blur-xs p-6",
            div {
                class: "max-w-md w-full rounded-2xl border-2 border-dashed border-accent bg-panel/95 shadow-2xl px-6 py-8 flex flex-col items-center text-center gap-2",
                crate::components::icons::Ld {
                    icon: dioxus_free_icons::icons::ld_icons::LdUpload,
                    size: 32,
                    class: "text-accent",
                }
                p { class: "text-base font-semibold text-text", "{title}" }
                p { class: "text-xs text-text-muted", "{subtitle}" }
            }
        }
    }
}

/// Route a list of dropped files in a forum composer (`ComposeTopicModal` or
/// `ReplyComposer`): raster images go to `fora-blob`, videos go to
/// `fora-file-contract` with thumbnail generation, and generic files (PDF,
/// audio, zip, txt, patch, etc.) upload via `fora-file-contract` and append a
/// `[fora-file:...]` token directly into `body_text`.
#[cfg(target_arch = "wasm32")]
#[allow(clippy::too_many_arguments)]
pub fn upload_dropped_forum_files(
    files: Vec<web_sys::File>,
    owner: KeySetId,
    section_id: Option<MessageId>,
    mode: ImageMode,
    attachments: Signal<Vec<ComposerAttachment>>,
    next_id: Signal<u64>,
    mut body_text: Signal<String>,
    mut additional_open: Signal<bool>,
) {
    let mut image_files = Vec::new();
    let mut video_files = Vec::new();
    let mut generic_files = Vec::new();
    for file in files {
        let fname = file.name();
        let fmime = file.type_();
        if crate::components::app::file_contract::is_video_declared(&fname, &fmime) {
            video_files.push(file);
        } else if is_raster_image_declared(&fname, &fmime) {
            image_files.push(file);
        } else {
            generic_files.push(file);
        }
    }
    if !image_files.is_empty() || !video_files.is_empty() {
        additional_open.set(true);
    }
    if !image_files.is_empty() {
        upload_files_with_dedup(
            image_files,
            owner,
            section_id,
            mode,
            attachments,
            next_id,
            None,
        );
    }
    let is_private = BOARDS.peek().map.get(&owner).is_some_and(|b| {
        b.board_state.configuration.configuration.privacy_mode
            == fora_core::board_state::privacy::PrivacyMode::Private
    });
    for file in video_files {
        let fname = file.name();
        let fmime = file.type_();
        crate::components::app::toasts::show(t("Uploading video…"));
        spawn(async move {
            match crate::util::image_processing::read_file_bytes(&file).await {
                Ok(bytes) => {
                    let Some(verified_vid_mime) =
                        crate::components::app::file_contract::detect_video_mime_from_bytes(
                            &fname, &bytes,
                        )
                    else {
                        crate::components::app::toasts::show_error(t(
                            "Unrecognized or corrupted video file. Supported inline videos: WebM, MP4, M4V, OGV, MOV.",
                        ));
                        return;
                    };
                    let sha = crate::util::media_dedup::sha256_bytes(&bytes);
                    let dup_hits = crate::util::media_dedup::find_media_duplicates(
                        sha,
                        Some((owner, is_private)),
                        None,
                    );
                    let reusable = dup_hits.iter().find_map(|h| h.reusable_file.clone());
                    let thumb_webp =
                        crate::components::app::file_contract::generate_video_thumbnail_webp(
                            &bytes,
                            verified_vid_mime,
                        )
                        .await
                        .map(|(tbytes, _, _)| tbytes);
                    if let Some((existing_att, existing_thumb)) = reusable {
                        let final_thumb = if existing_thumb.is_some() {
                            existing_thumb
                        } else if let Some(tbytes) = thumb_webp {
                            crate::components::app::file_contract::upload_file_attachment(
                                owner,
                                "thumb.webp".to_string(),
                                "application/octet-stream".to_string(),
                                tbytes,
                                |_, _| {},
                            )
                            .await
                            .ok()
                        } else {
                            None
                        };
                        let tok = if final_thumb.is_some() {
                            crate::components::app::file_contract::encode_file_token_full(
                                &existing_att,
                                final_thumb.as_ref(),
                                false,
                            )
                        } else {
                            crate::components::app::file_contract::encode_file_token(&existing_att)
                        };
                        body_text.with_mut(|cur| {
                            if !cur.is_empty() && !cur.ends_with('\n') {
                                cur.push('\n');
                            }
                            cur.push_str(&tok);
                            cur.push('\n');
                        });
                        crate::components::app::toasts::show(t(
                            "Reused existing file on Freenet (instant, no re-upload).",
                        ));
                        return;
                    }
                    match crate::components::app::file_contract::upload_file_attachment(
                        owner,
                        fname,
                        fmime,
                        bytes,
                        |_, _| {},
                    )
                    .await
                    {
                        Ok(att) => {
                            let thumb_ref = if let Some(tbytes) = thumb_webp {
                                crate::components::app::file_contract::upload_file_attachment(
                                    owner,
                                    "thumb.webp".to_string(),
                                    "application/octet-stream".to_string(),
                                    tbytes,
                                    |_, _| {},
                                )
                                .await
                                .ok()
                            } else {
                                None
                            };
                            let tok = if thumb_ref.is_some() {
                                crate::components::app::file_contract::encode_file_token_full(
                                    &att,
                                    thumb_ref.as_ref(),
                                    false,
                                )
                            } else {
                                crate::components::app::file_contract::encode_file_token(&att)
                            };
                            body_text.with_mut(|cur| {
                                if !cur.is_empty() && !cur.ends_with('\n') {
                                    cur.push('\n');
                                }
                                cur.push_str(&tok);
                                cur.push('\n');
                            });
                            crate::components::app::toasts::show(t(
                                "Video attached. Note: videos recorded on phones may retain container metadata.",
                            ));
                        }
                        Err(err) => crate::components::app::toasts::show_error(err),
                    }
                }
                Err(err) => crate::components::app::toasts::show_error(err),
            }
        });
    }
    for file in generic_files {
        crate::components::app::toasts::show(t("Uploading…"));
        spawn(async move {
            match read_web_file_bytes(file).await {
                Ok((fname, fmime, bytes)) => {
                    let sha = crate::util::media_dedup::sha256_bytes(&bytes);
                    let dup_hits = crate::util::media_dedup::find_media_duplicates(
                        sha,
                        Some((owner, is_private)),
                        None,
                    );
                    if let Some((existing_att, _)) =
                        dup_hits.iter().find_map(|h| h.reusable_file.clone())
                    {
                        let tok =
                            crate::components::app::file_contract::encode_file_token(&existing_att);
                        body_text.with_mut(|cur| {
                            if !cur.is_empty() && !cur.ends_with('\n') {
                                cur.push('\n');
                            }
                            cur.push_str(&tok);
                            cur.push('\n');
                        });
                        crate::components::app::toasts::show(t(
                            "Reused existing file on Freenet (instant, no re-upload).",
                        ));
                        return;
                    }
                    match crate::components::app::file_contract::upload_file_attachment(
                        owner,
                        fname,
                        fmime,
                        bytes,
                        |_, _| {},
                    )
                    .await
                    {
                        Ok(att) => {
                            let tok = crate::components::app::file_contract::encode_file_token(&att);
                            body_text.with_mut(|cur| {
                                if !cur.is_empty() && !cur.ends_with('\n') {
                                    cur.push('\n');
                                }
                                cur.push_str(&tok);
                                cur.push('\n');
                            });
                            crate::components::app::toasts::show(t("File attached."));
                        }
                        Err(err) => crate::components::app::toasts::show_error(err),
                    }
                }
                Err(err) => crate::components::app::toasts::show_error(err),
            }
        });
    }
}

/// Full image composer panel shared by `ComposeTopicModal` and `TopicView`.
#[component]
pub fn ImageComposerPanel(
    input_id: String,
    owner: KeySetId,
    section_id: Option<MessageId>,
    mut attachments: Signal<Vec<ComposerAttachment>>,
    next_id: Signal<u64>,
    mut image_mode: Signal<ImageMode>,
    mut body_text: Signal<String>,
    #[props(default = true)] handle_local_drop: bool,
) -> Element {
    let mut show_owned = use_signal(|| false);
    let mut drag_over = use_signal(|| false);
    let mut crop_source = use_signal(|| None::<CropSource>);
    let mut crop_url = use_signal(|| None::<String>);
    let mut crop_x = use_signal(|| 0.0f64);
    let mut crop_y = use_signal(|| 0.0f64);
    let mut crop_w = use_signal(|| 100.0f64);
    let mut crop_h = use_signal(|| 100.0f64);
    let mut crop_drag_start = use_signal(|| None::<(f64, f64)>);
    let mut crop_selecting = use_signal(|| false);
    let mut crop_ratio = use_signal(|| 0.0f64);
    let mut crop_render = use_signal(|| (0.0f64, 0.0f64));
    let mut crop_natural = use_signal(|| (0u32, 0u32));
    let video_progress = use_signal(|| None::<String>);
    let mut dup_notices =
        use_signal(Vec::<(String, Vec<crate::util::media_dedup::MediaDuplicateHit>)>::new);

    use_drop(move || {
        if let Ok(guard) = crop_url.try_peek() {
            if let Some(url) = guard.as_ref() {
                let _ = web_sys::Url::revoke_object_url(url);
            }
        }
    });

    let owned = crate::util::owned_images::list();
    let at_limit = attachments.read().len() >= MAX_IMAGES_PER_POST;
    let input_id_btn = input_id.clone();
    let input_id_change = input_id.clone();

    rsx! {
        div {
            class: if *drag_over.read() {
                "border-t border-accent bg-accent/5 pt-3 space-y-2 rounded-lg transition-colors"
            } else {
                "border-t border-border pt-3 space-y-2"
            },
            ondragover: move |evt| {
                if !handle_local_drop {
                    return;
                }
                evt.prevent_default();
                drag_over.set(true);
            },
            ondragleave: move |_| {
                if handle_local_drop {
                    drag_over.set(false);
                }
            },
            ondrop: move |evt| {
                if !handle_local_drop {
                    return;
                }
                evt.prevent_default();
                drag_over.set(false);
                let dropped = evt.files();
                if dropped.is_empty() {
                    return;
                }
                let mode = *image_mode.peek();
                spawn(async move {
                    let mut web_files = Vec::new();
                    for f in dropped {
                        if let Some(wf) = file_from_data(&f).await {
                            web_files.push(wf);
                        }
                    }
                    if !web_files.is_empty() {
                        upload_media_files(
                            web_files,
                            owner,
                            section_id,
                            mode,
                            attachments,
                            next_id,
                            body_text,
                            video_progress,
                            dup_notices,
                        );
                    }
                });
            },

            div { class: "flex items-center justify-between gap-2 flex-wrap",
                span { class: "text-sm font-medium text-text", {t("Images")} }
                div { class: "flex items-center gap-2 flex-wrap",
                    select {
                        class: "px-2 py-1 bg-surface border border-border rounded text-xs text-text",
                        title: t("Image processing mode"),
                        aria_label: t("Image processing mode"),
                        value: "{image_mode.read().label()}",
                        onchange: move |evt| {
                            let label = evt.value();
                            for candidate in [
                                ImageMode::StripMetadata,
                                ImageMode::Webp2048,
                                ImageMode::Webp1280,
                                ImageMode::KeepOriginal,
                            ] {
                                if candidate.label() == label {
                                    image_mode.set(candidate);
                                    break;
                                }
                            }
                        },
                        for candidate in [
                            ImageMode::StripMetadata,
                            ImageMode::Webp2048,
                            ImageMode::Webp1280,
                            ImageMode::KeepOriginal,
                        ] {
                            option {
                                key: "{candidate.label()}",
                                value: "{candidate.label()}",
                                {match candidate {
                                    ImageMode::StripMetadata => t("Original, metadata removed"),
                                    ImageMode::Webp2048 => t("Resize to 2048 px (WebP)"),
                                    ImageMode::Webp1280 => t("Resize to 1280 px (WebP)"),
                                    ImageMode::KeepOriginal => t("Keep the original (metadata included)"),
                                }}
                            }
                        }
                    }
                    if !owned.is_empty() {
                        button {
                            r#type: "button",
                            class: "px-2.5 py-1 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs text-text",
                            onclick: move |_| {
                                let next = !*show_owned.peek();
                                show_owned.set(next);
                            },
                            {tf("Your images ({count})", &[("count", &owned.len().to_string())])}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs text-text transition-colors disabled:opacity-50",
                        disabled: at_limit,
                        onclick: move |_| open_file_input(&input_id_btn),
                        {t("Attach image")}
                    }
                }
            }

            input {
                id: "{input_id}",
                r#type: "file",
                accept: "image/png,image/jpeg,image/webp,image/gif,image/heic,image/heif,image/avif,image/jxl,image/bmp,image/x-icon,.jxl,.bmp,.ico,video/webm,video/mp4,video/ogg,video/quicktime,.webm,.mp4,.m4v,.ogv,.mov",
                multiple: true,
                class: "hidden",
                onchange: move |_| {
                    if let Some(files) = selected_files_from(&input_id_change) {
                        upload_media_files(
                            files,
                            owner,
                            section_id,
                            *image_mode.peek(),
                            attachments,
                            next_id,
                            body_text,
                            video_progress,
                            dup_notices,
                        );
                    }
                },
            }

            div { class: "border border-dashed border-border rounded-lg px-3 py-2 text-center text-xs text-text-muted",
                {tf("Drag images or videos (WebM/MP4) here, or paste images with Ctrl+V. Up to {max} images.", &[("max", &MAX_IMAGES_PER_POST.to_string())])}
            }

            if let Some(v_status) = video_progress.read().clone() {
                div { class: "px-3 py-1.5 rounded-lg bg-accent/10 border border-accent/30 text-xs text-accent font-medium",
                    "{v_status}"
                }
            }

            if !dup_notices.read().is_empty() {
                div { class: "rounded-lg border border-amber-500/40 bg-warning-bg px-3 py-2 space-y-1.5 text-[11px] text-warn-fg",
                    div { class: "flex items-center justify-between gap-2",
                        span { class: "font-semibold",
                            {t("This file was already posted in:")}
                        }
                        button {
                            r#type: "button",
                            class: "px-1.5 py-0.5 rounded hover:bg-amber-500/20 text-warn-fg/80 hover:text-warn-fg",
                            title: t("Dismiss notice"),
                            aria_label: t("Dismiss notice"),
                            onclick: move |_| dup_notices.set(Vec::new()),
                            "×"
                        }
                    }
                    for (fname, hits) in dup_notices.read().iter() {
                        div { class: "space-y-0.5",
                            div { class: "font-medium truncate opacity-90", title: "{fname}", "{fname}" }
                            ul { class: "list-disc list-inside space-y-0.5",
                                for hit in hits.iter() {
                                    li { class: "truncate",
                                        a {
                                            href: "{hit.hash_route}",
                                            class: "underline hover:opacity-80",
                                            "{hit.label}"
                                        }
                                        if hit.is_private {
                                            span { class: "ml-1.5 px-1 py-0.2 rounded bg-surface/80 border border-border text-[10px] text-text-muted",
                                                {t("Private")}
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
                let attached_videos: Vec<_> =
                    crate::components::app::file_contract::extract_file_tokens_with_flags(
                        &body_text.read(),
                    )
                    .1
                    .into_iter()
                    .filter(|p| {
                        crate::components::app::file_contract::inline_video_hint_mime(
                            &p.att.filename,
                            &p.att.mime,
                        )
                        .is_some()
                    })
                    .collect();
                if attached_videos.is_empty() {
                    rsx! {}
                } else {
                    rsx! {
                        div { class: "space-y-1.5",
                            for vid in attached_videos {
                                {
                                    let raw_for_nsfw = vid.raw_token.clone();
                                    let raw_for_rm = vid.raw_token.clone();
                                    let v_key = bs58::encode(vid.att.instance).into_string();
                                    let v_size = crate::components::file_attachments::format_file_size(
                                        vid.att.total_bytes,
                                    );
                                    let v_name = vid.att.filename.clone();
                                    let v_nsfw = vid.nsfw;
                                    let v_thumb_url: Option<String> = vid.thumb.as_ref().and_then(|tref| {
                                        if let Some(
                                            crate::components::app::file_contract::FileDownloadStatus::Ready(bytes),
                                        ) = crate::components::app::file_contract::FILE_DOWNLOADS
                                            .read()
                                            .get(&tref.instance)
                                        {
                                            if fora_media_v2_core::is_valid_webp_thumb(bytes) {
                                                return Some(format!(
                                                    "data:image/webp;base64,{}",
                                                    base64::Engine::encode(
                                                        &base64::engine::general_purpose::STANDARD,
                                                        bytes
                                                    )
                                                ));
                                            }
                                        }
                                        None
                                    });
                                    rsx! {
                                        div {
                                            key: "composer-vid-{v_key}",
                                            class: "flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg border border-border bg-surface/70 text-xs",
                                            div { class: "flex items-center gap-2 min-w-0",
                                                if let Some(turl) = v_thumb_url {
                                                    img {
                                                        src: "{turl}",
                                                        alt: "{v_name}",
                                                        class: "w-14 h-10 object-cover rounded border border-border/60 bg-black/70 flex-shrink-0",
                                                    }
                                                }
                                                span { class: "font-medium text-text truncate", title: "{v_name}", "{v_name}" }
                                                span { class: "text-[11px] text-text-muted flex-shrink-0", "{v_size}" }
                                            }
                                            div { class: "flex items-center gap-2 flex-shrink-0",
                                                label { class: "inline-flex items-center gap-1 cursor-pointer select-none text-[11px] text-text-muted hover:text-text",
                                                    input {
                                                        r#type: "checkbox",
                                                        class: "rounded border-border accent-accent",
                                                        checked: v_nsfw,
                                                        onchange: move |_| {
                                                            let cur = body_text.peek().clone();
                                                            let next = crate::components::app::file_contract::toggle_file_token_nsfw(
                                                                &cur,
                                                                &raw_for_nsfw,
                                                            );
                                                            body_text.set(next);
                                                        },
                                                    }
                                                    span { "NSFW" }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-1.5 py-0.5 rounded hover:bg-red-500/15 text-text-muted hover:text-red-400 transition-colors",
                                                    title: t("Remove"),
                                                    aria_label: t("Remove"),
                                                    onclick: move |_| {
                                                        let cur = body_text.peek().clone();
                                                        let next = crate::components::app::file_contract::remove_file_token(
                                                            &cur,
                                                            &raw_for_rm,
                                                        );
                                                        body_text.set(next);
                                                    },
                                                    "✕"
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

            if *show_owned.read() && !owned.is_empty() {
                div { class: "p-2 bg-surface border border-border rounded-lg space-y-2",
                    div { class: "flex items-center justify-between text-xs text-text-muted",
                        span { {t("Reuse an uploaded image")} }
                        button {
                            r#type: "button",
                            class: "hover:text-text",
                            onclick: move |_| show_owned.set(false),
                            {t("Close")}
                        }
                    }
                    div { class: "flex flex-wrap gap-2 max-h-40 overflow-y-auto",
                        for item in owned.iter().take(24) {
                            {
                                let img = item.image.clone();
                                let instance = item.image.instance;
                                let label = if img.alt.trim().is_empty() {
                                    t("Saved image")
                                } else {
                                    img.alt.clone()
                                };
                                rsx! {
                                    div {
                                        key: "{bs58::encode(instance).into_string()}",
                                        class: "flex items-center gap-2 p-1.5 rounded border border-border bg-panel",
                                        TopicThumb { image: img.clone() }
                                        div { class: "flex flex-col gap-1",
                                            button {
                                                r#type: "button",
                                                class: "text-xs text-accent hover:underline text-left",
                                                disabled: at_limit,
                                                onclick: move |_| {
                                                    if attachments.read().len() >= MAX_IMAGES_PER_POST {
                                                        return;
                                                    }
                                                    let counter = *next_id.peek();
                                                    let mut next_id = next_id;
                                                    next_id.set(counter + 1);
                                                    let src = crate::util::owned_images::plaintext_for(&instance)
                                                        .map(|(bytes, mime)| {
                                                            std::rc::Rc::new(AttachmentSource {
                                                                bytes,
                                                                mime,
                                                                width: img.width,
                                                                height: img.height,
                                                                animated: img.animated,
                                                            })
                                                        });
                                                    attachments.with_mut(|list| {
                                                        list.push(ComposerAttachment {
                                                            id: format!("owned-{counter}"),
                                                            name: label.clone(),
                                                            alt: img.alt.clone(),
                                                            nsfw: img.nsfw,
                                                            source_bytes: src,
                                                            state: ComposerAttachmentState::Ready(img.clone()),
                                                        });
                                                    });
                                                },
                                                {t("Use")}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "text-[11px] text-text-muted hover:text-text text-left",
                                                onclick: move |_| crate::util::owned_images::renew_now(instance),
                                                {t("Renew")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            for (idx, attachment) in attachments.read().clone().into_iter().enumerate() {
                {
                    let att_id = attachment.id.clone();
                    let att_id_rm = att_id.clone();
                    let att_id_retry = att_id.clone();
                    let att_id_alt = att_id.clone();
                    let att_id_nsfw = att_id.clone();
                    let att_id_spoiler = att_id.clone();
                    let is_att_spoiler = is_spoiler_alt(&attachment.alt);
                    let display_att_alt = strip_spoiler_alt(&attachment.alt).to_string();
                    let att_id_width = att_id.clone();
                    let att_id_place = att_id.clone();
                    let att_id_align = att_id.clone();
                    let att_id_rotl = att_id.clone();
                    let att_id_rotr = att_id.clone();
                    let att_id_sq = att_id.clone();
                    let att_id_wide = att_id.clone();
                    let att_id_classic = att_id.clone();
                    let att_id_crop = att_id.clone();
                    let tag_num = idx + 1;
                    let resolved_source: Option<std::rc::Rc<AttachmentSource>> =
                        attachment.source_bytes.clone().or_else(|| {
                            if let ComposerAttachmentState::Ready(ref img) = attachment.state {
                                crate::util::owned_images::plaintext_for(&img.instance).map(
                                    |(bytes, mime)| {
                                        std::rc::Rc::new(AttachmentSource {
                                            bytes,
                                            mime,
                                            width: img.width,
                                            height: img.height,
                                            animated: img.animated,
                                        })
                                    },
                                )
                            } else {
                                None
                            }
                        });
                    let can_edit_pixels = resolved_source.is_some();
                    let source_for_l = resolved_source.clone();
                    let source_for_r = resolved_source.clone();
                    let source_for_sq = resolved_source.clone();
                    let source_for_wide = resolved_source.clone();
                    let source_for_classic = resolved_source.clone();
                    let source_for_retry = resolved_source.clone();
                    let source_for_crop = resolved_source;
                    let name_for_l = attachment.name.clone();
                    let name_for_r = attachment.name.clone();
                    let name_for_sq = attachment.name.clone();
                    let name_for_wide = attachment.name.clone();
                    let name_for_classic = attachment.name.clone();
                    let name_for_crop = attachment.name.clone();
                    let name_for_retry = attachment.name.clone();
                    let alt_for_retry = attachment.alt.clone();
                    let nsfw_for_retry = attachment.nsfw;

                    rsx! {
                        div {
                            key: "{att_id}",
                            class: "bg-surface border border-border rounded-lg p-2.5 space-y-2 text-xs",
                            div { class: "flex items-center justify-between gap-2 flex-wrap",
                                div { class: "flex items-center gap-2 min-w-0",
                                    if let ComposerAttachmentState::Ready(ref img) = attachment.state {
                                        TopicThumb { image: img.clone() }
                                    }
                                    span { class: "text-text font-medium truncate max-w-48", "{attachment.name}" }
                                }
                                div { class: "flex items-center gap-2 flex-wrap",
                                    match &attachment.state {
                                        ComposerAttachmentState::Uploading => rsx! {
                                            span { class: "text-text-muted flex items-center gap-1.5",
                                                div { class: "animate-spin w-3 h-3 border-2 border-text-muted border-t-transparent rounded-full" }
                                                if let Some((done, total)) = UPLOAD_PROGRESS.read().get(&att_id).copied() {
                                                    if total > 0 {
                                                        {tf("Uploading {percent}%…", &[("percent", &(done * 100 / total).min(100).to_string())])}
                                                    } else {
                                                        {t("Uploading…")}
                                                    }
                                                } else {
                                                    {t("Uploading…")}
                                                }
                                            }
                                        },
                                        ComposerAttachmentState::Ready(image) => rsx! {
                                            span { class: "text-text-muted",
                                                "{image.width}×{image.height} · {(image.bytes / 1024).max(1)} KB"
                                            }
                                        },
                                        ComposerAttachmentState::Failed(err) => rsx! {
                                            span { class: "text-red-400", {tf("Failed: {err}", &[("err", err.as_str())])} }
                                            if crate::util::pending_uploads::list_for(owner)
                                                .iter()
                                                .any(|p| p.id == att_id_retry)
                                                || source_for_retry.is_some()
                                            {
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-0.5 rounded bg-panel border border-border text-xs text-accent hover:bg-surface-hover",
                                                    onclick: move |_| {
                                                        let record = crate::util::pending_uploads::list_for(owner)
                                                            .into_iter()
                                                            .find(|p| p.id == att_id_retry)
                                                            .or_else(|| {
                                                                let src = source_for_retry.as_ref()?;
                                                                let secret = BOARDS
                                                                    .peek()
                                                                    .map
                                                                    .get(&owner)
                                                                    .and_then(|b| b.image_upload_secret(section_id.as_ref(), None));
                                                                let rec = PendingUpload {
                                                                    id: att_id_retry.clone(),
                                                                    name: name_for_retry.clone(),
                                                                    alt: alt_for_retry.clone(),
                                                                    nsfw: nsfw_for_retry,
                                                                    mime: src.mime.clone(),
                                                                    width: src.width,
                                                                    height: src.height,
                                                                    animated: src.animated,
                                                                    bytes: src.bytes.clone(),
                                                                    secret,
                                                                    image: None,
                                                                };
                                                                crate::util::pending_uploads::upsert(owner, rec.clone());
                                                                Some(rec)
                                                            });
                                                        let Some(record) = record else {
                                                            return;
                                                        };
                                                        attachments.with_mut(|list| {
                                                            if let Some(slot) = list.iter_mut().find(|item| item.id == att_id_retry) {
                                                                slot.state = ComposerAttachmentState::Uploading;
                                                            }
                                                        });
                                                        run_upload_record(owner, record, attachments, None);
                                                    },
                                                    {t("Retry")}
                                                }
                                            }
                                        },
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-1.5 py-0.5 text-text-muted hover:text-red-400",
                                        title: t("Remove image"),
                                        aria_label: t("Remove image"),
                                        onclick: move |_| {
                                            crate::util::pending_uploads::remove(owner, &att_id_rm);
                                            attachments.with_mut(|list| {
                                                list.retain(|item| item.id != att_id_rm);
                                            });
                                        },
                                        "×"
                                    }
                                }
                            }

                            if let ComposerAttachmentState::Ready(image) = &attachment.state {
                                {
                                    let display_val = image.display.to_string();
                                    let place_val = match image.placement {
                                        ImagePlacement::Before => "before",
                                        ImagePlacement::After => "after",
                                    };
                                    let align_val = match image.align {
                                        ImageAlign::Left => "left",
                                        ImageAlign::Center => "center",
                                        ImageAlign::Right => "right",
                                    };
                                    rsx! {
                                        div { class: "flex flex-wrap items-center gap-2",
                                            select {
                                                class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-text",
                                                title: t("Width in post"),
                                                aria_label: t("Width in post"),
                                                value: "{display_val}",
                                                onchange: move |evt| {
                                                    let v = evt.value().parse::<u16>().unwrap_or(0);
                                                    let v = if v == 0 { 0 } else { v.clamp(25, 100) };
                                                    attachments.with_mut(|list| {
                                                        if let Some(slot) = list.iter_mut().find(|i| i.id == att_id_width) {
                                                            if let ComposerAttachmentState::Ready(img) = &mut slot.state {
                                                                img.display = v;
                                                            }
                                                        }
                                                    });
                                                },
                                                option { value: "0", {t("Full width")} }
                                                option { value: "25", "25%" }
                                                option { value: "50", "50%" }
                                                option { value: "75", "75%" }
                                                option { value: "100", "100%" }
                                            }
                                            select {
                                                class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-text",
                                                title: t("Placement"),
                                                aria_label: t("Placement"),
                                                value: "{place_val}",
                                                onchange: move |evt| {
                                                    let p = if evt.value() == "before" {
                                                        ImagePlacement::Before
                                                    } else {
                                                        ImagePlacement::After
                                                    };
                                                    attachments.with_mut(|list| {
                                                        if let Some(slot) = list.iter_mut().find(|i| i.id == att_id_place) {
                                                            if let ComposerAttachmentState::Ready(img) = &mut slot.state {
                                                                img.placement = p;
                                                            }
                                                        }
                                                    });
                                                },
                                                option { value: "after", {t("After text")} }
                                                option { value: "before", {t("Before text")} }
                                            }
                                            select {
                                                class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-text",
                                                title: t("Alignment"),
                                                aria_label: t("Alignment"),
                                                value: "{align_val}",
                                                onchange: move |evt| {
                                                    let a = match evt.value().as_str() {
                                                        "left" => ImageAlign::Left,
                                                        "right" => ImageAlign::Right,
                                                        _ => ImageAlign::Center,
                                                    };
                                                    attachments.with_mut(|list| {
                                                        if let Some(slot) = list.iter_mut().find(|i| i.id == att_id_align) {
                                                            if let ComposerAttachmentState::Ready(img) = &mut slot.state {
                                                                img.align = a;
                                                            }
                                                        }
                                                    });
                                                },
                                                option { value: "center", {t("Center")} }
                                                option { value: "left", {t("Left")} }
                                                option { value: "right", {t("Right")} }
                                            }
                                            if can_edit_pixels {
                                                button {
                                                    r#type: "button",
                                                    class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-text hover:bg-surface-hover",
                                                    title: t("Rotate left 90°"),
                                                    aria_label: t("Rotate left 90°"),
                                                    onclick: move |_| {
                                                        if let Some(src) = source_for_l.clone() {
                                                            transform_attachment(
                                                                att_id_rotl.clone(),
                                                                name_for_l.clone(),
                                                                src,
                                                                Transform::RotateLeft,
                                                                owner,
                                                                section_id,
                                                                attachments,
                                                            );
                                                        }
                                                    },
                                                    "↺"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-text hover:bg-surface-hover",
                                                    title: t("Rotate right 90°"),
                                                    aria_label: t("Rotate right 90°"),
                                                    onclick: move |_| {
                                                        if let Some(src) = source_for_r.clone() {
                                                            transform_attachment(
                                                                att_id_rotr.clone(),
                                                                name_for_r.clone(),
                                                                src,
                                                                Transform::RotateRight,
                                                                owner,
                                                                section_id,
                                                                attachments,
                                                            );
                                                        }
                                                    },
                                                    "↻"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-text hover:bg-surface-hover",
                                                    title: t("Crop to a square (1:1)"),
                                                    aria_label: t("Crop to a square (1:1)"),
                                                    onclick: move |_| {
                                                        if let Some(src) = source_for_sq.clone() {
                                                            transform_attachment(
                                                                att_id_sq.clone(),
                                                                name_for_sq.clone(),
                                                                src,
                                                                Transform::CropSquare,
                                                                owner,
                                                                section_id,
                                                                attachments,
                                                            );
                                                        }
                                                    },
                                                    "⧉"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-1.5 py-1 bg-panel border border-border rounded text-[11px] text-text hover:bg-surface-hover",
                                                    title: t("Crop to 16:9"),
                                                    aria_label: t("Crop to 16:9"),
                                                    onclick: move |_| {
                                                        if let Some(src) = source_for_wide.clone() {
                                                            transform_attachment(
                                                                att_id_wide.clone(),
                                                                name_for_wide.clone(),
                                                                src,
                                                                Transform::CropWide,
                                                                owner,
                                                                section_id,
                                                                attachments,
                                                            );
                                                        }
                                                    },
                                                    "16:9"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-1.5 py-1 bg-panel border border-border rounded text-[11px] text-text hover:bg-surface-hover",
                                                    title: t("Crop to 4:3"),
                                                    aria_label: t("Crop to 4:3"),
                                                    onclick: move |_| {
                                                        if let Some(src) = source_for_classic.clone() {
                                                            transform_attachment(
                                                                att_id_classic.clone(),
                                                                name_for_classic.clone(),
                                                                src,
                                                                Transform::CropClassic,
                                                                owner,
                                                                section_id,
                                                                attachments,
                                                            );
                                                        }
                                                    },
                                                    "4:3"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-text hover:bg-surface-hover",
                                                    title: t("Free crop: select region on the image"),
                                                    aria_label: t("Free crop: select region on the image"),
                                                    onclick: {
                                                        let img_w = image.width;
                                                        let img_h = image.height;
                                                        move |_| {
                                                            if let Some(src) = source_for_crop.clone() {
                                                                if let Some(url) = crate::util::images::image_object_url(&src.bytes, &src.mime) {
                                                                    if let Some(old) = crop_url.peek().clone() {
                                                                        let _ = web_sys::Url::revoke_object_url(&old);
                                                                    }
                                                                    crop_url.set(Some(url));
                                                                    crop_source.set(Some(CropSource {
                                                                        id: att_id_crop.clone(),
                                                                        name: name_for_crop.clone(),
                                                                        source: src,
                                                                        width: img_w,
                                                                        height: img_h,
                                                                    }));
                                                                    crop_x.set(0.0);
                                                                    crop_y.set(0.0);
                                                                    crop_w.set(100.0);
                                                                    crop_h.set(100.0);
                                                                    crop_ratio.set(0.0);
                                                                    crop_drag_start.set(None);
                                                                    crop_selecting.set(false);
                                                                    crop_render.set((0.0, 0.0));
                                                                    crop_natural.set((img_w, img_h));
                                                                }
                                                            }
                                                        }
                                                    },
                                                    crate::components::icons::Ld {
                                                        icon: dioxus_free_icons::icons::ld_icons::LdScissors,
                                                        size: 14,
                                                        class: "text-accent",
                                                    }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-1.5 py-1 bg-panel border border-border rounded text-xs text-accent hover:bg-surface-hover font-mono",
                                                title: t("Insert inline image tag at end of text"),
                                                onclick: move |_| {
                                                    body_text.with_mut(|txt| {
                                                        if !txt.is_empty() && !txt.ends_with('\n') && !txt.ends_with(' ') {
                                                            txt.push('\n');
                                                        }
                                                        txt.push_str(&format!("[img={tag_num}]"));
                                                    });
                                                },
                                                "[img={tag_num}]"
                                            }
                                            label { class: "flex items-center gap-1 text-text-muted cursor-pointer",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: attachment.nsfw,
                                                    onchange: move |evt| {
                                                        let checked = evt.checked();
                                                        attachments.with_mut(|list| {
                                                            if let Some(slot) = list.iter_mut().find(|i| i.id == att_id_nsfw) {
                                                                slot.nsfw = checked;
                                                            }
                                                        });
                                                    },
                                                }
                                                {t("NSFW")}
                                            }
                                            label { class: "flex items-center gap-1 text-text-muted cursor-pointer",
                                                input {
                                                    r#type: "checkbox",
                                                    checked: is_att_spoiler,
                                                    onchange: move |evt| {
                                                        let checked = evt.checked();
                                                        attachments.with_mut(|list| {
                                                            if let Some(slot) = list.iter_mut().find(|i| i.id == att_id_spoiler) {
                                                                slot.alt = set_spoiler_alt(&slot.alt, checked);
                                                            }
                                                        });
                                                    },
                                                }
                                                {t("Spoiler")}
                                            }
                                        }
                                        input {
                                            class: "w-full px-2 py-1 bg-panel border border-border rounded text-xs text-text placeholder-text-muted",
                                            placeholder: t("Alt text (description)"),
                                            aria_label: t("Alt text (description)"),
                                            value: "{display_att_alt}",
                                            oninput: move |evt| {
                                                let v = evt.value();
                                                attachments.with_mut(|list| {
                                                    if let Some(slot) = list.iter_mut().find(|i| i.id == att_id_alt) {
                                                        let was_spoiler = is_spoiler_alt(&slot.alt);
                                                        slot.alt = set_spoiler_alt(&v, was_spoiler);
                                                    }
                                                });
                                            },
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Interactive graphical crop modal
            if let Some(source) = crop_source.read().clone() {
                div {
                    class: "fixed inset-0 z-[70] bg-black/75 flex items-center justify-center p-4",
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
                            evt.stop_propagation();
                            if let Some(url) = crop_url.write().take() {
                                let _ = web_sys::Url::revoke_object_url(&url);
                            }
                            crop_source.set(None);
                            crop_selecting.set(false);
                        }
                    },
                    onclick: move |evt| {
                        evt.stop_propagation();
                        if let Some(url) = crop_url.write().take() {
                            let _ = web_sys::Url::revoke_object_url(&url);
                        }
                        crop_source.set(None);
                        crop_selecting.set(false);
                    },
                    div {
                        class: "bg-panel border border-border rounded-xl p-4 w-full max-w-3xl",
                        onclick: move |evt| evt.stop_propagation(),
                        h3 { class: "text-lg font-semibold text-text mb-1", {t("Crop image")} }
                        p { class: "text-xs text-text-muted mb-3",
                            {t("Click the starting corner, move the mouse, then click again to set the crop area.")}
                        }
                        div { class: "flex justify-center",
                            div { class: "relative inline-block max-w-full",
                                if let Some(url) = crop_url.read().clone() {
                                    img {
                                        id: "crop-preview-image",
                                        src: "{url}",
                                        class: "block max-h-[55vh] w-auto select-none cursor-crosshair",
                                        alt: "",
                                        draggable: "false",
                                        ondragstart: move |event| event.prevent_default(),
                                        onload: move |_| {
                                            if let Some(window) = web_sys::window() {
                                                if let Some(element) = window
                                                    .document()
                                                    .and_then(|document| document.get_element_by_id("crop-preview-image"))
                                                {
                                                    let rect = element.get_bounding_client_rect();
                                                    crop_render.set((rect.width(), rect.height()));
                                                }
                                            }
                                        },
                                        onclick: move |event: Event<dioxus::html::MouseData>| {
                                            let mut render = *crop_render.read();
                                            if render.0 <= 0.0 || render.1 <= 0.0 {
                                                if let Some(window) = web_sys::window() {
                                                    if let Some(element) = window
                                                        .document()
                                                        .and_then(|document| document.get_element_by_id("crop-preview-image"))
                                                    {
                                                        let rect = element.get_bounding_client_rect();
                                                        render = (rect.width(), rect.height());
                                                        crop_render.set(render);
                                                    }
                                                }
                                            }
                                            let (render_w, render_h) = render;
                                            if render_w <= 0.0 || render_h <= 0.0 {
                                                return;
                                            }
                                            if *crop_selecting.read() {
                                                crop_selecting.set(false);
                                                if *crop_w.read() < 1.0 || *crop_h.read() < 1.0 {
                                                    crop_x.set(0.0);
                                                    crop_y.set(0.0);
                                                    crop_w.set(100.0);
                                                    crop_h.set(100.0);
                                                }
                                                return;
                                            }
                                            let coordinates = event.element_coordinates();
                                            let x = (coordinates.x / render_w * 100.0).clamp(0.0, 100.0);
                                            let y = (coordinates.y / render_h * 100.0).clamp(0.0, 100.0);
                                            crop_drag_start.set(Some((x, y)));
                                            crop_x.set(x);
                                            crop_y.set(y);
                                            crop_w.set(1.0);
                                            crop_h.set(1.0);
                                            crop_selecting.set(true);
                                        },
                                        onmousemove: move |event: Event<dioxus::html::MouseData>| {
                                            if !*crop_selecting.read() {
                                                return;
                                            }
                                            let Some((start_x, start_y)) = *crop_drag_start.read() else {
                                                return;
                                            };
                                            let (render_w, render_h) = *crop_render.read();
                                            if render_w <= 0.0 || render_h <= 0.0 {
                                                return;
                                            }
                                            let coordinates = event.element_coordinates();
                                            let (left, top, width, height) =
                                                crate::util::crop_math::drag_rect(
                                                    (start_x, start_y),
                                                    (coordinates.x, coordinates.y),
                                                    (render_w, render_h),
                                                    *crop_ratio.read(),
                                                    *crop_natural.read(),
                                                );
                                            crop_x.set(left);
                                            crop_y.set(top);
                                            crop_w.set(width.max(1.0));
                                            crop_h.set(height.max(1.0));
                                        },
                                    }
                                }
                                div {
                                    class: "absolute border-2 border-accent bg-accent/25 pointer-events-none",
                                    style: "left: {crop_x}%; top: {crop_y}%; width: {crop_w}%; height: {crop_h}%;",
                                }
                            }
                        }
                        div { class: "flex flex-wrap items-center gap-2 mt-3",
                            button {
                                r#type: "button",
                                class: if *crop_ratio.read() == 0.0 {
                                    "px-2.5 py-1 text-xs rounded bg-accent text-white"
                                } else {
                                    "px-2.5 py-1 text-xs rounded border border-border text-text hover:bg-surface"
                                },
                                onclick: move |_| crop_ratio.set(0.0),
                                {t("Free")}
                            }
                            for (label, ratio) in [("1:1", 1.0_f64), ("16:9", 16.0 / 9.0), ("4:3", 4.0 / 3.0)] {
                                button {
                                    key: "{label}",
                                    r#type: "button",
                                    class: if (*crop_ratio.read() - ratio).abs() < 0.01 {
                                        "px-2.5 py-1 text-xs rounded bg-accent text-white"
                                    } else {
                                        "px-2.5 py-1 text-xs rounded border border-border text-text hover:bg-surface"
                                    },
                                    onclick: move |_| {
                                        apply_crop_ratio(
                                            ratio,
                                            crop_ratio,
                                            crop_natural,
                                            crop_x,
                                            crop_y,
                                            crop_w,
                                            crop_h,
                                        );
                                    },
                                    "{label}"
                                }
                            }
                            span { class: "ml-auto text-xs text-text-muted",
                                "{*crop_w.read() as u16}% × {*crop_h.read() as u16}%"
                            }
                        }
                        div { class: "flex justify-end gap-2 mt-4",
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-sm text-text",
                                onclick: move |_| {
                                    if let Some(url) = crop_url.write().take() {
                                        let _ = web_sys::Url::revoke_object_url(&url);
                                    }
                                    crop_source.set(None);
                                    crop_selecting.set(false);
                                },
                                {t("Cancel")}
                            }
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 bg-accent hover:bg-accent-hover text-white rounded-lg text-sm",
                                onclick: move |_| {
                                    let edit = Transform::CropRect {
                                        x: ((*crop_x.read()).round() as u16).min(99),
                                        y: ((*crop_y.read()).round() as u16).min(99),
                                        width: ((*crop_w.read()).round() as u16).clamp(1, 100),
                                        height: ((*crop_h.read()).round() as u16).clamp(1, 100),
                                    };
                                    transform_attachment(
                                        source.id.clone(),
                                        source.name.clone(),
                                        source.source.clone(),
                                        edit,
                                        owner,
                                        section_id,
                                        attachments,
                                    );
                                    if let Some(url) = crop_url.write().take() {
                                        let _ = web_sys::Url::revoke_object_url(&url);
                                    }
                                    crop_source.set(None);
                                    crop_selecting.set(false);
                                },
                                {t("Apply crop")}
                            }
                        }
                    }
                }
            }
        }
    }
}

fn apply_crop_ratio(
    ratio: f64,
    mut crop_ratio: Signal<f64>,
    crop_natural: Signal<(u32, u32)>,
    crop_x: Signal<f64>,
    crop_y: Signal<f64>,
    mut crop_w: Signal<f64>,
    mut crop_h: Signal<f64>,
) {
    crop_ratio.set(ratio);
    let (nw, nh) = *crop_natural.peek();
    if nw > 0 && nh > 0 {
        let x = *crop_x.peek();
        let y = *crop_y.peek();
        let max_w = (100.0 - x).max(1.0);
        let max_h = (100.0 - y).max(1.0);
        let mut width = (*crop_w.peek()).min(max_w);
        let mut height = width * nw as f64 / (ratio * nh as f64);
        if height > max_h {
            height = max_h;
            width = (max_h * ratio * nh as f64 / nw as f64).min(max_w);
        }
        crop_w.set(width.max(1.0));
        crop_h.set(height.max(1.0));
    }
}

#[allow(clippy::too_many_arguments)]
fn transform_attachment(
    id: String,
    name: String,
    source: std::rc::Rc<AttachmentSource>,
    edit: Transform,
    owner: KeySetId,
    section_id: Option<MessageId>,
    mut attachments: Signal<Vec<ComposerAttachment>>,
) {
    let secret = BOARDS
        .peek()
        .map
        .get(&owner)
        .and_then(|b| b.image_upload_secret(section_id.as_ref(), None));
    if !BOARDS.peek().map.contains_key(&owner) {
        return;
    }
    let (prev_meta, prev_alt, prev_nsfw) = attachments
        .peek()
        .iter()
        .find(|a| a.id == id)
        .map(|a| {
            let meta = match &a.state {
                ComposerAttachmentState::Ready(img) => Some((img.display, img.placement, img.align)),
                _ => None,
            };
            (meta, a.alt.clone(), a.nsfw)
        })
        .unwrap_or_else(|| (None, name.clone(), false));
    attachments.with_mut(|list| {
        if let Some(slot) = list.iter_mut().find(|i| i.id == id) {
            slot.state = ComposerAttachmentState::Uploading;
        }
    });
    spawn(async move {
        match transform(&source.bytes, &source.mime, edit).await {
            Ok(prepared) => {
                let record = PendingUpload {
                    id: id.clone(),
                    name: name.clone(),
                    alt: prev_alt,
                    nsfw: prev_nsfw,
                    mime: prepared.mime,
                    width: prepared.width,
                    height: prepared.height,
                    animated: prepared.animated,
                    bytes: prepared.bytes,
                    secret,
                    image: None,
                };
                crate::util::pending_uploads::upsert(owner, record.clone());
                run_upload_record(owner, record, attachments, prev_meta);
            }
            Err(err) => {
                attachments.with_mut(|list| {
                    if let Some(slot) = list.iter_mut().find(|i| i.id == id) {
                        slot.state = ComposerAttachmentState::Failed(err);
                    }
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{split_html_image_segments, Segment};

    #[test]
    fn splits_plain_inline_image_marker() {
        let html = "<p>Hello [img=1] world</p>";
        let (segments, used) = split_html_image_segments(html, 1);
        assert_eq!(
            segments,
            vec![
                Segment::Html("<p>Hello ".to_string()),
                Segment::Image(0),
                Segment::Html(" world</p>".to_string()),
            ]
        );
        assert_eq!(used, vec![true]);
    }

    #[test]
    fn skips_img_marker_inside_links_and_html_attributes() {
        let html = r#"<p><a href="https://example.com/?q=[img=1]" title="[img=1]">see [img=1]</a></p>"#;
        let (segments, used) = split_html_image_segments(html, 1);
        assert_eq!(segments, vec![Segment::Html(html.to_string())]);
        assert_eq!(used, vec![false]);
    }

    #[test]
    fn skips_img_marker_inside_inline_code_and_pre_blocks() {
        let html = "<p>Use <code>[img=1]</code> or <pre><code>[img=1]</code></pre> then [img=1]</p>";
        let (segments, used) = split_html_image_segments(html, 1);
        assert_eq!(
            segments,
            vec![
                Segment::Html(
                    "<p>Use <code>[img=1]</code> or <pre><code>[img=1]</code></pre> then "
                        .to_string()
                ),
                Segment::Image(0),
                Segment::Html("</p>".to_string()),
            ]
        );
        assert_eq!(used, vec![true]);
    }

    #[test]
    fn skips_quoted_gt_in_attribute_and_out_of_range_markers() {
        let html = r#"<span title="a > [img=1]">[img=0] [img=2] [img=1]</span>"#;
        let (segments, used) = split_html_image_segments(html, 1);
        assert_eq!(
            segments,
            vec![
                Segment::Html(r#"<span title="a > [img=1]">[img=0] [img=2] "#.to_string()),
                Segment::Image(0),
                Segment::Html("</span>".to_string()),
            ]
        );
        assert_eq!(used, vec![true]);
    }

    #[test]
    fn spoiler_alt_helpers_roundtrip_and_classify_raster_images() {
        use super::{
            is_raster_image_declared, is_spoiler_alt, set_spoiler_alt, strip_spoiler_alt,
        };
        assert!(!is_spoiler_alt("Sunset"));
        assert_eq!(set_spoiler_alt("Sunset", true), "[SPOILER] Sunset");
        assert!(is_spoiler_alt("[SPOILER] Sunset"));
        assert!(is_spoiler_alt("[spoiler]Sunset"));
        assert_eq!(strip_spoiler_alt("[SPOILER] Sunset"), "Sunset");
        assert_eq!(set_spoiler_alt("[SPOILER] Sunset", false), "Sunset");
        assert_eq!(set_spoiler_alt("", true), "[SPOILER]");
        assert_eq!(strip_spoiler_alt("[SPOILER]"), "");

        assert!(is_raster_image_declared("photo.png", "image/png"));
        assert!(is_raster_image_declared("shot.jxl", ""));
        assert!(!is_raster_image_declared("vector.svg", "image/svg+xml"));
        assert!(!is_raster_image_declared("doc.pdf", "application/pdf"));
    }
}
