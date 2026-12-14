//! One image attached to a message.
//!
//! Nothing is fetched until the reader asks for it: the placeholder carries the
//! type, the size and the NSFW and animated labels, and the click starts the
//! download. The bytes are verified against the hash before being shown.

use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::i18n::{t, tf};
use crate::util::images::{image_object_url, request_image, ImageStatus, IMAGES};
use dioxus::prelude::*;
use fora_core::board_state::images::ImageRef;

#[derive(Clone, Debug, PartialEq, Eq)]
enum AttachmentFetchState {
    Ready,
    Loading,
    Failed(String),
}

fn kilobytes(bytes: u32) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{} KB", (bytes / 1024).max(1))
    }
}

#[component]
pub fn ImageAttachment(
    image: ImageRef,
    #[props(default)] auto_load: bool,
    /// Every image of the message, so the viewer can move between them.
    #[props(default)] gallery: Vec<ImageRef>,
) -> Element {
    let mut opened = use_signal(|| false);
    let mut url = use_signal(|| None::<String>);
    let instance = image.instance;
    let expected = image.sha256;
    let mime = image.mime.clone();
    let mime_for_url = mime.clone();
    let nsfw = image.nsfw;
    let spoiler = crate::components::conversation::image_composer::is_spoiler_alt(&image.alt);
    let animated = image.animated;
    let display = if image.display == 0 { 100 } else { image.display };
    let width = image.width;
    let height = image.height;
    let bytes = image.bytes;
    let clean_alt = crate::components::conversation::image_composer::strip_spoiler_alt(&image.alt).trim();
    let alt = if clean_alt.is_empty() {
        t("Attached image")
    } else {
        clean_alt.to_string()
    };

    // Match by reference so multi-megabyte `Ready(Vec<u8>)` buffers are never
    // cloned during render.
    let status = IMAGES.read().get(&instance).map(|entry| match &entry.status {
        ImageStatus::Ready(_) => AttachmentFetchState::Ready,
        ImageStatus::Loading => AttachmentFetchState::Loading,
        ImageStatus::Failed(reason) => AttachmentFetchState::Failed(reason.clone()),
    });

    // A board-level retirement hides the image even if its contract still has
    // the bytes; the hash entry also blocks the same file under another key.
    let retired = use_memo(move || {
        let Some(key) = CURRENT_BOARD.read().owner_key else {
            return false;
        };
        BOARDS
            .read()
            .map
            .get(&key)
            .map(|board| {
                board.board_state.image_retirements.is_retired(&instance)
                    || board.board_state.image_retirements.is_hash_denied(&expected)
            })
            .unwrap_or(false)
    });
    let can_retire = use_memo(move || {
        if crate::components::app::view_as_member() {
            return false;
        }
        let Some(key) = CURRENT_BOARD.read().owner_key else {
            return false;
        };
        BOARDS
            .read()
            .map
            .get(&key)
            .is_some_and(|board| !board.spectator && board.may_retire_images())
    });
    // The device denylist wins over any cached or fetched copy.
    let blocked = use_memo(move || crate::util::images::is_hash_blocked(&expected));
    let thumb_instance = image.thumb.as_ref().map(|t| t.instance);
    // The contract kill switch belongs to the uploader and the board owners.
    let can_retire_blob = use_memo(move || {
        crate::util::images::can_retire_blob_for_current_board(instance, expected)
    });
    let retire_contract = move |_| {
        crate::components::confirm_modal::ask_confirm(
            t("Retire image contract?"),
            t("Retire this image contract? Nodes that apply the update drop the bytes. Copies already on other nodes can persist."),
            t("Retire contract"),
            move || {
                crate::util::safe_spawn_local(async move {
                    match crate::util::images::retire_in_contract(instance).await {
                        Ok(()) => {
                            if let Some(thumb_id) = thumb_instance {
                                if let Err(err) =
                                    crate::util::images::retire_in_contract(thumb_id).await
                                {
                                    dioxus::logger::tracing::warn!(
                                        "Could not retire image thumbnail contract: {err}"
                                    );
                                }
                            }
                            // Do not offer a retired blob again under "Your images".
                            crate::util::owned_images::forget(instance);
                            crate::components::app::toasts::show(
                                t("Contract retirement sent to the network."),
                            );
                        }
                        Err(error) => {
                            crate::components::app::toasts::show_error(tf(
                                "Could not retire the contract: {error}",
                                &[("error", &error)],
                            ));
                        }
                    }
                });
            },
        );
    };
    let block = move |_| {
        crate::util::images::block_image(instance, expected);
        crate::components::app::toasts::show(t("Image blocked on this device."));
    };
    let retire = move |_| {
        let Some(ctx) = crate::util::message_actions::ActionContext::from_current_board() else {
            return;
        };
        crate::components::confirm_modal::ask_confirm_with_input(
            t("Retire image for forum?"),
            t("This hides the image for everyone on this forum and syncs the moderation decision to the network."),
            t("Retire image"),
            t("Reason (optional)"),
            t("Retired by a moderator"),
            move |reason| {
                let reason = if reason.trim().is_empty() {
                    "Retired by a moderator".to_string()
                } else {
                    reason
                };
                crate::util::safe_spawn_local(async move {
                    if let Err(error) =
                        crate::util::image_retire::retire_image(&ctx, instance, expected, reason)
                    {
                        dioxus::logger::tracing::warn!("Could not retire the image: {error}");
                        crate::components::app::toasts::show_error(tf(
                            "Could not retire the image: {error}",
                            &[("error", &error)],
                        ));
                    } else {
                        crate::components::app::toasts::show(
                            t("Image retired. Syncing with the network…"),
                        );
                    }
                });
            },
        );
    };

    use_effect(move || {
        // Retired and locally blocked images must never auto-fetch over the network.
        // NSFW images stay click-to-load unless the user explicitly opted in for this forum
        // AND image auto-load is active (Option A).
        let auto = auto_load
            || *crate::util::images::AUTO_LOAD_CURRENT.read()
            || *crate::util::images::AUTO_LOAD_IMAGES.read();
        let allow_nsfw_auto = CURRENT_BOARD
            .read()
            .owner_key
            .is_some_and(crate::components::app::auto_load_nsfw_enabled_for_board);
        if auto && !spoiler && (!nsfw || allow_nsfw_auto) && !retired() && !blocked() && !opened() {
            opened.set(true);
            request_image(instance, expected);
        }
    });

    use_effect(move || {
        if url.peek().is_some() {
            return;
        }
        let created = IMAGES.read().get(&instance).and_then(|entry| match &entry.status {
            ImageStatus::Ready(bytes) => image_object_url(bytes, &mime_for_url),
            _ => None,
        });
        if let Some(created) = created {
            url.set(Some(created));
        }
    });
    let current_url = url.read().clone();
    use_drop(move || {
        if let Ok(slot) = url.try_peek() {
            if let Some(created) = slot.as_ref() {
                let _ = web_sys::Url::revoke_object_url(created);
            }
        }
    });

    rsx! {
        figure { class: "my-2 rounded-lg border border-border bg-bg p-3",
            if blocked() {
                div { class: "flex items-center justify-between gap-3 text-xs text-text-muted",
                    div {
                        div { {t("Blocked on this device")} }
                        div { class: "text-[10px] text-text-muted/80",
                            {t("This device will not download or show this image.")}
                        }
                    }
                    span { class: "text-text-muted", "{width}x{height} · {kilobytes(bytes)}" }
                }
            } else if retired() {
                div { class: "flex items-center justify-between gap-3 text-xs text-text-muted",
                    div {
                        div { {t("Image retired by moderation")} }
                        div { class: "text-[10px] text-text-muted/80",
                            {t("This forum stops serving it. Copies already on other nodes can persist.")}
                        }
                    }
                    span { class: "text-text-muted", "{width}x{height} · {kilobytes(bytes)}" }
                }
            } else {
            {match status {
                Some(AttachmentFetchState::Ready) if opened() => rsx! {
                    div { class: "flex flex-col gap-2",
                        if let Some(created) = current_url.clone() {
                            img {
                                src: "{created}",
                                alt: "{alt}",
                                class: "rounded-md max-h-[70vh] object-contain mx-auto cursor-zoom-in",
                                style: "width: {display}%",
                                onclick: {
                                    let gallery = if gallery.is_empty() {
                                        vec![image.clone()]
                                    } else {
                                        gallery.clone()
                                    };
                                    let index = gallery
                                        .iter()
                                        .position(|item| item.instance == instance)
                                        .unwrap_or(0);
                                    move |event: MouseEvent| {
                                        event.stop_propagation();
                                        *crate::components::app::LIGHTBOX.write() =
                                            Some(crate::components::app::LightboxState {
                                                images: gallery.clone(),
                                                index,
                                            });
                                    }
                                },
                            }
                        } else {
                            div { class: "flex items-center gap-2 text-xs text-text-muted",
                                div { class: "animate-spin w-3 h-3 border-2 border-text-muted border-t-transparent rounded-full" }
                                {t("Preparing image...")}
                            }
                        }
                        div { class: "flex items-center justify-end gap-1.5 flex-wrap",
                            if spoiler {
                                button {
                                    r#type: "button",
                                    class: "px-2 py-1 text-xs text-text-muted hover:text-text hover:bg-surface-hover border border-border rounded-lg",
                                    onclick: move |_| opened.set(false),
                                    {t("Hide spoiler")}
                                }
                            }
                            if can_retire() {
                                button {
                                    r#type: "button",
                                    class: "px-2 py-1 text-xs text-red-400 hover:bg-red-500/10 border border-border rounded-lg",
                                    title: t("Hide this image for everyone on the forum and block its hash"),
                                    onclick: retire,
                                    {t("Retire")}
                                }
                            }
                            if can_retire_blob() {
                                button {
                                    r#type: "button",
                                    class: "px-2 py-1 text-xs text-red-400 hover:bg-red-500/10 border border-border rounded-lg",
                                    title: t("Empty the image contract itself (uploader and forum owners)"),
                                    onclick: retire_contract,
                                    {t("Retire blob")}
                                }
                            }
                            button {
                                r#type: "button",
                                class: "px-2 py-1 text-xs text-text-muted hover:bg-surface-hover border border-border rounded-lg",
                                title: t("Never download or show this hash on this device"),
                                onclick: block,
                                {t("Block")}
                            }
                        }
                    }
                },
                Some(AttachmentFetchState::Loading) if opened() => rsx! {
                    div { class: "flex items-center gap-2 text-xs text-text-muted",
                        div { class: "animate-spin w-3 h-3 border-2 border-text-muted border-t-transparent rounded-full" }
                        {t("Downloading image...")}
                    }
                },
                Some(AttachmentFetchState::Failed(reason)) => rsx! {
                    div { class: "text-xs text-red-400",
                        {t("Image unavailable")}
                        if !reason.is_empty() { " ({reason})" }
                    }
                },
                _ => rsx! {
                    div { class: "flex items-center justify-between gap-3 flex-wrap",
                        div { class: "text-xs text-text-muted",
                            span { class: "text-text", "{alt}" }
                            span { class: "ml-2", "{width}x{height} · {kilobytes(bytes)} · {mime}" }
                            if animated {
                                span { class: "ml-2 px-1.5 py-0.5 rounded bg-accent/20 text-accent uppercase text-[10px]", {t("animated")} }
                            }
                            if nsfw {
                                span { class: "ml-2 px-1.5 py-0.5 rounded bg-red-500/20 text-icon-danger uppercase text-[10px]", "NSFW" }
                            }
                            if spoiler {
                                span { class: "ml-2 px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-500 uppercase text-[10px] font-semibold", {t("Spoiler")} }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs text-text",
                            onclick: move |_| {
                                if !opened() {
                                    opened.set(true);
                                    request_image(instance, expected);
                                }
                            },
                            if nsfw {
                                {t("Show NSFW image")}
                            } else if spoiler {
                                {t("Reveal spoiler")}
                            } else {
                                {t("Open image")}
                            }
                        }
                        if can_retire() {
                            button {
                                r#type: "button",
                                class: "px-2 py-1.5 text-xs text-red-400 hover:bg-red-500/10 border border-border rounded-lg",
                                title: t("Hide this image for everyone on the forum and block its hash"),
                                onclick: retire,
                                {t("Retire")}
                            }
                        }
                        if can_retire_blob() {
                            button {
                                r#type: "button",
                                class: "px-2 py-1.5 text-xs text-red-400 hover:bg-red-500/10 border border-border rounded-lg",
                                title: t("Empty the image contract itself (uploader and forum owners)"),
                                onclick: retire_contract,
                                {t("Retire blob")}
                            }
                        }
                        button {
                            r#type: "button",
                            class: "px-2 py-1.5 text-xs text-text-muted hover:bg-surface-hover border border-border rounded-lg",
                            title: t("Never download or show this hash on this device"),
                            onclick: block,
                            {t("Block")}
                        }
                    }
                },
            }}
            }
        }
    }
}
