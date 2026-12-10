//! UI widgets for universal file attachments (`fora-file-contract`) and inline
//! verified cryptographic attestation cards (`[fora-attest:...]`).

use crate::components::app::file_contract::{
    autoplay_video_by_id, detect_video_mime_from_bytes, download_file_attachment,
    encode_file_token, encode_file_token_full, generate_video_thumbnail_webp,
    inline_video_hint_mime, is_video_declared, trigger_binary_download, upload_file_attachment,
    video_format_badge, video_object_url, FileDownloadStatus, ParsedFileAttachment, FILE_DOWNLOADS,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdCheck, LdDownload, LdEyeOff, LdFileText, LdFilm, LdLock, LdPaperclip, LdPlay, LdShieldCheck,
};
use fora_attestation_core::AttestationPayloadV1;
use fora_core::crypto::KeySetId;
use fora_file_core::is_safe_inline_audio_mime;

pub fn format_file_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Compact "Attach file" button (PDF, audio, zip, txt, patch, etc., up to 20 MiB in 1 MiB chunks).
#[component]
pub fn AttachFileButton(
    owner: KeySetId,
    input_id: String,
    on_attached: EventHandler<String>,
) -> Element {
    let mut uploading = use_signal(|| false);
    let mut progress_text = use_signal(String::new);

    rsx! {
        label {
            r#for: "{input_id}",
            class: if *uploading.read() {
                "inline-flex items-center gap-1 px-2 py-1 text-xs rounded bg-accent/15 text-accent border border-accent/40 cursor-wait flex-shrink-0"
            } else {
                "inline-flex items-center gap-1 px-2 py-1 text-xs rounded bg-surface hover:bg-surface-hover text-text border border-border/70 cursor-pointer flex-shrink-0 transition-colors"
            },
            title: t("Attach file or video (WebM, MP4, PDF, audio, zip, text/code — up to 20 MiB)"),
            Ld { icon: LdPaperclip, size: 14, class: "text-accent" }
            if *uploading.read() {
                span { "{progress_text}" }
            } else {
                span { class: "hidden sm:inline", {t("File")} }
            }
            input {
                id: "{input_id}",
                r#type: "file",
                class: "hidden",
                disabled: *uploading.read(),
                onchange: move |evt| {
                    let files = evt.files();
                    let Some(file) = files.into_iter().next() else {
                        return;
                    };
                    let filename = file.name();
                    let raw_mime = file.content_type().unwrap_or_default();
                    uploading.set(true);
                    progress_text.set(t("Uploading…"));
                    spawn(async move {
                        match file.read_bytes().await {
                            Ok(bytes) => {
                                let raw_vec = bytes.to_vec();
                                let is_vid = is_video_declared(&filename, &raw_mime);
                                let verified_vid_mime = if is_vid {
                                    detect_video_mime_from_bytes(&filename, &raw_vec)
                                } else {
                                    None
                                };
                                if is_vid && verified_vid_mime.is_none() {
                                    crate::components::app::toasts::show_error(t(
                                        "Unrecognized or corrupted video file. Supported inline videos: WebM, MP4, M4V, OGV, MOV.",
                                    ));
                                    uploading.set(false);
                                    progress_text.set(String::new());
                                    return;
                                }
                                let is_private = crate::components::app::BOARDS
                                    .peek()
                                    .map
                                    .get(&owner)
                                    .is_some_and(|b| {
                                        b.board_state.configuration.configuration.privacy_mode
                                            == fora_core::board_state::privacy::PrivacyMode::Private
                                    });
                                let sha = crate::util::media_dedup::sha256_bytes(&raw_vec);
                                let dup_hits = crate::util::media_dedup::find_media_duplicates(
                                    sha,
                                    Some((owner, is_private)),
                                    None,
                                );
                                let reusable_file =
                                    dup_hits.iter().find_map(|h| h.reusable_file.clone());
                                let thumb_webp = if let Some(vmime) = verified_vid_mime {
                                    generate_video_thumbnail_webp(&raw_vec, vmime)
                                        .await
                                        .map(|(tbytes, _, _)| tbytes)
                                } else {
                                    None
                                };
                                if let Some((existing_att, existing_thumb)) = reusable_file {
                                    let final_thumb = if existing_thumb.is_some() {
                                        existing_thumb
                                    } else if let Some(tbytes) = thumb_webp {
                                        upload_file_attachment(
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
                                        encode_file_token_full(
                                            &existing_att,
                                            final_thumb.as_ref(),
                                            false,
                                        )
                                    } else {
                                        encode_file_token(&existing_att)
                                    };
                                    on_attached.call(tok);
                                    crate::components::app::toasts::show(t(
                                        "Reused existing file on Freenet (instant, no re-upload).",
                                    ));
                                    uploading.set(false);
                                    progress_text.set(String::new());
                                    return;
                                }
                                if let Some(first_hit) = dup_hits.first() {
                                    crate::components::app::toasts::show(tf(
                                        "Note: this file was already posted in {where}.",
                                        &[("where", &first_hit.label)],
                                    ));
                                }
                                match upload_file_attachment(
                                    owner,
                                    filename,
                                    raw_mime,
                                    raw_vec,
                                    move |done, total| {
                                        progress_text.set(format!("{done}/{total}"));
                                    },
                                )
                                .await
                                {
                                    Ok(att) => {
                                        let thumb_ref = if let Some(tbytes) = thumb_webp {
                                            upload_file_attachment(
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
                                            encode_file_token_full(&att, thumb_ref.as_ref(), false)
                                        } else {
                                            encode_file_token(&att)
                                        };
                                        on_attached.call(tok);
                                        if is_vid {
                                            crate::components::app::toasts::show(t(
                                                "Video attached. Note: videos recorded on phones may retain container metadata.",
                                            ));
                                        } else {
                                            crate::components::app::toasts::show(t("File attached."));
                                        }
                                    }
                                    Err(err) => crate::components::app::toasts::show_error(err),
                                }
                            }
                            Err(err) => {
                                crate::components::app::toasts::show_error(format!(
                                    "Could not read file: {err}"
                                ));
                            }
                        }
                        uploading.set(false);
                        progress_text.set(String::new());
                    });
                },
            }
        }
    }
}

/// Dedicated inline HTML5 video card (`WebM`, `MP4`, `M4V`, `OGV`, `MOV`).
/// - Click-to-load by default; respects per-forum video auto-load size threshold
///   AND per-forum NSFW auto-load preference.
/// - Verifies real container magic bytes before creating a `blob:` URL and
///   revokes the URL cleanly on unmount.
#[component]
fn InlineVideoAttachment(owner: KeySetId, item: ParsedFileAttachment) -> Element {
    let mut revealed = use_signal(|| false);
    let mut user_hidden = use_signal(|| false);
    let mut autoplay_requested = use_signal(|| false);
    let mut blob_url = use_signal(|| None::<String>);
    let mut blob_for_instance = use_signal(|| None::<[u8; 32]>);
    let mut invalid_video_bytes = use_signal(|| false);

    let att = item.att.clone();
    let thumb_att = item.thumb.clone();
    let nsfw = item.nsfw;
    let instance = att.instance;
    let filename = att.filename.clone();
    let total_bytes = att.total_bytes;
    let sealed = att.sealed;
    let hint_mime = inline_video_hint_mime(&att.filename, &att.mime).unwrap_or("video/mp4");
    let badge = video_format_badge(&att.filename, hint_mime);
    let size_label = format_file_size(total_bytes);

    let max_mb = crate::components::app::auto_load_video_max_mb_for_board(owner);
    let nsfw_auto_ok = !nsfw || crate::components::app::auto_load_nsfw_enabled_for_board(owner);
    let size_auto_ok = max_mb > 0 && total_bytes <= (max_mb as u64) * 1024 * 1024;
    let auto_eligible = size_auto_ok && nsfw_auto_ok;

    // Fetch lightweight WebP video thumbnail automatically once connected (blurred in UI when NSFW).
    let thumb_for_effect = thumb_att.clone();
    use_effect(move || {
        let connected = *crate::components::app::SYNC_STATUS.read()
            == crate::components::app::freenet_api::freenet_synchronizer::SynchronizerStatus::Connected
            && crate::components::app::WEB_API.read().is_some();
        if !connected {
            return;
        }
        let Some(tref) = thumb_for_effect.clone() else {
            return;
        };
        if matches!(
            FILE_DOWNLOADS.peek().get(&tref.instance),
            Some(FileDownloadStatus::Ready(_) | FileDownloadStatus::Loading { .. })
        ) {
            return;
        }
        spawn(async move {
            let _ = download_file_attachment(owner, tref).await;
        });
    });

    // Trigger auto-download when forum threshold + NSFW policy allow it.
    let att_for_auto = att.clone();
    use_effect(move || {
        if !auto_eligible || *user_hidden.read() {
            return;
        }
        revealed.set(true);
        let already = FILE_DOWNLOADS.peek().get(&instance).cloned();
        if already.is_none() {
            let req_att = att_for_auto.clone();
            spawn(async move {
                let _ = download_file_attachment(owner, req_att).await;
            });
        }
    });

    // Manage blob: URL creation once verified bytes arrive.
    let fname_for_url = filename.clone();
    use_effect(move || {
        let show = *revealed.read() && !*user_hidden.read();
        if !show {
            return;
        }
        let status = FILE_DOWNLOADS.read().get(&instance).cloned();
        if let Some(FileDownloadStatus::Ready(bytes)) = status {
            if *blob_for_instance.peek() == Some(instance) && blob_url.peek().is_some() {
                return;
            }
            if let Some(verified_mime) = detect_video_mime_from_bytes(&fname_for_url, &bytes) {
                invalid_video_bytes.set(false);
                if let Some(created) = video_object_url(&bytes, verified_mime) {
                    #[cfg(target_arch = "wasm32")]
                    if let Some(old) = blob_url.peek().as_ref() {
                        let _ = web_sys::Url::revoke_object_url(old);
                    }
                    blob_url.set(Some(created));
                    blob_for_instance.set(Some(instance));
                }
            } else {
                invalid_video_bytes.set(true);
            }
        }
    });

    use_drop(move || {
        #[cfg(target_arch = "wasm32")]
        if let Ok(guard) = blob_url.try_peek() {
            if let Some(url) = guard.as_ref() {
                let _ = web_sys::Url::revoke_object_url(url);
            }
        }
    });

    let status = FILE_DOWNLOADS.read().get(&instance).cloned();
    let thumb_data_url: Option<String> = thumb_att.as_ref().and_then(|tref| {
        if let Some(FileDownloadStatus::Ready(bytes)) = FILE_DOWNLOADS.read().get(&tref.instance) {
            if fora_media_v2_core::is_valid_webp_thumb(bytes) {
                return Some(format!("data:image/webp;base64,{}", BASE64.encode(bytes)));
            }
        }
        None
    });
    let is_showing = *revealed.read() && !*user_hidden.read();
    let att_load = att.clone();
    let att_load_poster = att.clone();
    let att_retry = att.clone();
    let att_dl = att.clone();
    let current_url = blob_url.read().clone();

    rsx! {
        div { class: "rounded-xl border border-border bg-surface/60 overflow-hidden flex flex-col",
            div { class: "px-3 py-2 flex items-center justify-between gap-2 flex-wrap border-b border-border/50",
                div { class: "flex items-center gap-2 min-w-0",
                    Ld { icon: LdFilm, size: 15, class: "text-accent flex-shrink-0" }
                    div { class: "min-w-0",
                        div { class: "text-xs font-semibold text-text truncate",
                            title: "{filename}",
                            "{filename}"
                        }
                        div { class: "flex items-center gap-1.5 text-[11px] text-text-muted flex-wrap",
                            span { class: "px-1.5 py-0.5 rounded bg-panel border border-border/60 font-mono text-[10px]",
                                "{badge}"
                            }
                            span { "{size_label}" }
                            if sealed {
                                span { class: "inline-flex items-center gap-0.5 text-emerald-500",
                                    Ld { icon: LdLock, size: 10 }
                                    {t("E2E")}
                                }
                            }
                            if nsfw {
                                span { class: "px-1.5 py-0.5 rounded bg-red-500/15 text-red-400 border border-red-500/30 font-semibold text-[10px]",
                                    "NSFW"
                                }
                            }
                        }
                    }
                }
                div { class: "flex items-center gap-1.5 flex-shrink-0",
                    if is_showing {
                        if let Some(FileDownloadStatus::Ready(bytes)) = status.clone() {
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-border bg-panel hover:bg-surface text-text text-xs font-medium transition-colors",
                                onclick: move |_| {
                                    user_hidden.set(true);
                                    revealed.set(false);
                                    autoplay_requested.set(false);
                                },
                                Ld { icon: LdEyeOff, size: 12 }
                                span { {t("Hide")} }
                            }
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors",
                                onclick: move |_| {
                                    if let Err(err) = trigger_binary_download(
                                        &att_dl.filename,
                                        &att_dl.mime,
                                        &bytes,
                                    ) {
                                        crate::components::app::toasts::show_error(err);
                                    }
                                },
                                Ld { icon: LdDownload, size: 12 }
                                span { {t("Save file")} }
                            }
                        } else if let Some(FileDownloadStatus::Loading { done, total }) = status.clone() {
                            span { class: "text-xs text-accent font-medium",
                                {tf("Loading video ({done}/{total})…", &[("done", &done.to_string()), ("total", &total.to_string())])}
                            }
                        }
                    } else {
                        button {
                            r#type: "button",
                            class: if nsfw {
                                "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-red-400 text-xs font-medium transition-colors"
                            } else {
                                "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-panel hover:bg-surface text-text text-xs font-medium transition-colors"
                            },
                            onclick: move |_| {
                                user_hidden.set(false);
                                revealed.set(true);
                                autoplay_requested.set(true);
                                if !matches!(
                                    FILE_DOWNLOADS.peek().get(&instance),
                                    Some(FileDownloadStatus::Ready(_) | FileDownloadStatus::Loading { .. })
                                ) {
                                    let req_att = att_load.clone();
                                    spawn(async move {
                                        if let Err(err) = download_file_attachment(owner, req_att).await {
                                            crate::components::app::toasts::show_error(err);
                                        }
                                    });
                                }
                            },
                            Ld { icon: LdPlay, size: 12, class: if nsfw { "text-red-400" } else { "text-accent" } }
                            span { {if nsfw { t("Reveal NSFW video") } else { t("Load video") }} }
                        }
                    }
                }
            }
            if let Some(FileDownloadStatus::Failed(err)) = status.clone() {
                div { class: "px-3 py-2 bg-red-500/10 border-t border-red-500/30 flex items-center justify-between gap-2 flex-wrap text-[11px]",
                    span { class: "text-red-400 break-words", "{err}" }
                    button {
                        r#type: "button",
                        class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-text font-medium",
                        onclick: move |_| {
                            let req_att = att_retry.clone();
                            revealed.set(true);
                            user_hidden.set(false);
                            spawn(async move {
                                let _ = download_file_attachment(owner, req_att).await;
                            });
                        },
                        {t("Retry")}
                    }
                }
            }
            if !is_showing {
                if let Some(poster_url) = thumb_data_url {
                    div { class: "p-2 flex justify-start",
                        button {
                            r#type: "button",
                            class: "relative inline-block rounded-lg bg-black/80 overflow-hidden group cursor-pointer border border-border/60",
                            onclick: move |_| {
                                user_hidden.set(false);
                                revealed.set(true);
                                autoplay_requested.set(true);
                                if !matches!(
                                    FILE_DOWNLOADS.peek().get(&instance),
                                    Some(FileDownloadStatus::Ready(_) | FileDownloadStatus::Loading { .. })
                                ) {
                                    let req_att = att_load_poster.clone();
                                    spawn(async move {
                                        if let Err(err) = download_file_attachment(owner, req_att).await {
                                            crate::components::app::toasts::show_error(err);
                                        }
                                    });
                                }
                            },
                            img {
                                src: "{poster_url}",
                                alt: "{filename}",
                                class: if nsfw {
                                    "max-w-[240px] max-h-[160px] w-auto h-auto object-contain blur-xl opacity-50 block"
                                } else {
                                    "max-w-[240px] max-h-[160px] w-auto h-auto object-contain group-hover:opacity-90 transition-opacity block"
                                },
                            }
                            div { class: "absolute inset-0 flex items-center justify-center bg-black/25 group-hover:bg-black/35 transition-colors",
                                div { class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-black/75 text-white text-[11px] font-semibold shadow-lg",
                                    Ld { icon: LdPlay, size: 12, class: "text-accent" }
                                    span { "{badge} · {size_label}" }
                                }
                            }
                        }
                    }
                }
            }
            if is_showing {
                if *invalid_video_bytes.read() {
                    p { class: "px-3 py-2 text-[11px] text-amber-500",
                        {t("Video signature check failed. Use Save file to inspect locally.")}
                    }
                } else if let Some(url) = current_url {
                    {
                        let dom_id = format!(
                            "fora-vid-f-{}",
                            bs58::encode(&instance[..8]).into_string()
                        );
                        let dom_id_mount = dom_id.clone();
                        let should_autoplay = *autoplay_requested.read();
                        rsx! {
                            div { class: "p-2 bg-black/80 flex justify-center",
                                video {
                                    id: "{dom_id}",
                                    controls: true,
                                    playsinline: true,
                                    autoplay: should_autoplay,
                                    preload: "auto",
                                    class: "w-full max-h-[540px] rounded-lg bg-black",
                                    src: "{url}",
                                    onmounted: move |_| {
                                        if *autoplay_requested.peek() {
                                            autoplay_video_by_id(&dom_id_mount);
                                        }
                                    },
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Render universal file attachment cards (inline HTML5 video player for WebM/MP4/OGV/MOV,
/// inline audio player, and safe explicit Download for documents/archives).
#[component]
pub fn FileAttachmentCards(owner: KeySetId, attachments: Vec<ParsedFileAttachment>) -> Element {
    if attachments.is_empty() {
        return rsx! {};
    }
    rsx! {
        div { class: "mt-2.5 flex flex-col gap-2",
            for item in attachments {
                {
                    let att = item.att.clone();
                    let key_str = bs58::encode(att.instance).into_string();
                    if inline_video_hint_mime(&att.filename, &att.mime).is_some() {
                        rsx! {
                            div { key: "vid-att-{key_str}",
                                InlineVideoAttachment { owner, item }
                            }
                        }
                    } else {
                        let status = FILE_DOWNLOADS.read().get(&att.instance).cloned();
                        let is_audio = is_safe_inline_audio_mime(&att.mime);
                        let size_label = format_file_size(att.total_bytes);
                        let att_dl = att.clone();
                        let att_audio = att.clone();
                        rsx! {
                            div {
                                key: "file-att-{key_str}",
                                class: "rounded-xl border border-border bg-surface/60 px-3 py-2.5 flex flex-col gap-2",
                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                    div { class: "flex items-center gap-2 min-w-0",
                                        Ld { icon: LdFileText, size: 16, class: "text-accent flex-shrink-0" }
                                        div { class: "min-w-0",
                                            div { class: "text-xs font-semibold text-text truncate",
                                                title: "{att.filename}",
                                                "{att.filename}"
                                            }
                                            div { class: "flex items-center gap-1.5 text-[11px] text-text-muted flex-wrap",
                                                span { "{size_label}" }
                                                span { "·" }
                                                span { class: "font-mono", "{att.mime}" }
                                                if att.sealed {
                                                    span { class: "inline-flex items-center gap-0.5 text-emerald-500",
                                                        Ld { icon: LdLock, size: 10 }
                                                        {t("E2E")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    match status.clone() {
                                        Some(FileDownloadStatus::Loading { done, total }) => rsx! {
                                            span { class: "text-xs text-accent font-medium",
                                                {tf("Downloading ({done}/{total})…", &[("done", &done.to_string()), ("total", &total.to_string())])}
                                            }
                                        },
                                        Some(FileDownloadStatus::Ready(bytes)) => rsx! {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors",
                                                onclick: move |_| {
                                                    if let Err(err) = trigger_binary_download(
                                                        &att_dl.filename,
                                                        &att_dl.mime,
                                                        &bytes,
                                                    ) {
                                                        crate::components::app::toasts::show_error(err);
                                                    }
                                                },
                                                Ld { icon: LdDownload, size: 13 }
                                                span { {t("Save file")} }
                                            }
                                        },
                                        _ => rsx! {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-border bg-panel hover:bg-surface text-text text-xs font-medium transition-colors",
                                                onclick: move |_| {
                                                    let att_req = att_dl.clone();
                                                    spawn(async move {
                                                        match download_file_attachment(owner, att_req.clone()).await {
                                                            Ok(bytes) => {
                                                                if !is_safe_inline_audio_mime(&att_req.mime) {
                                                                    let _ = trigger_binary_download(
                                                                        &att_req.filename,
                                                                        &att_req.mime,
                                                                        &bytes,
                                                                    );
                                                                }
                                                            }
                                                            Err(err) => crate::components::app::toasts::show_error(err),
                                                        }
                                                    });
                                                },
                                                Ld { icon: LdDownload, size: 13, class: "text-accent" }
                                                span { {if is_audio { t("Load audio") } else { t("Download") }} }
                                            }
                                        },
                                    }
                                }
                                if let Some(FileDownloadStatus::Failed(err)) = status.clone() {
                                    p { class: "text-[11px] text-red-400", "{err}" }
                                }
                                if is_audio {
                                    if let Some(FileDownloadStatus::Ready(bytes)) = status {
                                        {
                                            let data_url = format!(
                                                "data:{};base64,{}",
                                                att_audio.mime,
                                                BASE64.encode(&bytes)
                                            );
                                            rsx! {
                                                audio {
                                                    controls: true,
                                                    class: "w-full h-9",
                                                    src: "{data_url}",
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

/// Render cryptographically verified inline attestation badges (`[fora-attest:...]`)
/// or pinned profile attestations.
#[component]
pub fn AttestationCard(payload: AttestationPayloadV1) -> Element {
    match payload {
        AttestationPayloadV1::MutualLink(link) => {
            let a_short: String = bs58::encode(link.member_a_id())
                .into_string()
                .chars()
                .take(10)
                .collect();
            let b_short: String = bs58::encode(link.member_b_id())
                .into_string()
                .chars()
                .take(10)
                .collect();
            rsx! {
                div { class: "rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs space-y-1",
                    div { class: "flex items-center gap-1.5 text-emerald-500 font-semibold",
                        Ld { icon: LdShieldCheck, size: 14 }
                        span { {t("Verified cross-identity link (Ed25519 + ML-DSA-65)")} }
                    }
                    div { class: "text-text flex flex-wrap items-center gap-1.5",
                        span { class: "font-semibold", "{link.label_a}" }
                        span { class: "text-text-muted text-[11px]", "({link.board_a_name} · {a_short}…)" }
                        span { class: "text-emerald-500 font-bold", "↔" }
                        span { class: "font-semibold", "{link.label_b}" }
                        span { class: "text-text-muted text-[11px]", "({link.board_b_name} · {b_short}…)" }
                    }
                }
            }
        }
        AttestationPayloadV1::RoleReputation(rep) => {
            let owner_signed = rep.is_board_owner_signed();
            let id_short: String = bs58::encode(rep.member_id)
                .into_string()
                .chars()
                .take(10)
                .collect();
            rsx! {
                div { class: "rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs space-y-1",
                    div { class: "flex items-center gap-1.5 text-emerald-500 font-semibold",
                        Ld { icon: LdCheck, size: 14 }
                        span {
                            {if owner_signed {
                                t("Verified forum-owner role attestation")
                            } else {
                                t("Verified signed reputation attestation")
                            }}
                        }
                    }
                    div { class: "text-text flex flex-wrap items-center gap-1.5",
                        span { class: "font-semibold", "{rep.member_label}" }
                        span { class: "px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-500 text-[10px] font-semibold",
                            "{rep.role.label()}"
                        }
                        span { class: "text-text-muted",
                            {tf("on {forum}", &[("forum", &rep.source_board_name)])}
                        }
                        span { class: "text-[11px] font-mono text-text-muted", "({id_short}…)" }
                        if rep.topic_count > 0 || rep.reply_count > 0 {
                            span { class: "text-[11px] text-text-muted",
                                "· " {tf("{topics} topics, {replies} replies", &[("topics", &rep.topic_count.to_string()), ("replies", &rep.reply_count.to_string())])}
                            }
                        }
                    }
                }
            }
        }
    }
}
