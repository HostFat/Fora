//! UI widgets for universal file attachments (`fora-file-contract`) and inline
//! verified cryptographic attestation cards (`[fora-attest:...]`).

use crate::components::app::file_contract::{
    download_file_attachment, encode_file_token, trigger_binary_download, upload_file_attachment,
    FileDownloadStatus, FILE_DOWNLOADS,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdCheck, LdDownload, LdFileText, LdLock, LdPaperclip, LdShieldCheck,
};
use fora_attestation_core::AttestationPayloadV1;
use fora_core::crypto::KeySetId;
use fora_file_core::{is_safe_inline_audio_mime, FileAttachmentRefV1};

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
            title: t("Attach file (PDF, audio, zip, text/code — up to 20 MiB)"),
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
                                match upload_file_attachment(
                                    owner,
                                    filename,
                                    raw_mime,
                                    bytes.to_vec(),
                                    move |done, total| {
                                        progress_text.set(format!("{done}/{total}"));
                                    },
                                )
                                .await
                                {
                                    Ok(att) => {
                                        on_attached.call(encode_file_token(&att));
                                        crate::components::app::toasts::show(t("File attached."));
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

/// Render universal file attachment cards (with safe explicit Download and inline audio player).
#[component]
pub fn FileAttachmentCards(owner: KeySetId, attachments: Vec<FileAttachmentRefV1>) -> Element {
    if attachments.is_empty() {
        return rsx! {};
    }
    rsx! {
        div { class: "mt-2.5 flex flex-col gap-2",
            for att in attachments {
                {
                    let key_str = bs58::encode(att.instance).into_string();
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
