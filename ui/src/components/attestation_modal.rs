//! Voluntary Cross-Identity Attestation generator, profile pinner, and offline
//! verifier modal (Option A portable tokens + Option B on-chain profile pinning).

use crate::components::app::attestation_contract::{
    build_mutual_link_attestation, build_role_reputation_attestation, pin_attestation_to_board,
};
use crate::components::app::BOARDS;
use crate::components::file_attachments::AttestationCard;
use crate::components::icons::Ld;
use crate::i18n::t;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdCopy, LdLink, LdPin, LdShieldCheck, LdX};
use fora_attestation_core::{decode_and_verify_portable_token, AttestationPayloadV1};
use fora_core::crypto::KeySetId;

pub static ATTESTATION_MODAL_OPEN: GlobalSignal<bool> = Global::new(|| false);

pub fn open_attestation_modal() {
    *ATTESTATION_MODAL_OPEN.write() = true;
}

pub fn close_attestation_modal() {
    *ATTESTATION_MODAL_OPEN.write() = false;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttestTab {
    MutualLink,
    RoleReputation,
    VerifyToken,
}

fn decode_key_id(b58: &str) -> Option<KeySetId> {
    let bytes = bs58::decode(b58).into_vec().ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(KeySetId::from_bytes(arr))
}

#[component]
pub fn AttestationModal() -> Element {
    let mut tab = use_signal(|| AttestTab::MutualLink);
    let mut board_a = use_signal(String::new);
    let mut board_b = use_signal(String::new);
    let mut source_board = use_signal(String::new);
    let mut target_pin_board = use_signal(String::new);
    let mut generated_payload = use_signal(|| None::<AttestationPayloadV1>);
    let mut generated_token = use_signal(String::new);
    let mut verify_input = use_signal(String::new);
    let mut verify_result = use_signal(|| None::<Result<AttestationPayloadV1, String>>);
    let mut busy = use_signal(|| false);

    if !*ATTESTATION_MODAL_OPEN.read() {
        return rsx! {};
    }

    let joined_boards: Vec<(String, String)> = {
        let mut list: Vec<(String, String)> = BOARDS
            .read()
            .map
            .iter()
            .filter(|(_, b)| !b.spectator)
            .map(|(vk, b)| (bs58::encode(vk.as_bytes()).into_string(), b.display_name()))
            .collect();
        list.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
        list
    };

    let active_tab = *tab.read();
    let current_payload = generated_payload.read().clone();
    let current_token = generated_token.read().clone();
    let tab_btn = |is_active: bool| {
        if is_active {
            "px-3 py-1.5 rounded-lg bg-accent text-white text-xs font-semibold transition-colors"
        } else {
            "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text-muted hover:text-text transition-colors"
        }
    };

    rsx! {
        div {
            class: "fixed inset-0 z-[75] flex items-center justify-center bg-black/60 backdrop-blur-xs p-3 sm:p-4",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| close_attestation_modal(),
            div {
                class: "w-full max-w-2xl max-h-[88vh] flex flex-col rounded-2xl border border-border bg-panel text-text shadow-2xl overflow-hidden",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-center justify-between gap-3 px-4 py-3 border-b border-border bg-surface/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdShieldCheck, size: 18, class: "text-accent flex-shrink-0" }
                        div { class: "min-w-0",
                            h2 { class: "text-sm sm:text-base font-bold text-text truncate",
                                {t("Cryptographic Identity Attestations")}
                            }
                            p { class: "text-[11px] text-text-muted",
                                {t("Voluntarily prove links between your separate forum identities or carry verified role reputation across forums.")}
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface",
                        aria_label: t("Close"),
                        onclick: move |_| close_attestation_modal(),
                        Ld { icon: LdX, size: 18 }
                    }
                }

                // Body
                div { class: "flex-1 overflow-y-auto p-4 space-y-4",
                    div { class: "flex items-center gap-1.5 flex-wrap",
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == AttestTab::MutualLink),
                            onclick: move |_| tab.set(AttestTab::MutualLink),
                            {t("Link two identities")}
                        }
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == AttestTab::RoleReputation),
                            onclick: move |_| tab.set(AttestTab::RoleReputation),
                            {t("Role & reputation")}
                        }
                        button {
                            r#type: "button",
                            class: tab_btn(active_tab == AttestTab::VerifyToken),
                            onclick: move |_| tab.set(AttestTab::VerifyToken),
                            {t("Verify token offline")}
                        }
                    }

                    if active_tab == AttestTab::MutualLink {
                        div { class: "space-y-3",
                            p { class: "text-xs text-text-muted",
                                {t("Creates a dual cross-signature (Identity A signs B, Identity B signs A). Nobody can forge it without holding both private keys.")}
                            }
                            div { class: "grid grid-cols-1 sm:grid-cols-2 gap-3",
                                div { class: "space-y-1",
                                    label { class: "text-xs font-semibold text-text-muted", {t("Forum A identity")} }
                                    select {
                                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                                        value: "{board_a}",
                                        onchange: move |e| board_a.set(e.value()),
                                        option { value: "", {t("Select forum…")} }
                                        for (bid, name) in joined_boards.iter() {
                                            option { key: "ba-{bid}", value: "{bid}", "{name}" }
                                        }
                                    }
                                }
                                div { class: "space-y-1",
                                    label { class: "text-xs font-semibold text-text-muted", {t("Forum B identity")} }
                                    select {
                                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                                        value: "{board_b}",
                                        onchange: move |e| {
                                            let v = e.value();
                                            if target_pin_board.peek().is_empty() {
                                                target_pin_board.set(v.clone());
                                            }
                                            board_b.set(v);
                                        },
                                        option { value: "", {t("Select forum…")} }
                                        for (bid, name) in joined_boards.iter() {
                                            option { key: "bb-{bid}", value: "{bid}", "{name}" }
                                        }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors",
                                onclick: move |_| {
                                    let Some(vk_a) = decode_key_id(&board_a.peek()) else {
                                        crate::components::app::toasts::show_error(t("Select both Forum A and Forum B."));
                                        return;
                                    };
                                    let Some(vk_b) = decode_key_id(&board_b.peek()) else {
                                        crate::components::app::toasts::show_error(t("Select both Forum A and Forum B."));
                                        return;
                                    };
                                    match build_mutual_link_attestation(vk_a, vk_b) {
                                        Ok((payload, token)) => {
                                            generated_payload.set(Some(payload));
                                            generated_token.set(token);
                                            crate::components::app::toasts::show(t("Dual-signed attestation generated."));
                                        }
                                        Err(err) => crate::components::app::toasts::show_error(err),
                                    }
                                },
                                Ld { icon: LdLink, size: 13 }
                                span { {t("Generate cross-identity proof")} }
                            }
                        }
                    } else if active_tab == AttestTab::RoleReputation {
                        div { class: "space-y-3",
                            p { class: "text-xs text-text-muted",
                                {t("Sign a portable proof of your role (Owner/Admin/Member) and post counts from a source forum.")}
                            }
                            div { class: "space-y-1",
                                label { class: "text-xs font-semibold text-text-muted", {t("Source forum")} }
                                select {
                                    class: "w-full sm:max-w-md px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                                    value: "{source_board}",
                                    onchange: move |e| source_board.set(e.value()),
                                    option { value: "", {t("Select forum…")} }
                                    for (bid, name) in joined_boards.iter() {
                                        option { key: "src-{bid}", value: "{bid}", "{name}" }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: "inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold transition-colors",
                                onclick: move |_| {
                                    let Some(vk) = decode_key_id(&source_board.peek()) else {
                                        crate::components::app::toasts::show_error(t("Select a source forum first."));
                                        return;
                                    };
                                    match build_role_reputation_attestation(vk) {
                                        Ok((payload, token)) => {
                                            generated_payload.set(Some(payload));
                                            generated_token.set(token);
                                            crate::components::app::toasts::show(t("Role attestation generated."));
                                        }
                                        Err(err) => crate::components::app::toasts::show_error(err),
                                    }
                                },
                                Ld { icon: LdShieldCheck, size: 13 }
                                span { {t("Generate role attestation")} }
                            }
                        }
                    } else {
                        div { class: "space-y-3",
                            textarea {
                                class: "w-full h-28 px-3 py-2 rounded-lg bg-surface border border-border text-xs font-mono text-text placeholder-text-muted",
                                placeholder: t("Paste a [fora-attest:...] token to verify offline…"),
                                value: "{verify_input}",
                                oninput: move |e| verify_input.set(e.value()),
                            }
                            div { class: "flex justify-end",
                                button {
                                    r#type: "button",
                                    class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-semibold",
                                    onclick: move |_| {
                                        let raw = verify_input.peek().clone();
                                        verify_result.set(Some(decode_and_verify_portable_token(&raw)));
                                    },
                                    {t("Verify offline")}
                                }
                            }
                            if let Some(res) = verify_result.read().clone() {
                                match res {
                                    Ok(payload) => rsx! { AttestationCard { payload } },
                                    Err(err) => rsx! {
                                        div { class: "rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-400",
                                            "{err}"
                                        }
                                    },
                                }
                            }
                        }
                    }

                    // Preview + Copy token (Option A) + Pin on Profile (Option B)
                    if active_tab != AttestTab::VerifyToken {
                        if let Some(payload) = current_payload {
                            div { class: "pt-3 border-t border-border space-y-3",
                                AttestationCard { payload: payload.clone() }
                                div { class: "flex flex-wrap items-center gap-2",
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-text font-medium",
                                        onclick: move |_| {
                                            crate::util::copy_to_clipboard(&current_token);
                                            crate::components::app::toasts::show(t(
                                                "Portable attestation token copied! Paste it into any post.",
                                            ));
                                        },
                                        Ld { icon: LdCopy, size: 13, class: "text-accent" }
                                        span { {t("Copy portable token (for posts)")} }
                                    }
                                    select {
                                        class: "px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                                        value: "{target_pin_board}",
                                        onchange: move |e| target_pin_board.set(e.value()),
                                        option { value: "", {t("Pin on forum profile…")} }
                                        for (bid, name) in joined_boards.iter() {
                                            option { key: "pin-{bid}", value: "{bid}", "{name}" }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        disabled: *busy.read() || target_pin_board.read().is_empty(),
                                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold transition-colors",
                                        onclick: move |_| {
                                            let Some(target_vk) = decode_key_id(&target_pin_board.peek()) else {
                                                return;
                                            };
                                            let p = payload.clone();
                                            busy.set(true);
                                            spawn(async move {
                                                match pin_attestation_to_board(target_vk, p).await {
                                                    Ok(()) => crate::components::app::toasts::show(t(
                                                        "Attestation pinned to your profile on this forum.",
                                                    )),
                                                    Err(err) => crate::components::app::toasts::show_error(err),
                                                }
                                                busy.set(false);
                                            });
                                        },
                                        Ld { icon: LdPin, size: 13 }
                                        span { {if *busy.read() { t("Pinning…") } else { t("Pin to profile") }} }
                                    }
                                }
                            }
                        }
                    }
                }

                // Footer
                div { class: "px-4 py-2.5 border-t border-border bg-surface/40 flex justify-end",
                    button {
                        r#type: "button",
                        class: "px-3.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text",
                        onclick: move |_| close_attestation_modal(),
                        {t("Close")}
                    }
                }
            }
        }
    }
}
