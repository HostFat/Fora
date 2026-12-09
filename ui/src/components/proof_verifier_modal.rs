//! Offline cryptographic proof verifier modal for exported Fora thread proofs
//! (`.json` bundles with original hybrid `Ed25519 + ML-DSA-65` signatures).

use crate::components::icons::Ld;
use crate::i18n::t;
use crate::util::thread_proof::{verify_thread_proof_json, VerifiedThreadProof};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdCheck, LdShieldCheck, LdUpload, LdX};

pub static PROOF_VERIFIER_OPEN: GlobalSignal<bool> = Global::new(|| false);

pub fn open_proof_verifier() {
    *PROOF_VERIFIER_OPEN.write() = true;
}

pub fn close_proof_verifier() {
    *PROOF_VERIFIER_OPEN.write() = false;
}

#[component]
pub fn ProofVerifierModal() -> Element {
    let mut raw_input = use_signal(String::new);
    let mut result = use_signal(|| None::<Result<VerifiedThreadProof, String>>);

    if !*PROOF_VERIFIER_OPEN.read() {
        return rsx! {};
    }

    let current_result = result.read().clone();

    rsx! {
        div {
            class: "fixed inset-0 z-[75] flex items-center justify-center bg-black/60 backdrop-blur-xs p-3 sm:p-4",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| close_proof_verifier(),
            div {
                class: "w-full max-w-2xl max-h-[88vh] flex flex-col rounded-2xl border border-border bg-panel text-text shadow-2xl overflow-hidden",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-center justify-between gap-3 px-4 py-3 border-b border-border bg-surface/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdShieldCheck, size: 18, class: "text-accent flex-shrink-0" }
                        div { class: "min-w-0",
                            h2 { class: "text-sm sm:text-base font-bold text-text truncate",
                                {t("Verify cryptographic thread proof")}
                            }
                            p { class: "text-[11px] text-text-muted",
                                {t("100% offline verification of hybrid Ed25519 + ML-DSA-65 signatures.")}
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface transition-colors",
                        aria_label: t("Close"),
                        onclick: move |_| close_proof_verifier(),
                        Ld { icon: LdX, size: 18 }
                    }
                }

                // Body
                div { class: "flex-1 overflow-y-auto p-4 space-y-3",
                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                        label { class: "text-xs font-medium text-text",
                            {t("Load a proof .json file or paste its JSON content below:")}
                        }
                        label { class: "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-text cursor-pointer transition-colors",
                            Ld { icon: LdUpload, size: 13, class: "text-accent" }
                            span { {t("Load .json file")} }
                            input {
                                r#type: "file",
                                accept: ".json,application/json",
                                class: "hidden",
                                onchange: move |evt| {
                                    let files = evt.files();
                                    if let Some(file) = files.into_iter().next() {
                                        spawn(async move {
                                            if let Ok(text) = file.read_string().await {
                                                let verified = verify_thread_proof_json(&text);
                                                raw_input.set(text);
                                                result.set(Some(verified));
                                            }
                                        });
                                    }
                                },
                            }
                        }
                    }

                    textarea {
                        class: "w-full h-32 px-3 py-2 rounded-lg bg-surface border border-border text-xs font-mono text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 resize-y",
                        placeholder: t("Paste exported Fora thread proof JSON here…"),
                        value: "{raw_input}",
                        oninput: move |evt| raw_input.set(evt.value()),
                    }

                    div { class: "flex items-center justify-end gap-2",
                        if !raw_input.read().is_empty() {
                            button {
                                r#type: "button",
                                class: "px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-text-muted",
                                onclick: move |_| {
                                    raw_input.set(String::new());
                                    result.set(None);
                                },
                                {t("Clear")}
                            }
                        }
                        button {
                            r#type: "button",
                            disabled: raw_input.read().trim().is_empty(),
                            class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white text-xs font-semibold transition-colors",
                            onclick: move |_| {
                                let txt = raw_input.peek().clone();
                                result.set(Some(verify_thread_proof_json(&txt)));
                            },
                            {t("Verify offline")}
                        }
                    }

                    if let Some(res) = current_result {
                        match res {
                            Ok(proof) => rsx! {
                                div { class: "rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5 space-y-2.5 text-xs",
                                    div { class: "flex items-center gap-2 text-emerald-500 font-semibold text-sm",
                                        Ld { icon: LdCheck, size: 16 }
                                        span { {t("All cryptographic signatures verified!")} }
                                    }
                                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]",
                                        div {
                                            span { class: "text-text-muted", {t("Topic:")} " " }
                                            span { class: "font-semibold text-text break-words", "{proof.topic_title}" }
                                        }
                                        div {
                                            span { class: "text-text-muted", {t("Forum:")} " " }
                                            span { class: "font-semibold text-text", "{proof.board_name}" }
                                        }
                                        div {
                                            span { class: "text-text-muted", {t("Verified posts:")} " " }
                                            span { class: "font-semibold text-text", "{proof.posts_verified}" }
                                        }
                                        div {
                                            span { class: "text-text-muted", {t("Unique authors:")} " " }
                                            span { class: "font-semibold text-text", "{proof.unique_authors}" }
                                        }
                                    }
                                    div { class: "text-[11px] font-mono text-text-muted break-all",
                                        "SHA-256: {proof.sha256_fingerprint}"
                                    }
                                    if !proof.posts.is_empty() {
                                        div { class: "space-y-1.5 max-h-56 overflow-y-auto pt-1 border-t border-emerald-500/20",
                                            for p in proof.posts.iter() {
                                                div {
                                                    key: "vp-{p.post_id}",
                                                    class: "rounded-lg border border-border bg-panel p-2 space-y-0.5",
                                                    div { class: "flex items-center justify-between gap-2 text-[11px]",
                                                        span { class: "font-semibold text-text truncate",
                                                            if p.is_op { "[OP] " }
                                                            "{p.author_label}"
                                                        }
                                                        span { class: "text-[10px] font-mono text-emerald-500 flex-shrink-0",
                                                            "✓ Ed25519 + ML-DSA-65"
                                                        }
                                                    }
                                                    div { class: "text-[10px] font-mono text-text-muted truncate",
                                                        "{p.author_id}"
                                                    }
                                                    if !p.text_preview.is_empty() {
                                                        p { class: "text-xs text-text line-clamp-2 break-words pt-0.5",
                                                            "{p.text_preview}"
                                                        }
                                                    } else if p.encrypted {
                                                        p { class: "text-[11px] italic text-text-muted",
                                                            {t("Encrypted private forum content (ciphertext signature verified).")}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            },
                            Err(err) => rsx! {
                                div { class: "rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-400 space-y-1",
                                    p { class: "font-semibold", {t("Verification failed — proof is invalid or tampered.")} }
                                    p { class: "font-mono text-[11px] break-words", "{err}" }
                                }
                            },
                        }
                    }
                }

                // Footer
                div { class: "px-4 py-2.5 border-t border-border bg-surface/40 flex justify-end",
                    button {
                        r#type: "button",
                        class: "px-3.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text",
                        onclick: move |_| close_proof_verifier(),
                        {t("Close")}
                    }
                }
            }
        }
    }
}
