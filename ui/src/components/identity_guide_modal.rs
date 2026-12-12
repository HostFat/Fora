//! Compact guide explaining how Identities, Proof-of-Work (PoW), and GhostKey
//! relate to each other. Opened from the Identities drawer, Open Join modal,
//! spectator preview banner, and About modal.

use crate::components::device_drawer::{open as open_device, DeviceTab};
use crate::components::icons::Ld;
use crate::i18n::t;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdCpu, LdInfo, LdKeyRound, LdShieldCheck, LdX};

pub static IDENTITY_GUIDE_MODAL: GlobalSignal<bool> = Global::new(|| false);
pub static IDENTITY_GUIDE_CONTEXT: GlobalSignal<Option<String>> = Global::new(|| None);

pub fn open() {
    *IDENTITY_GUIDE_CONTEXT.write() = None;
    *IDENTITY_GUIDE_MODAL.write() = true;
}

pub fn open_with_context(context_note: String) {
    *IDENTITY_GUIDE_CONTEXT.write() = Some(context_note);
    *IDENTITY_GUIDE_MODAL.write() = true;
}

pub fn close() {
    *IDENTITY_GUIDE_MODAL.write() = false;
    *IDENTITY_GUIDE_CONTEXT.write() = None;
}

#[component]
pub fn IdentityGuideModal() -> Element {
    if !*IDENTITY_GUIDE_MODAL.read() {
        return rsx! {};
    }

    rsx! {
        div {
            class: "fixed inset-0 z-[60] flex items-center justify-center p-4",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    close();
                }
            },
            div {
                class: "absolute inset-0 bg-black/55",
                onclick: move |_| close(),
            }
            div {
                class: "relative z-10 w-full max-w-lg bg-panel border border-border rounded-xl shadow-xl overflow-hidden flex flex-col max-h-[90vh]",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "px-5 py-4 border-b border-border flex items-center justify-between gap-2",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdInfo, size: 18, class: "text-accent flex-shrink-0" }
                        h3 { class: "text-base font-semibold text-text truncate",
                            {t("How Identities, PoW & GhostKey work")}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 text-text-muted hover:text-text transition-colors flex-shrink-0",
                        aria_label: t("Close"),
                        onclick: move |_| close(),
                        Ld { icon: LdX, size: 16 }
                    }
                }

                // Body
                div { class: "px-5 py-4 space-y-3.5 overflow-y-auto text-xs text-text-muted leading-relaxed",
                    if let Some(ref ctx_note) = *IDENTITY_GUIDE_CONTEXT.read() {
                        div { class: "rounded-xl border border-accent/40 bg-accent/15 px-3.5 py-2.5 text-xs sm:text-sm font-medium text-text",
                            "{ctx_note}"
                        }
                    }
                    // 30-second visual mental model
                    div { class: "rounded-xl border border-accent/30 bg-accent/10 px-3.5 py-2.5 text-text space-y-1.5",
                        div { class: "font-semibold text-xs text-text",
                            {t("In short: how they fit together")}
                        }
                        div { class: "flex flex-wrap items-center gap-1.5 text-[11px]",
                            span { class: "px-2 py-0.5 rounded-full bg-panel border border-border font-medium text-text",
                                {t("1. Pick an Identity")}
                            }
                            span { class: "text-text-muted", "→" }
                            span { class: "px-2 py-0.5 rounded-full bg-panel border border-border font-medium text-text",
                                {t("2. Join with free PoW")}
                            }
                            span { class: "text-text-muted italic", {t("or")} }
                            span { class: "px-2 py-0.5 rounded-full bg-panel border border-accent/40 font-medium text-accent",
                                {t("3. Skip PoW with GhostKey")}
                            }
                        }
                        p { class: "text-xs text-text-muted",
                            {t("You always start with a local Identity. Proof-of-Work is the free anti-spam check anyone can use; GhostKey is an optional pass you can attach to an identity to skip PoW.")}
                        }
                    }

                    // Card 1: Identity
                    div { class: "rounded-xl border border-border bg-surface/60 p-3.5 space-y-1.5",
                        div { class: "flex items-center gap-2 text-sm font-semibold text-text",
                            Ld { icon: LdKeyRound, size: 15, class: "text-accent flex-shrink-0" }
                            span { {t("1. Identity (your local key)")} }
                        }
                        p {
                            {t("An identity is a cryptographic keypair stored on your device — no server account or email is needed. Your 24-word recovery phrase backs up your HD identities and forums across devices.")}
                        }
                        p {
                            {t("You can create multiple separate identities (aliases) so your posts in different forums cannot be linked together.")}
                        }
                    }

                    // Card 2: PoW
                    div { class: "rounded-xl border border-border bg-surface/60 p-3.5 space-y-1.5",
                        div { class: "flex items-center gap-2 text-sm font-semibold text-text",
                            Ld { icon: LdCpu, size: 15, class: "text-accent flex-shrink-0" }
                            span { {t("2. Proof-of-Work / PoW (free anti-spam)")} }
                        }
                        p {
                            {t("Because Freenet has no central server to block bots, public forums can ask your device to solve a quick cryptographic puzzle (usually a few seconds) when joining or posting.")}
                        }
                        p {
                            {t("Identity PoW is computed once per identity (and reused across forums); posting PoW, when enabled by a forum, runs briefly per post.")}
                        }
                    }

                    // Card 3: GhostKey
                    div { class: "rounded-xl border border-border bg-surface/60 p-3.5 space-y-1.5",
                        div { class: "flex items-center gap-2 text-sm font-semibold text-text",
                            Ld { icon: LdShieldCheck, size: 15, class: "text-accent flex-shrink-0" }
                            span { {t("3. GhostKey (optional fast pass)")} }
                        }
                        p {
                            {t("A GhostKey is an optional Freenet donation certificate you can link to an identity. It lets you skip PoW waits, join GhostKey-only forums, and add a verifiable anti-spam badge in Explore.")}
                        }
                        p {
                            {t("Privacy note: attaching a GhostKey makes its fingerprint visible wherever you use it. Keep a separate identity without a GhostKey if you want full unlinkability.")}
                        }
                    }
                }

                // Footer
                div { class: "px-5 py-3 border-t border-border flex items-center justify-between gap-2 bg-surface/40",
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs text-text transition-colors",
                        onclick: move |_| {
                            close();
                            open_device(DeviceTab::Identities);
                        },
                        {t("Manage identities")}
                    }
                    button {
                        r#type: "button",
                        class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium transition-colors",
                        onclick: move |_| close(),
                        {t("Got it")}
                    }
                }
            }
        }
    }
}
