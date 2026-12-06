//! Contextual backup reminder modal shown after creating a new identity or forum.
//!
//! - For HD keys (default): nudges the user to save their 24-word Master Seed
//!   until they confirm they have backed it up.
//! - For Standalone keys (opt-out): immediately presents the dedicated 24-word
//!   phrase for that isolated key, noting it is excluded from the Master Seed
//!   and Personal Encrypted Vault.

use crate::i18n::{t, tf};
use crate::util::hd_wallet::{
    dismiss_backup_nudge, encode_seed_24_word_list, mark_backup_confirmed,
    needs_hd_backup_confirmation, HD_STORE,
};
use dioxus::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupNudgeMode {
    HdMasterSeed { context: String },
    StandaloneKey { label: String, words: Box<[String; 24]> },
}

pub static BACKUP_NUDGE: GlobalSignal<Option<BackupNudgeMode>> = Global::new(|| None);

/// Trigger the HD backup reminder if the user has not yet confirmed saving
/// their 24-word Master Seed recovery phrase.
pub fn trigger_hd_nudge(context: impl Into<String>) {
    if needs_hd_backup_confirmation() {
        let context = context.into();
        crate::util::defer(move || {
            *BACKUP_NUDGE.write() = Some(BackupNudgeMode::HdMasterSeed { context });
        });
    }
}

/// Immediately display the dedicated 24-word recovery phrase for a standalone
/// identity or board owner key (not covered by the Master Seed or Personal Vault).
pub fn show_standalone_phrase(label: impl Into<String>, seed: [u8; 32]) {
    let words = Box::new(encode_seed_24_word_list(&seed));
    let label = label.into();
    crate::util::defer(move || {
        *BACKUP_NUDGE.write() = Some(BackupNudgeMode::StandaloneKey { label, words });
    });
}

pub fn close() {
    crate::util::with_runtime(|| {
        *BACKUP_NUDGE.write() = None;
    });
}

#[component]
pub fn BackupNudgeModal() -> Element {
    let mut revealed = use_signal(|| false);
    let mut copied = use_signal(|| false);

    let mode = BACKUP_NUDGE.read().clone();
    let Some(mode) = mode else {
        return rsx! {};
    };

    let is_hd_mode = matches!(mode, BackupNudgeMode::HdMasterSeed { .. });

    let hd_words: Option<[String; 24]> = if is_hd_mode {
        HD_STORE
            .read()
            .as_ref()
            .map(|s| encode_seed_24_word_list(&s.master_seed))
    } else {
        None
    };

    rsx! {
        div {
            class: "fixed inset-0 z-50 bg-black/60 flex items-center justify-center p-4",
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
                    revealed.set(false);
                    copied.set(false);
                    if is_hd_mode {
                        crate::util::defer(|| {
                            dismiss_backup_nudge();
                            close();
                        });
                    } else {
                        close();
                    }
                }
            },
            onclick: move |_| {
                revealed.set(false);
                copied.set(false);
                if is_hd_mode {
                    crate::util::defer(|| {
                        dismiss_backup_nudge();
                        close();
                    });
                } else {
                    close();
                }
            },
            div {
                class: "bg-panel border border-border rounded-xl shadow-2xl max-w-lg w-full max-h-[90vh] flex flex-col overflow-hidden",
                onclick: move |e| e.stop_propagation(),

                match mode {
                    BackupNudgeMode::HdMasterSeed { context } => {
                        let words_opt = hd_words.clone();
                        let phrase_for_copy = words_opt
                            .as_ref()
                            .map(|w| w.join(" "))
                            .unwrap_or_default();
                        rsx! {
                            div { class: "px-5 py-4 border-b border-border flex items-center justify-between gap-3",
                                div { class: "flex items-center gap-2 min-w-0",
                                    span { class: "inline-flex items-center justify-center w-6 h-6 rounded-full bg-amber-500/15 text-amber-300 text-xs font-bold flex-shrink-0", "!" }
                                    h2 { class: "text-base font-semibold text-text truncate",
                                        {t("Back up your 24-word recovery phrase")}
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "text-text-muted hover:text-text text-sm px-2 py-1 rounded",
                                    aria_label: t("Close"),
                                    onclick: move |_| {
                                        revealed.set(false);
                                        copied.set(false);
                                        crate::util::defer(|| {
                                            dismiss_backup_nudge();
                                            close();
                                        });
                                    },
                                    "×"
                                }
                            }
                            div { class: "p-5 space-y-4 overflow-y-auto",
                                p { class: "text-xs sm:text-sm text-text",
                                    "{context}"
                                }
                                p { class: "text-xs text-text-muted",
                                    {t("Your identities, owned forums, and encrypted Personal Vault are protected by a single 24-word BIP-39 phrase. Write it down or store it in a password manager — if you lose this device without it, your keys cannot be recovered.")}
                                }

                                if let Some(words) = words_opt {
                                    div { class: "rounded-lg border border-border bg-surface/60 p-3 space-y-3",
                                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                                            span { class: "text-xs font-medium text-text",
                                                {t("Master Seed (24 words)")}
                                            }
                                            div { class: "flex items-center gap-2",
                                                button {
                                                    r#type: "button",
                                                    class: "px-2.5 py-1 rounded-md bg-panel hover:bg-surface-hover border border-border text-xs text-text",
                                                    onclick: move |_| {
                                                        let next = !*revealed.peek();
                                                        revealed.set(next);
                                                    },
                                                    {if *revealed.read() { t("Hide words") } else { t("Reveal words") }}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2.5 py-1 rounded-md bg-accent/15 hover:bg-accent/25 border border-accent/40 text-xs text-accent font-medium",
                                                    onclick: move |_| {
                                                        crate::util::copy_to_clipboard(&phrase_for_copy);
                                                        copied.set(true);
                                                        crate::components::app::toasts::show(t("24-word recovery phrase copied."));
                                                    },
                                                    {if *copied.read() { t("Copied!") } else { t("Copy 24 words") }}
                                                }
                                            }
                                        }
                                        if *revealed.read() {
                                            div { class: "grid grid-cols-2 sm:grid-cols-3 gap-1.5 font-mono text-xs",
                                                for (i, word) in words.iter().enumerate() {
                                                    div {
                                                        key: "{i}",
                                                        class: "flex items-center gap-1.5 px-2 py-1 rounded bg-panel border border-border/60",
                                                        span { class: "text-[10px] text-text-muted w-5 text-right select-none", "{i + 1}." }
                                                        span { class: "text-text select-all", "{word}" }
                                                    }
                                                }
                                            }
                                        } else {
                                            p { class: "text-[11px] text-text-muted italic",
                                                {t("Hidden to protect against shoulder-surfing. Click Reveal words or Copy 24 words above.")}
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "px-5 py-3.5 border-t border-border bg-surface/40 flex flex-wrap items-center justify-between gap-2",
                                button {
                                    r#type: "button",
                                    class: "text-xs text-text-muted hover:text-text underline",
                                    onclick: move |_| {
                                        revealed.set(false);
                                        copied.set(false);
                                        close();
                                        crate::components::device_drawer::open(
                                            crate::components::device_drawer::DeviceTab::Backup,
                                        );
                                    },
                                    {t("Open Backup settings")}
                                }
                                div { class: "flex items-center gap-2",
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs text-text",
                                        onclick: move |_| {
                                            revealed.set(false);
                                            copied.set(false);
                                            crate::util::defer(|| {
                                                dismiss_backup_nudge();
                                                close();
                                            });
                                        },
                                        {t("Remind me later")}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium",
                                        onclick: move |_| {
                                            revealed.set(false);
                                            copied.set(false);
                                            crate::util::defer(|| {
                                                mark_backup_confirmed();
                                                close();
                                                crate::components::app::toasts::show(t("Recovery phrase backup confirmed."));
                                            });
                                        },
                                        {t("I've saved my 24 words")}
                                    }
                                }
                            }
                        }
                    }
                    BackupNudgeMode::StandaloneKey { label, words } => {
                        let phrase_for_copy = words.join(" ");
                        rsx! {
                            div { class: "px-5 py-4 border-b border-border flex items-center justify-between gap-3",
                                div { class: "min-w-0",
                                    h2 { class: "text-base font-semibold text-text truncate",
                                        {tf("Independent key backup: {label}", &[("label", &label)])}
                                    }
                                    span { class: "inline-block mt-0.5 px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-[10px] text-amber-300 font-medium",
                                        {t("Standalone — NOT linked to Master Seed")}
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "text-text-muted hover:text-text text-sm px-2 py-1 rounded",
                                    aria_label: t("Close"),
                                    onclick: move |_| {
                                        copied.set(false);
                                        close();
                                    },
                                    "×"
                                }
                            }
                            div { class: "p-5 space-y-4 overflow-y-auto",
                                p { class: "text-xs text-text-muted",
                                    {t("Because you chose an independent key, it is excluded from your Master Seed and Personal Encrypted Vault. Save these 24 words now (or export an encrypted backup file) — without them this key cannot be recovered.")}
                                }
                                div { class: "rounded-lg border border-border bg-surface/60 p-3 space-y-3",
                                    div { class: "flex items-center justify-between gap-2",
                                        span { class: "text-xs font-medium text-text",
                                            {t("Dedicated 24-word key")}
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-2.5 py-1 rounded-md bg-accent/15 hover:bg-accent/25 border border-accent/40 text-xs text-accent font-medium",
                                            onclick: move |_| {
                                                crate::util::copy_to_clipboard(&phrase_for_copy);
                                                copied.set(true);
                                                crate::components::app::toasts::show(t("24-word key copied."));
                                            },
                                            {if *copied.read() { t("Copied!") } else { t("Copy 24 words") }}
                                        }
                                    }
                                    div { class: "grid grid-cols-2 sm:grid-cols-3 gap-1.5 font-mono text-xs",
                                        for (i, word) in words.iter().enumerate() {
                                            div {
                                                key: "{i}",
                                                class: "flex items-center gap-1.5 px-2 py-1 rounded bg-panel border border-border/60",
                                                span { class: "text-[10px] text-text-muted w-5 text-right select-none", "{i + 1}." }
                                                span { class: "text-text select-all", "{word}" }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "px-5 py-3.5 border-t border-border bg-surface/40 flex justify-end",
                                button {
                                    r#type: "button",
                                    class: "px-3.5 py-1.5 rounded-lg bg-accent hover:bg-accent-hover text-white text-xs font-medium",
                                    onclick: move |_| {
                                        copied.set(false);
                                        close();
                                    },
                                    {t("I've saved it")}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
