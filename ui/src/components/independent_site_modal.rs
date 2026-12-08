//! Reusable 1-click Independent Site / Mirror publishing modal.
//!
//! Exposed in two places (Option 2):
//! 1. Forum Settings (`edit_board_modal.rs`) — dedicated forum site that lands
//!    visitors straight on that forum via `site-config.json`.
//! 2. Device Drawer (`device_drawer.rs`) — generic personal/community Fora mirror.

use crate::components::app::{
    published_sites_for_scope, remove_published_site_record, save_published_site_record, toasts,
    INDEPENDENT_SITE_MODAL,
};
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::site_mirror::{
    publish_independent_site, trigger_text_download, MirrorScope, PublishMode, PublishRequest,
    PublishResult,
};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdCheck, LdCopy, LdDownload, LdExternalLink, LdGlobe, LdLock, LdRefreshCw, LdShieldAlert,
    LdTrash2, LdX,
};

#[component]
pub fn IndependentSiteModal() -> Element {
    // STRICT Dioxus hook ordering: every hook MUST live unconditionally above
    // any early `return rsx! {}`.
    let mut mode = use_signal(|| PublishMode::Updatable);
    let mut site_title = use_signal(String::new);
    let mut publishing = use_signal(|| false);
    let mut progress_msg = use_signal(String::new);
    let mut error_msg = use_signal(|| Option::<String>::None);
    let mut last_result = use_signal(|| Option::<PublishResult>::None);
    let mut last_scope_key = use_signal(String::new);

    let modal_ctx = INDEPENDENT_SITE_MODAL.read().clone();

    // Reset form state whenever the modal opens for a different scope.
    use_effect(move || {
        if let Some(ctx) = INDEPENDENT_SITE_MODAL.read().clone() {
            let key = ctx.scope.prefs_key();
            if *last_scope_key.peek() != key {
                last_scope_key.set(key);
                let (saved_up, saved_imm) = published_sites_for_scope(&ctx.scope);
                let preferred = saved_up.as_ref().or(saved_imm.as_ref());
                let title = preferred
                    .filter(|r| !r.site_title.trim().is_empty())
                    .map(|r| r.site_title.clone())
                    .unwrap_or_else(|| ctx.initial_title.clone());
                site_title.set(title);
                mode.set(if saved_up.is_some() || saved_imm.is_none() {
                    PublishMode::Updatable
                } else {
                    PublishMode::Immutable
                });
                error_msg.set(None);
                progress_msg.set(String::new());
                last_result.set(None);
            }
        } else if !last_scope_key.peek().is_empty() {
            last_scope_key.set(String::new());
        }
    });

    let Some(ctx) = modal_ctx else {
        return rsx! {};
    };

    let is_forum_scope = matches!(ctx.scope, MirrorScope::Forum { .. });
    let (saved_updatable, saved_immutable) = published_sites_for_scope(&ctx.scope);
    let current_ui_ver = env!("WEB_CONTAINER_VERSION");
    let current_ui_label = if current_ui_ver.is_empty() {
        format!("v{}", env!("CARGO_PKG_VERSION"))
    } else {
        format!("v{current_ui_ver}")
    };
    let has_master_seed = crate::util::hd_wallet::cached_active_master_seed().is_some();

    let active_mode = *mode.read();
    let is_busy = *publishing.read();
    let existing_for_mode = match active_mode {
        PublishMode::Updatable => saved_updatable.clone(),
        PublishMode::Immutable => saved_immutable.clone(),
    };
    let can_update_existing =
        active_mode == PublishMode::Updatable && saved_updatable.is_some();

    let action_label = if is_busy {
        t("Publishing…")
    } else if active_mode == PublishMode::Immutable {
        t("Publish immutable site (burn-key)")
    } else if can_update_existing {
        tf("Update my site to {ver}", &[("ver", &current_ui_label)])
    } else {
        t("Publish independent site")
    };

    // Only overlay `last_result` when it matches the currently selected mode.
    let matching_last_result = last_result.read().as_ref().and_then(|r| {
        let matches = match active_mode {
            PublishMode::Updatable => !r.record.immutable,
            PublishMode::Immutable => r.record.immutable,
        };
        if matches {
            Some(r.clone())
        } else {
            None
        }
    });

    let displayed_record = matching_last_result
        .as_ref()
        .map(|r| r.record.clone())
        .or(existing_for_mode);
    let displayed_keys_toml = matching_last_result.and_then(|r| r.keys_toml);

    let close_modal = move || {
        if !*publishing.peek() {
            *INDEPENDENT_SITE_MODAL.write() = None;
        }
    };

    let scope_for_publish = ctx.scope.clone();
    let scope_for_remove = ctx.scope.clone();
    let prev_ver_for_publish = saved_updatable.as_ref().map(|r| r.container_version);

    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center p-4",
            role: "dialog",
            aria_modal: "true",
            tabindex: "-1",
            onkeydown: move |evt| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    close_modal();
                }
            },
            // Backdrop
            div {
                class: "absolute inset-0 bg-black/60",
                onclick: move |_| close_modal(),
            }
            // Panel
            div {
                class: "relative z-10 w-full max-w-lg bg-panel border border-border rounded-xl shadow-2xl max-h-[90vh] overflow-y-auto",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-start justify-between gap-3 px-5 py-4 border-b border-border",
                    div { class: "flex items-center gap-2.5 min-w-0",
                        div { class: "w-9 h-9 rounded-lg bg-accent/15 text-accent flex items-center justify-center flex-shrink-0",
                            Ld { icon: LdGlobe, size: 18 }
                        }
                        div { class: "min-w-0",
                            h2 { class: "text-base font-semibold text-text truncate",
                                {if is_forum_scope {
                                    t("Independent forum site")
                                } else {
                                    t("Independent Fora mirror")
                                }}
                            }
                            p { class: "text-xs text-text-muted truncate",
                                {if is_forum_scope {
                                    t("Publish a dedicated Freenet URL controlled only by you")
                                } else {
                                    t("Publish your own Freenet mirror controlled only by you")
                                }}
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface transition-colors",
                        title: t("Close"),
                        aria_label: t("Close"),
                        disabled: is_busy,
                        onclick: move |_| close_modal(),
                        Ld { icon: LdX, size: 16 }
                    }
                }

                // Body
                div { class: "p-5 space-y-4 text-xs",
                    // 2-line clear warning on personal/community mirrors vs sharing updatable mirrors with strangers
                    div { class: "rounded-lg border border-amber-500/35 bg-amber-500/10 p-3 flex items-start gap-2.5 text-amber-200/95 leading-relaxed",
                        span { class: "mt-0.5 flex-shrink-0 text-amber-300",
                            Ld { icon: LdShieldAlert, size: 16 }
                        }
                        p {
                            {t("A personal or community mirror stays completely independent of the official Fora URL and keys. Share an updatable mirror only with people who trust you with its signing key — when sharing publicly with strangers, choose Immutable forever.")}
                        }
                    }

                    // Mode selector
                    div { class: "space-y-2",
                        div { class: "text-xs font-medium text-text",
                            {t("Update & custody mode")}
                        }
                        div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2.5",
                            button {
                                r#type: "button",
                                disabled: is_busy,
                                class: if active_mode == PublishMode::Updatable {
                                    "text-left rounded-lg border-2 border-accent bg-accent/10 p-3 space-y-1 transition-colors"
                                } else {
                                    "text-left rounded-lg border border-border bg-surface hover:bg-surface-hover p-3 space-y-1 transition-colors"
                                },
                                onclick: move |_| mode.set(PublishMode::Updatable),
                                div { class: "flex items-center gap-1.5 font-semibold text-text",
                                    Ld { icon: LdRefreshCw, size: 14, class: "text-accent flex-shrink-0" }
                                    span { {t("Updatable (your key)")} }
                                }
                                p { class: "text-[11px] text-text-muted leading-snug",
                                    {if has_master_seed {
                                        t("Ship future UI updates to the same URL. Signing key is derived from your 24-word recovery phrase.")
                                    } else {
                                        t("Ship future UI updates to the same URL. Download web-container-keys.toml to keep update access.")
                                    }}
                                }
                            }
                            button {
                                r#type: "button",
                                disabled: is_busy,
                                class: if active_mode == PublishMode::Immutable {
                                    "text-left rounded-lg border-2 border-accent bg-accent/10 p-3 space-y-1 transition-colors"
                                } else {
                                    "text-left rounded-lg border border-border bg-surface hover:bg-surface-hover p-3 space-y-1 transition-colors"
                                },
                                onclick: move |_| mode.set(PublishMode::Immutable),
                                div { class: "flex items-center gap-1.5 font-semibold text-text",
                                    Ld { icon: LdLock, size: 14, class: "text-emerald-400 flex-shrink-0" }
                                    span { {t("Immutable forever")} }
                                }
                                p { class: "text-[11px] text-text-muted leading-snug",
                                    {t("Signed once with a throwaway key wiped immediately. Nobody can ever alter it. Best for public sharing.")}
                                }
                            }
                        }
                    }

                    // Site title input
                    div { class: "space-y-1.5",
                        label {
                            r#for: "independent-site-title",
                            class: "block text-xs font-medium text-text",
                            {t("Site title")}
                        }
                        input {
                            id: "independent-site-title",
                            r#type: "text",
                            maxlength: "80",
                            disabled: is_busy,
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text placeholder:text-text-muted focus:outline-none focus:border-accent",
                            placeholder: "Fora",
                            value: "{site_title}",
                            oninput: move |evt| site_title.set(evt.value()),
                        }
                        if is_forum_scope {
                            p { class: "text-[11px] text-text-muted",
                                {t("Opening the root URL of this site will land visitors directly on this forum.")}
                            }
                        }
                    }

                    // Progress banner
                    if is_busy && !progress_msg.read().is_empty() {
                        div { class: "rounded-lg border border-accent/30 bg-accent/10 px-3 py-2 text-xs text-accent flex items-center gap-2",
                            span { class: "inline-block w-2 h-2 rounded-full bg-accent animate-pulse flex-shrink-0" }
                            span { "{progress_msg}" }
                        }
                    }

                    // Error banner
                    if let Some(err) = error_msg.read().as_ref() {
                        div { class: "rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300 break-words",
                            "{err}"
                        }
                    }

                    // Primary publish/update action
                    div { class: "flex items-center justify-end gap-2 pt-1",
                        button {
                            r#type: "button",
                            disabled: is_busy,
                            class: "px-3.5 py-2 rounded-lg border border-border bg-surface hover:bg-surface-hover text-text font-medium transition-colors",
                            onclick: move |_| close_modal(),
                            {t("Close")}
                        }
                        button {
                            r#type: "button",
                            disabled: is_busy,
                            class: "px-4 py-2 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-50 text-white font-medium transition-colors inline-flex items-center gap-1.5",
                            onclick: move |_| {
                                if *publishing.peek() {
                                    return;
                                }
                                let selected_mode = *mode.peek();
                                let skey = scope_for_publish.prefs_key_for_mode(selected_mode);
                                let req = PublishRequest {
                                    scope: scope_for_publish.clone(),
                                    mode: selected_mode,
                                    site_title: site_title.peek().clone(),
                                    previous_version: if selected_mode == PublishMode::Updatable {
                                        prev_ver_for_publish
                                    } else {
                                        None
                                    },
                                };
                                publishing.set(true);
                                error_msg.set(None);
                                progress_msg.set(t("Preparing…"));
                                wasm_bindgen_futures::spawn_local(async move {
                                    let res = publish_independent_site(req, |step| {
                                        progress_msg.set(t(step));
                                    })
                                    .await;
                                    publishing.set(false);
                                    match res {
                                        Ok(published) => {
                                            save_published_site_record(skey, published.record.clone());
                                            last_result.set(Some(published));
                                            progress_msg.set(String::new());
                                            toasts::show(t("Independent site published on Freenet."));
                                        }
                                        Err(err) => {
                                            progress_msg.set(String::new());
                                            error_msg.set(Some(err));
                                        }
                                    }
                                });
                            },
                            Ld { icon: LdGlobe, size: 14 }
                            span { "{action_label}" }
                        }
                    }

                    // Published site details (for the active mode: Updatable or Immutable)
                    if let Some(rec) = displayed_record {
                        {
                            let open_url = format!("https://freenet.org/open/#{}/", rec.contract_id);
                            let local_url = format!("/v1/contract/web/{}/", rec.contract_id);
                            let open_url_copy = open_url.clone();
                            let cid_copy = rec.contract_id.clone();
                            let keys_toml_opt = displayed_keys_toml.clone();
                            let ver_badge = if rec.immutable {
                                t("Immutable forever")
                            } else {
                                tf("Updatable · rev {rev}", &[("rev", &rec.container_version.to_string())])
                            };
                            let remove_mode = if rec.immutable {
                                PublishMode::Immutable
                            } else {
                                PublishMode::Updatable
                            };
                            let remove_scope = scope_for_remove.clone();
                            rsx! {
                                div { class: "pt-3 border-t border-border/60 space-y-2.5",
                                    div { class: "flex items-center justify-between gap-2 flex-wrap",
                                        span { class: "inline-flex items-center gap-1.5 font-semibold text-emerald-400",
                                            Ld { icon: LdCheck, size: 14 }
                                            span { {t("Published site")} }
                                        }
                                        span { class: "px-2 py-0.5 rounded-full text-[11px] border border-border bg-surface text-text-muted",
                                            "{ver_badge}"
                                        }
                                    }
                                    // Shareable universal URL
                                    div { class: "flex items-center gap-1.5",
                                        input {
                                            r#type: "text",
                                            readonly: true,
                                            class: "flex-1 min-w-0 px-2.5 py-1.5 bg-surface border border-border rounded-lg font-mono text-[11px] text-text",
                                            value: "{open_url}",
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-2.5 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text inline-flex items-center gap-1 flex-shrink-0",
                                            title: t("Copy URL"),
                                            aria_label: t("Copy URL"),
                                            onclick: move |_| {
                                                crate::util::copy_to_clipboard(&open_url_copy);
                                                toasts::show(t("Site URL copied."));
                                            },
                                            Ld { icon: LdCopy, size: 13 }
                                            span { class: "hidden sm:inline", {t("Copy")} }
                                        }
                                    }
                                    div { class: "flex items-center flex-wrap gap-2",
                                        a {
                                            href: "{local_url}",
                                            target: "_blank",
                                            rel: "noopener noreferrer",
                                            class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-accent/15 hover:bg-accent/25 border border-accent/35 text-accent font-medium transition-colors",
                                            Ld { icon: LdExternalLink, size: 13 }
                                            span { {t("Open site")} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text-muted hover:text-text transition-colors",
                                            onclick: move |_| {
                                                crate::util::copy_to_clipboard(&cid_copy);
                                                toasts::show(t("Contract ID copied."));
                                            },
                                            Ld { icon: LdCopy, size: 13 }
                                            span { {t("Copy ID")} }
                                        }
                                        if let Some(toml) = keys_toml_opt {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
                                                onclick: move |_| {
                                                    if let Err(err) = trigger_text_download(
                                                        "web-container-keys.toml",
                                                        &toml,
                                                    ) {
                                                        toasts::show_error(err);
                                                    } else {
                                                        toasts::show(t("Downloaded web-container-keys.toml."));
                                                    }
                                                },
                                                Ld { icon: LdDownload, size: 13 }
                                                span { {t("Download keys TOML")} }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "ml-auto inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-red-500/10 border border-border hover:border-red-500/40 text-text-muted hover:text-red-400 transition-colors",
                                            title: t("Remove from list"),
                                            aria_label: t("Remove from list"),
                                            onclick: move |_| {
                                                let k = remove_scope.prefs_key_for_mode(remove_mode);
                                                remove_published_site_record(&k);
                                                // Also clean up any legacy unsuffixed immutable record
                                                if remove_mode == PublishMode::Immutable {
                                                    let base_k = remove_scope.prefs_key();
                                                    if crate::components::app::published_site_for_scope(&base_k)
                                                        .is_some_and(|r| r.immutable)
                                                    {
                                                        remove_published_site_record(&base_k);
                                                    }
                                                }
                                                last_result.set(None);
                                                toasts::show(t("Removed from saved list."));
                                            },
                                            Ld { icon: LdTrash2, size: 13 }
                                            span { class: "hidden sm:inline", {t("Remove from list")} }
                                        }
                                    }
                                    p { class: "text-[11px] text-text-muted leading-relaxed",
                                        {if rec.immutable {
                                            t("The ephemeral signing key was destroyed from memory. This URL is permanently immutable and does not depend on any maintainer key.")
                                        } else if rec.derived_from_seed {
                                            t("Controlled only by your key (restorable via your 24-word recovery phrase or the downloaded web-container-keys.toml).")
                                        } else {
                                            t("Controlled only by your key. Download and back up web-container-keys.toml so you can publish future updates.")
                                        }}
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
