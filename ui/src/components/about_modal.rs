//! "About Fora" panel: what the app is and the build/deployment
//! details a user needs when reporting a problem. Identities and backups live
//! in the device drawer so this panel stays informational.

use crate::components::app::ABOUT_MODAL;
use crate::components::device_drawer::{open as open_device, DeviceTab};
use crate::i18n::t;
use dioxus::prelude::*;
use web_sys::window;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const BUILD_TIMESTAMP: &str = env!("BUILD_TIMESTAMP_ISO");
const COMMIT: &str = env!("GIT_COMMIT_HASH");
const COMMIT_COUNT: &str = env!("GIT_COMMIT_COUNT");
const COMMIT_DATE: &str = env!("GIT_COMMIT_DATE");
const WEB_CONTAINER_VERSION: &str = env!("WEB_CONTAINER_VERSION");

/// `id` of the web-container contract when the app is served by a Freenet node,
/// i.e. from `/v1/contract/web/<id>/...` or `/v2/contract/web/<id>/...`; `None` for a local dev build.
fn site_contract_id() -> Option<String> {
    let path = window()?.location().pathname().ok()?;
    crate::util::extract_site_contract_id_from_path(&path)
}

#[component]
pub fn AboutModal() -> Element {
    if !*ABOUT_MODAL.read() {
        return rsx! {};
    }

    let node = window()
        .and_then(|w| w.location().host().ok())
        .unwrap_or_else(|| t("unknown"));
    let site = site_contract_id();
    let site_label = site.clone().unwrap_or_else(|| t("local"));
    let _reactive_sub_count = *crate::components::app::unsubscribe::ACTIVE_SUBSCRIPTION_COUNT.read();
    let active_subs = crate::components::app::unsubscribe::active_subscription_count();
    let max_subs = crate::components::app::unsubscribe::MAX_NODE_SUBSCRIPTIONS;

    rsx! {
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center p-4",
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
                    *ABOUT_MODAL.write() = false;
                }
            },
            div {
                class: "absolute inset-0 bg-black/50",
                onclick: move |_| *ABOUT_MODAL.write() = false,
            }
            div {
                class: "about-modal relative bg-panel rounded-xl shadow-xl max-w-lg w-full max-h-[90vh] overflow-y-auto",
                onclick: move |e| e.stop_propagation(),

                div { class: "flex items-center gap-3 px-6 py-5 border-b border-border",
                    img {
                        src: crate::util::site_asset_url("fora_logo.svg"),
                        class: "w-12 h-12",
                        alt: "",
                    }
                    div { class: "flex flex-col",
                        span { class: "text-lg font-semibold text-text", "Fora" }
                        span { class: "text-xs tracking-wide text-text-muted",
                            {t("Forums on Freenet")}
                        }
                    }
                }

                div { class: "px-6 py-5 space-y-3 text-sm text-text-muted",
                    p { {t("Forums, categories, topics and posts live in Freenet contracts, so no server holds them and no account is needed.")} }
                    p { class: "text-icon-warn",
                        {t("Development preview: things can break and data can be lost without notice. Do not rely on it for long-term content.")}
                    }
                    dl { class: "grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 font-mono text-xs",
                        dt { class: "text-text-muted", {t("Version")} }
                        dd { class: "text-text", "{VERSION}" }
                        if !WEB_CONTAINER_VERSION.is_empty() {
                            dt { class: "text-text-muted", {t("Web deploy")} }
                            dd { class: "text-text", "v{WEB_CONTAINER_VERSION}" }
                        }
                        dt { class: "text-text-muted", {t("Build")} }
                        dd { class: "text-text", "#{COMMIT_COUNT} · {COMMIT} · {COMMIT_DATE}" }
                        dt { class: "text-text-muted", {t("Built")} }
                        dd { class: "text-text", "{BUILD_TIMESTAMP}" }
                        dt { class: "text-text-muted", {t("Node")} }
                        dd { class: "text-text break-all", "{node}" }
                        if let Some(site) = site {
                            dt { class: "text-text-muted", {t("Site")} }
                            dd { class: "text-text break-all", "{site}" }
                        }
                        dt { class: "text-text-muted", {t("Subscriptions")} }
                        dd { class: "text-text", "{active_subs} / {max_subs}" }
                    }
                    p { class: "text-xs",
                        {t("To check whether this site is current, compare the commit above with the latest commit in the repository.")}
                    }

                    // Changelog & release history (last 15 versions)
                    button {
                        r#type: "button",
                        class: "w-full flex items-center gap-3 rounded-xl border border-border bg-surface/60 p-3 text-left hover:border-accent/60 hover:bg-surface transition-colors",
                        onclick: move |_| {
                            *ABOUT_MODAL.write() = false;
                            crate::components::whats_new_modal::open_changelog();
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdSparkles,
                            size: 18,
                            class: "text-accent",
                        }
                        div { class: "flex flex-1 flex-col",
                            span { class: "text-sm font-medium text-text", {t("Changelog & release history")} }
                            span { class: "text-xs text-text-muted",
                                {t("View recent updates and improvements across the latest versions.")}
                            }
                        }
                        span { class: "text-text-muted text-lg", "›" }
                    }

                    // Offline cryptographic proof verifier
                    button {
                        r#type: "button",
                        class: "w-full flex items-center gap-3 rounded-xl border border-border bg-surface/60 p-3 text-left hover:border-accent/60 hover:bg-surface transition-colors",
                        onclick: move |_| {
                            *ABOUT_MODAL.write() = false;
                            crate::components::proof_verifier_modal::open_proof_verifier();
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdShieldCheck,
                            size: 18,
                            class: "text-accent",
                        }
                        div { class: "flex flex-1 flex-col",
                            span { class: "text-sm font-medium text-text", {t("Verify cryptographic thread proof")} }
                            span { class: "text-xs text-text-muted",
                                {t("Verify exported .json thread proofs offline using hybrid post-quantum signatures.")}
                            }
                        }
                        span { class: "text-text-muted text-lg", "›" }
                    }

                    // Cryptographic Identity Attestations
                    button {
                        r#type: "button",
                        class: "w-full flex items-center gap-3 rounded-xl border border-border bg-surface/60 p-3 text-left hover:border-accent/60 hover:bg-surface transition-colors",
                        onclick: move |_| {
                            *ABOUT_MODAL.write() = false;
                            crate::components::attestation_modal::open_attestation_modal();
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdLink,
                            size: 18,
                            class: "text-accent",
                        }
                        div { class: "flex flex-1 flex-col",
                            span { class: "text-sm font-medium text-text", {t("Cryptographic Identity Attestations")} }
                            span { class: "text-xs text-text-muted",
                                {t("Prove links between your forum identities or carry signed role reputation across forums.")}
                            }
                        }
                        span { class: "text-text-muted text-lg", "›" }
                    }

                    // The device drawer holds the actions on local data, so
                    // this panel stays a short informational page.
                    button {
                        r#type: "button",
                        class: "w-full flex items-center gap-3 rounded-xl border border-border bg-surface/60 p-3 text-left hover:border-accent/60 hover:bg-surface transition-colors",
                        onclick: move |_| {
                            *ABOUT_MODAL.write() = false;
                            open_device(DeviceTab::Identities);
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdUser,
                            size: 18,
                            class: "text-accent",
                        }
                        div { class: "flex flex-1 flex-col",
                            span { class: "text-sm font-medium text-text", {t("Identities and backup")} }
                            span { class: "text-xs text-text-muted",
                                {t("Profiles, private-forum keys and the local backup file.")}
                            }
                        }
                        span { class: "text-text-muted text-lg", "›" }
                    }

                    button {
                        r#type: "button",
                        class: "w-full flex items-center gap-3 rounded-xl border border-border bg-surface/60 p-3 text-left hover:border-accent/60 hover:bg-surface transition-colors",
                        onclick: move |_| {
                            *ABOUT_MODAL.write() = false;
                            crate::components::identity_guide_modal::open();
                        },
                        crate::components::icons::Ld {
                            icon: dioxus_free_icons::icons::ld_icons::LdInfo,
                            size: 18,
                            class: "text-accent",
                        }
                        div { class: "flex flex-1 flex-col",
                            span { class: "text-sm font-medium text-text", {t("How Identities, PoW & GhostKey work")} }
                            span { class: "text-xs text-text-muted",
                                {t("Quick guide to local keys, free anti-spam Proof-of-Work, and optional GhostKeys.")}
                            }
                        }
                        span { class: "text-text-muted text-lg", "›" }
                    }

                    details { class: "border-t border-border pt-3",
                        summary { class: "text-sm text-text cursor-pointer",
                            {t("Contract versions and rekey")}
                        }
                        div { class: "mt-2 space-y-2 text-xs text-text-muted",
                            p {
                                {t("The app bundle and each forum contract are separate. A new build updates the web container state, so the site id above stays the same while the version and commit change.")}
                            }
                            ul { class: "list-disc pl-4 space-y-1",
                                li {
                                    {t("A forum contract key comes from its wasm plus the forum owner. Changing the forum contract creates a new key; this client records the migration and the owner sends a signed upgrade pointer to the old contract.")}
                                }
                                li {
                                    {t("Profile and owner keys are local and are not part of the contract key, so they survive a rekey.")}
                                }
                                li {
                                    {t("Download a backup before deploying. After deploying, open the app once as the owner, let the sync chip settle, and check that the forum opens from the new key.")}
                                }
                            }
                        }
                    }
                    {
                        let hive_href = {
                            #[cfg(target_arch = "wasm32")]
                            {
                                let path = web_sys::window()
                                    .and_then(|w| w.location().pathname().ok())
                                    .unwrap_or_default();
                                if path.starts_with("/v1/contract/web/") || path.starts_with("/v2/contract/web/") {
                                    "/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/fora"
                                } else {
                                    "https://freenet.org/open/#AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/fora"
                                }
                            }
                            #[cfg(not(target_arch = "wasm32"))]
                            {
                                "https://freenet.org/open/#AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/fora"
                            }
                        };
                        rsx! {
                            div { class: "text-xs space-y-1.5",
                                p {
                                    {t("Source code:")} " "
                                    a {
                                        href: "https://github.com/HostFat/Fora",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline break-all",
                                        "github.com/HostFat/Fora"
                                    }
                                    " · "
                                    a {
                                        href: "{hive_href}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline break-all",
                                        {t("Hive (Freenet)")}
                                    }
                                }
                                div { class: "flex items-center gap-1.5 flex-wrap text-text-muted",
                                    span { {t("Hive clone:")} }
                                    code { class: "font-mono text-[11px] bg-surface px-1.5 py-0.5 rounded border border-border break-all text-text",
                                        "hive://EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/fora"
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover border border-border text-[11px] text-text transition-colors",
                                        onclick: move |_| {
                                            crate::util::copy_to_clipboard(
                                                "git clone hive://EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/fora",
                                            );
                                            crate::components::app::toasts::show(t("Hive clone command copied."));
                                        },
                                        {t("Copy")}
                                    }
                                }
                                p { class: "text-text-muted",
                                    {t("Anti-pre-mining PoW beacon:")} " "
                                    a {
                                        href: "{crate::components::app::freenet_bitcoin::freenet_bitcoin_app_href()}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline",
                                        "freenet-bitcoin"
                                    }
                                    " · "
                                    a {
                                        href: "https://github.com/freenet/freenet-bitcoin",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline",
                                        "GitHub"
                                    }
                                    " (" {t("Bitcoin mainnet block anchor on Freenet")} ")"
                                }
                                p { class: "text-text-muted",
                                    {t("Community chat:")} " "
                                    a {
                                        href: "{crate::util::links::fora_project_chat_href()}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline",
                                        {t("Fora Chat (River)")}
                                    }
                                }
                                p {
                                    {t("Maintainer & contact:")} " "
                                    a {
                                        href: "https://github.com/HostFat",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline",
                                        "@HostFat"
                                    }
                                    " · "
                                    a {
                                        href: "https://github.com/HostFat/Fora/issues",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        class: "text-accent hover:underline",
                                        {t("Report an issue")}
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "px-6 py-4 border-t border-border flex items-center justify-between gap-3",
                    button {
                        class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors",
                        onclick: move |_| {
                            let details = format!(
                                "Fora {VERSION}\nBuild #{COMMIT_COUNT} · {COMMIT} · {COMMIT_DATE}\nBuilt {BUILD_TIMESTAMP}\nNode {node}\nSite {site_label}"
                            );
                            crate::util::copy_to_clipboard(&details);
                            crate::components::app::toasts::show(t("Build details copied."));
                        },
                        {t("Copy details")}
                    }
                    button {
                        class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors",
                        onclick: move |_| *ABOUT_MODAL.write() = false,
                        {t("Close")}
                    }
                }
            }
        }
    }
}
