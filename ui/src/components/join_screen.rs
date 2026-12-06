//! Screen for opening a reusable invite link.

use crate::components::app::{Route, BOARDS};
use crate::i18n::{t, tf};
use crate::util::access::JoinLink;
use dioxus::prelude::*;
use wasm_bindgen::JsCast;

#[component]
pub fn JoinScreen(token: ReadSignal<String>) -> Element {
    let decoded = use_memo(move || JoinLink::decode(&token.read()));
    let decoded_value = decoded.read().clone();
    let mut nickname = use_signal(String::new);
    let mut selected_profile = use_signal(|| 0usize);
    // The board's privacy is unknown before joining, so a separate identity is
    // the safe default. Unchecking links this board to the profile's others.
    let mut separate_identity = use_signal(|| true);
    let mut error = use_signal(|| None::<String>);
    let mut joining = use_signal(|| false);
    let mut joined = use_signal(|| false);
    let mut timed_out = use_signal(|| false);
    let mut join_gen = use_signal(|| 0u64);
    let mut pasted_link = use_signal(String::new);
    let mut last_token = use_signal(|| token.peek().clone());
    let profiles = use_memo(move || BOARDS.read().profiles.clone());

    use_effect(move || {
        let current_token = token.read().clone();
        if *last_token.peek() != current_token {
            last_token.set(current_token);
            let next_gen = join_gen.peek().wrapping_add(1);
            join_gen.set(next_gen);
            joining.set(false);
            joined.set(false);
            timed_out.set(false);
            error.set(None);
        }
    });

    // Once the invite is accepted and the board state is available, go to it.
    // A board already present as a spectator must not skip the nickname step:
    // the membership only exists after Join.
    let board_ready = use_memo(move || {
        decoded
            .read()
            .as_ref()
            .ok()
            .map(|link| {
                BOARDS
                    .read()
                    .map
                    .get(&link.board)
                    .is_some_and(|b| !b.spectator)
            })
            .unwrap_or(false)
    });
    use_effect(move || {
        if *joined.read() && *board_ready.read() {
            if let Ok(link) = decoded.read().as_ref() {
                let board_id = bs58::encode(link.board.as_bytes()).into_string();
                navigator().push(Route::Posts { board_id });
            }
        }
    });

    match decoded_value.as_ref() {
        Err(e) => {
            let typed = pasted_link.read().clone();
            rsx! {
                div { class: "flex-1 flex items-center justify-center p-4 overflow-y-auto",
                    div { class: "bg-panel border border-border rounded-xl p-6 max-w-md w-full",
                        h1 { class: "text-xl font-semibold text-text mb-1", {t("This invite link did not work")} }
                        p { class: "text-sm text-text-muted mb-4", "{e}" }
                        label {
                            r#for: "invite-recovery-input",
                            class: "block text-sm font-medium text-text mb-1",
                            {t("Paste the invite link again")}
                        }
                        textarea {
                            id: "invite-recovery-input",
                            class: "w-full h-24 px-3 py-2 bg-surface border border-border rounded-lg text-xs font-mono text-text resize-none",
                            placeholder: "https://freenet.org/open/#…/?route=/join/…",
                            value: "{typed}",
                            oninput: move |evt| pasted_link.set(evt.value()),
                        }
                        div { class: "flex gap-2 mt-3",
                            button {
                                r#type: "button",
                                class: "flex-1 px-4 py-2 bg-accent hover:bg-accent/80 text-white rounded-lg disabled:opacity-50",
                                disabled: typed.trim().is_empty(),
                                onclick: move |_| {
                                    // Read the field itself: this screen exists
                                    // because the original link failed, so a
                                    // stale signal must not block the retry.
                                    let value = web_sys::window()
                                        .and_then(|window| window.document())
                                        .and_then(|document| {
                                            document.get_element_by_id("invite-recovery-input")
                                        })
                                        .and_then(|element| {
                                            element.dyn_into::<web_sys::HtmlTextAreaElement>().ok()
                                        })
                                        .map(|element| element.value())
                                        .unwrap_or_default();
                                    let token = crate::util::access::token_from_input(&value);
                                    if token.is_empty() {
                                        return;
                                    }
                                    // A hash-router push to the same route with a
                                    // different token does not re-render here, so
                                    // reload the frame through the Freenet shell.
                                    crate::util::reload_app(Some(&format!("/join/{token}")));
                                },
                                {t("Open link")}
                            }
                            button {
                                r#type: "button",
                                class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg",
                                onclick: move |_| { navigator().push(Route::Home); },
                                {t("Home")}
                            }
                        }
                    }
                }
            }
        }
        Ok(link) => {
            let link = link.clone();
            rsx! {
                div { class: "flex-1 flex items-center justify-center p-4 overflow-y-auto",
                    div { class: "bg-panel border border-border rounded-xl p-6 max-w-md w-full",
                        h1 { class: "text-xl font-semibold text-text mb-1", {t("Join this forum")} }
                        p { class: "text-sm text-text-muted mb-4",
                            {t("Choose the nickname other members will see.")}
                        }
                        if let Some(err) = error.read().as_ref() {
                            div { class: "bg-red-500/10 border border-red-500/30 rounded-lg p-3 mb-3 text-icon-danger text-sm",
                                "{err}"
                            }
                        }
                        if !profiles.read().is_empty() {
                            label {
                                r#for: "join-screen-identity",
                                class: "block text-sm font-medium text-text mb-1",
                                {t("Identity")}
                            }
                            select {
                                id: "join-screen-identity",
                                class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text text-sm mb-1",
                                value: "{selected_profile}",
                                onchange: move |evt| {
                                    let index = evt.value().parse::<usize>().unwrap_or(0);
                                    selected_profile.set(index);
                                    if index > 0 {
                                        if let Some(profile) = profiles.read().get(index - 1) {
                                            nickname.set(profile.name.clone());
                                        }
                                    }
                                },
                                option { key: "__new__", value: "0", {t("New identity (unlinkable)")} }
                                for (index, profile) in profiles.read().iter().enumerate() {
                                    option { key: "{profile.id}", value: "{index + 1}", "{profile.name}" }
                                }
                            }
                            if *selected_profile.read() > 0 {
                                label { class: "flex items-start gap-3 cursor-pointer mb-2",
                                    input {
                                        r#type: "checkbox",
                                        class: "mt-0.5 w-4 h-4 rounded border-border text-accent focus:ring-accent/50",
                                        checked: *separate_identity.read(),
                                        onchange: move |evt| separate_identity.set(evt.checked()),
                                    }
                                    div { class: "flex flex-col",
                                        span { class: "text-sm text-text",
                                            {t("Use a separate identity on this forum (recommended for private forums)")}
                                        }
                                        span { class: "text-xs text-text-muted",
                                            {t("A key derived from the profile signs here, so this forum's member id cannot be linked to your other forums. Uncheck only when this is a public forum where you want the same identity.")}
                                        }
                                    }
                                }
                            }
                            p { class: "text-xs text-text-muted mb-3",
                                {t("The forum's privacy is not known before you join, so the separate identity is the safe default. A new identity is unlinkable. Note that the same nickname on a public forum can still link you, and your node, IP address, timing and device can correlate activity.")}
                            }
                        }
                        input {
                            aria_label: t("Your nickname"),
                            class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted mb-3",
                            dir: "auto",
                            placeholder: t("Your nickname"),
                            value: "{nickname}",
                            oninput: move |evt| nickname.set(evt.value()),
                        }
                        button {
                            r#type: "button",
                            class: "w-full px-4 py-2 bg-accent hover:bg-accent/80 text-white rounded-lg disabled:opacity-50",
                            disabled: *joining.read() || nickname.read().trim().is_empty(),
                            onclick: move |_| {
                                let selected = {
                                    let index = *selected_profile.read();
                                    profiles
                                        .read()
                                        .get(index.saturating_sub(1))
                                        .filter(|_| index > 0)
                                        .cloned()
                                };
                                match crate::util::access::join_with_token(
                                    &link,
                                    nickname.read().clone(),
                                    selected,
                                    *separate_identity.read(),
                                ) {
                                    Ok(()) => {
                                        let gen = join_gen.peek().wrapping_add(1);
                                        join_gen.set(gen);
                                        joining.set(true);
                                        joined.set(true);
                                        timed_out.set(false);
                                        error.set(None);
                                        let key = link.board;
                                        spawn(async move {
                                            crate::util::sleep(std::time::Duration::from_secs(25)).await;
                                            let still_current = join_gen
                                                .try_peek()
                                                .ok()
                                                .is_some_and(|g| *g == gen);
                                            if !still_current {
                                                return;
                                            }
                                            if BOARDS
                                                .peek()
                                                .map
                                                .get(&key)
                                                .is_none_or(|b| b.spectator)
                                            {
                                                if let Ok(mut w) = timed_out.try_write() {
                                                    *w = true;
                                                }
                                            }
                                        });
                                    }
                                    Err(e) => error.set(Some(e)),
                                }
                            },
                            {if *joining.read() { t("Joining...") } else { t("Join") }}
                        }
                        if *joining.read() && !*timed_out.read() {
                            p { class: "text-xs text-text-muted mt-3",
                                {t("Fetching the forum state. You will be taken there as soon as it arrives.")}
                            }
                        }
                        if *timed_out.read() {
                            div { class: "mt-3 space-y-2",
                                p { class: "text-sm text-amber-400",
                                    {t("The forum did not arrive from your Freenet node. Check that the node has peers, then retry.")}
                                }
                                p { class: "text-xs text-text-muted",
                                    {
                                        let host = web_sys::window()
                                            .and_then(|w| w.location().host().ok())
                                            .filter(|h| !h.is_empty())
                                            .unwrap_or_else(|| "127.0.0.1:7509".to_string());
                                        tf("Node dashboard: {host} · version and peer count are on the home page.", &[("host", &host)])
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "px-3 py-2 text-sm rounded-md bg-surface hover:bg-surface-hover text-text",
                                    onclick: move |_| {
                                        let next_gen = join_gen.peek().wrapping_add(1);
                                        join_gen.set(next_gen);
                                        joining.set(false);
                                        joined.set(false);
                                        timed_out.set(false);
                                        error.set(Some(t("Retry: enter the nickname and press Join again.")));
                                    },
                                    {t("Retry")}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
