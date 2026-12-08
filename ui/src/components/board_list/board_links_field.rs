use crate::components::app::{mark_needs_sync, BOARDS};
use crate::components::icons::Ld;
use crate::i18n::t;
use crate::util::ecies::{seal_bytes, unseal_bytes_with_secrets};
use crate::util::links::{normalize_freenet_chat_url, normalize_website_url};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdCheck, LdCopy};
use freenet_scaffold::ComposableState;
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;

/// Non-editable Forum Public Key (Board ID) row with one-click Copy button,
/// placed in Forum Settings -> General for both owners and members.
#[component]
pub fn ForumPublicKeyField(
    board_vk: KeySetId,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let mut copied = use_signal(|| false);
    let id_prefix = if is_modal { "modal-" } else { "" };
    let key_b58 = bs58::encode(board_vk.as_bytes()).into_string();
    let key_for_copy = key_b58.clone();

    rsx! {
        div { class: "mb-4",
            label {
                r#for: "{id_prefix}board-public-key",
                class: "block text-sm font-medium text-text-muted mb-1.5",
                title: t("Unique base58 Forum ID (public key)"),
                {t("Forum Public Key (ID)")}
            }
            div { class: "flex items-center gap-2",
                input {
                    id: "{id_prefix}board-public-key",
                    name: "board_public_key",
                    r#type: "text",
                    readonly: true,
                    class: "flex-1 min-w-0 px-3 py-2 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                    value: "{key_b58}",
                }
                button {
                    r#type: "button",
                    class: "inline-flex items-center gap-1.5 px-3 py-2 bg-surface hover:bg-surface-hover border border-border rounded-lg text-xs font-medium text-text transition-colors flex-shrink-0",
                    title: t("Copy Forum ID"),
                    aria_label: t("Copy Forum ID"),
                    onclick: move |_| {
                        crate::util::copy_to_clipboard(&key_for_copy);
                        copied.set(true);
                        crate::components::app::toasts::show(t("Forum ID copied."));
                    },
                    if *copied.read() {
                        Ld { icon: LdCheck, size: 14, class: "text-accent" }
                        span { {t("Copied!")} }
                    } else {
                        Ld { icon: LdCopy, size: 14, class: "text-accent" }
                        span { {t("Copy")} }
                    }
                }
            }
        }
    }
}

/// Owner-editable official Freenet chat URL (e.g. River) and official website URL.
#[component]
pub fn BoardLinksField(
    board_vk: KeySetId,
    config: Configuration,
    is_owner: bool,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let id_prefix = if is_modal { "modal-" } else { "" };
    let (initial_chat, initial_site) = {
        let boards = BOARDS.read();
        let secrets = boards
            .map
            .get(&board_vk)
            .map(|board| board.secrets.clone())
            .unwrap_or_default();
        let chat = config
            .chat_url
            .as_ref()
            .and_then(|c| {
                unseal_bytes_with_secrets(c, &secrets)
                    .ok()
                    .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
            })
            .unwrap_or_default();
        let site = config
            .website_url
            .as_ref()
            .and_then(|w| {
                unseal_bytes_with_secrets(w, &secrets)
                    .ok()
                    .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
            })
            .unwrap_or_default();
        (chat, site)
    };
    let mut chat_input = use_signal(|| initial_chat);
    let mut website_input = use_signal(|| initial_site);
    let mut chat_error = use_signal(|| None::<String>);
    let mut website_error = use_signal(|| None::<String>);

    let save = move |_| {
        if !is_owner {
            return;
        }
        let raw_chat = chat_input.read().trim().to_string();
        let normalized_chat = if raw_chat.is_empty() {
            chat_error.set(None);
            None
        } else {
            match normalize_freenet_chat_url(&raw_chat) {
                Ok(val) => {
                    chat_error.set(None);
                    Some(val)
                }
                Err(msg) => {
                    chat_error.set(Some(t(msg)));
                    return;
                }
            }
        };

        let raw_site = website_input.read().trim().to_string();
        let normalized_site = if raw_site.is_empty() {
            website_error.set(None);
            None
        } else {
            match normalize_website_url(&raw_site) {
                Ok(val) => {
                    website_error.set(None);
                    Some(val)
                }
                Err(msg) => {
                    website_error.set(Some(t(msg)));
                    return;
                }
            }
        };

        let owner_key = board_vk;
        let signing = BOARDS.with(|boards| {
            boards.map.get(&owner_key).map(|board| {
                (
                    board.owner_key().clone(),
                    board.board_state.clone(),
                    board.is_private(),
                    board
                        .get_secret()
                        .map(|(secret, version)| (*secret, version)),
                )
            })
        });
        let Some((owner_sk, board_state_clone, is_private, secret)) = signing else {
            crate::components::app::toasts::show_error(t("Forum state not available."));
            return;
        };

        let seal_opt = |opt: &Option<String>| -> Result<Option<SealedBytes>, &'static str> {
            match opt {
                Some(value) if is_private => match secret {
                    Some((sec, version)) => Ok(Some(seal_bytes(value.as_bytes(), &sec, version))),
                    None => Err("Cannot save links on a private forum without the encryption key."),
                },
                Some(value) => Ok(Some(SealedBytes::public(value.as_bytes().to_vec()))),
                None => Ok(None),
            }
        };

        let sealed_chat = match seal_opt(&normalized_chat) {
            Ok(v) => v,
            Err(err) => {
                crate::components::app::toasts::show_error(t(err));
                return;
            }
        };
        let sealed_site = match seal_opt(&normalized_site) {
            Ok(v) => v,
            Err(err) => {
                crate::components::app::toasts::show_error(t(err));
                return;
            }
        };

        let mut new_config = board_state_clone.configuration.configuration.clone();
        new_config.chat_url = sealed_chat;
        new_config.website_url = sealed_site;
        new_config.configuration_version += 1;
        new_config.updated_at = crate::util::get_current_system_time();
        let authorized = AuthorizedConfigurationV1::new(new_config, &owner_sk);
        let delta = ChatBoardStateV1Delta {
            configuration: Some(authorized),
            ..Default::default()
        };
        let mut applied = false;
        BOARDS.with_mut(|boards| {
            if let Some(board_data) = boards.map.get_mut(&owner_key) {
                let params = ChatBoardParametersV1 { owner: owner_key };
                if board_data
                    .board_state
                    .apply_delta(&board_state_clone, &params, &Some(delta))
                    .is_ok()
                {
                    mark_needs_sync(owner_key);
                    applied = true;
                }
            }
        });
        if applied {
            // Reflect the canonical normalized URLs immediately in the inputs.
            chat_input.set(normalized_chat.unwrap_or_default());
            website_input.set(normalized_site.unwrap_or_default());
            crate::components::app::toasts::show(t(
                "Forum links saved. Syncing with the network…",
            ));
        } else {
            crate::components::app::toasts::show_error(t("Could not save forum links."));
        }
    };

    rsx! {
        div { class: "mb-4 space-y-3",
            div {
                label {
                    r#for: "{id_prefix}board-chat-url",
                    class: "block text-sm font-medium text-text-muted mb-1.5",
                    {t("Official Chat (Freenet / River)")}
                }
                input {
                    id: "{id_prefix}board-chat-url",
                    name: "board_chat_url",
                    class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text font-mono text-xs sm:text-sm disabled:opacity-50",
                    dir: "ltr",
                    placeholder: "https://freenet.org/open#…/?room=… or freenet:…",
                    value: "{chat_input}",
                    readonly: !is_owner,
                    disabled: !is_owner,
                    oninput: move |event| chat_input.set(event.value()),
                }
                if let Some(message) = chat_error.read().as_ref() {
                    p { class: "text-xs text-red-400 mt-1", "{message}" }
                }
                p { class: "text-[11px] text-text-muted mt-1",
                    {t("Normalized to freenet:<id>/… and opened directly on your Freenet node. Shown in the top bar between Messages and Notifications.")}
                }
            }

            div {
                label {
                    r#for: "{id_prefix}board-website-url",
                    class: "block text-sm font-medium text-text-muted mb-1.5",
                    {t("Official Website")}
                }
                input {
                    id: "{id_prefix}board-website-url",
                    name: "board_website_url",
                    class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text font-mono text-xs sm:text-sm disabled:opacity-50",
                    dir: "ltr",
                    placeholder: "https://example.org or freenet:…",
                    value: "{website_input}",
                    readonly: !is_owner,
                    disabled: !is_owner,
                    oninput: move |event| website_input.set(event.value()),
                }
                if let Some(message) = website_error.read().as_ref() {
                    p { class: "text-xs text-red-400 mt-1", "{message}" }
                }
                p { class: "text-[11px] text-text-muted mt-1",
                    {t("Optional https:// or Freenet link displayed on the forum home page.")}
                }
            }

            if is_owner {
                div { class: "flex items-center gap-2",
                    button {
                        r#type: "button",
                        class: "px-3 py-1.5 bg-accent hover:bg-accent-hover text-white text-xs rounded-lg transition-colors",
                        onclick: save,
                        {t("Save links")}
                    }
                    p { class: "text-[11px] text-text-muted",
                        {t("Leave a field empty and save to hide its button.")}
                    }
                }
            }
        }
    }
}
