use super::board_name_field::BoardNameField;
use crate::components::app::{mark_needs_sync, BOARDS, EDIT_BOARD_MODAL};
use crate::components::icons::Ld;
use dioxus::logger::tracing::{error, info};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdRefreshCw, LdX};
use ed25519_dalek::VerifyingKey;
use freenet_scaffold::ComposableState;
use plaza_core::board_state::privacy::PrivacyMode;
use plaza_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use std::ops::Deref;

/// Board settings view, reusable both as an inline page under `Manage` and
/// inside the sidebar `EditBoardModal`.
#[component]
pub fn BoardSettingsContent(
    board_vk: VerifyingKey,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let editing_board = use_memo(move || BOARDS.read().map.get(&board_vk).cloned());

    let board_config = use_memo(move || {
        editing_board
            .read()
            .as_ref()
            .map(|board_data| board_data.board_state.configuration.configuration.clone())
    });

    let user_is_owner = use_memo(move || {
        editing_board.read().as_ref().is_some_and(|board_data| {
            board_data.is_active_owner() && !crate::components::app::view_as_member()
        })
    });

    let Some(config) = board_config.clone().read().deref().clone() else {
        return rsx! {};
    };

    let wrapper_class = if is_modal {
        "p-6"
    } else {
        "max-w-2xl bg-panel border border-border/70 rounded-xl p-5 sm:p-6"
    };

    let board_key_str = bs58::encode(board_vk.as_bytes()).into_string();
    let is_current_board = crate::components::app::CURRENT_BOARD.read().owner_key == Some(board_vk);

    rsx! {
        for key in [board_key_str] {
        div { key: "{key}", class: "{wrapper_class}",
            h1 { class: "text-xl font-semibold text-text mb-4", "Board Settings" }

            BoardNameField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::contact_mail_field::ContactMailField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::read_only_field::ReadOnlyField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::board_features_field::BoardFeaturesField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            super::image_limits_field::ImageLimitsField {
                board_vk,
                config: config.clone(),
                is_owner: *user_is_owner.read()
            }

            // Local display preferences (editable by any user on this device)
            div { class: "mt-4 pt-4 border-t border-border/70 space-y-3",
                div {
                    h2 { class: "text-sm font-semibold text-text", "Display preferences (this device)" }
                    p { class: "text-xs text-text-muted",
                        "Choose how many topics and replies to show per page on your device."
                    }
                }
                div { class: "grid grid-cols-2 gap-3",
                    div {
                        label {
                            class: "block text-xs font-medium text-text-muted mb-1",
                            r#for: "topics-per-page-select",
                            "Topics per page"
                        }
                        select {
                            id: "topics-per-page-select",
                            class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text",
                            value: "{*crate::components::app::TOPICS_PER_PAGE.read()}",
                            onchange: move |evt| {
                                if let Ok(n) = evt.value().parse::<usize>() {
                                    crate::components::app::set_topics_per_page(n);
                                }
                            },
                            for opt in [10usize, 20, 30, 50] {
                                option { value: "{opt}", "{opt}" }
                            }
                        }
                    }
                    div {
                        label {
                            class: "block text-xs font-medium text-text-muted mb-1",
                            r#for: "replies-per-page-select",
                            "Replies per page"
                        }
                        select {
                            id: "replies-per-page-select",
                            class: "w-full px-2.5 py-1.5 bg-surface border border-border rounded-lg text-sm text-text",
                            value: "{*crate::components::app::REPLIES_PER_PAGE.read()}",
                            onchange: move |evt| {
                                if let Ok(n) = evt.value().parse::<usize>() {
                                    crate::components::app::set_replies_per_page(n);
                                }
                            },
                            for opt in [10usize, 20, 30, 50] {
                                option { value: "{opt}", "{opt}" }
                            }
                        }
                    }
                }
            }

            // Ownership transfer (owner only on active board, collapsed by default)
            if *user_is_owner.read() && is_current_board {
                details { class: "mt-4 pt-4 border-t border-border/70",
                    summary { class: "text-sm font-medium text-text cursor-pointer",
                        "Transfer ownership"
                    }
                    div { class: "mt-3",
                        crate::components::admin_view::OwnershipView {}
                    }
                }
            }

            // Technical & Danger zone (collapsed by default)
            details { class: "mt-4 pt-4 border-t border-border/70",
                summary { class: "text-sm font-medium text-text-muted cursor-pointer hover:text-text",
                    "Technical & Danger zone"
                }
                div { class: "mt-3 space-y-4",
                    if let Some(board_data) = editing_board.read().as_ref() {
                        div {
                            label {
                                class: "block text-xs font-medium text-text-muted mb-1",
                                title: "Ed25519 public key (Curve25519 elliptic curve)",
                                "Board Public Key"
                            }
                            input {
                                r#type: "text",
                                readonly: true,
                                class: "w-full px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                value: "{bs58::encode(board_data.owner_vk.as_bytes()).into_string()}"
                            }
                        }
                        div {
                            label {
                                class: "block text-xs font-medium text-text-muted mb-1",
                                "Contract ID"
                            }
                            input {
                                r#type: "text",
                                readonly: true,
                                class: "w-full px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                value: "{board_data.contract_key.id()}"
                            }
                        }
                        if *user_is_owner.read() {
                            {
                                let demo_link = crate::util::freenet_open_url(&format!(
                                    "/view/{}",
                                    bs58::encode(board_data.owner_vk.as_bytes()).into_string()
                                ));
                                rsx! {
                                    div {
                                        label {
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            "Demo link (read-only)"
                                        }
                                        div { class: "flex gap-2",
                                            input {
                                                r#type: "text",
                                                readonly: true,
                                                class: "flex-1 px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                                value: "{demo_link}"
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg border border-border transition-colors",
                                                onclick: move |_| {
                                                    let _ = crate::util::copy_to_clipboard(&demo_link);
                                                    crate::components::app::toasts::show("Demo link copied.");
                                                },
                                                "Copy"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        {
                            let is_private = board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private;
                            let is_owner = *user_is_owner.read();
                            let secret_version = board_data.board_state.secrets.current_version;

                            if is_private {
                                Some(rsx! {
                                    div {
                                        label {
                                            class: "block text-xs font-medium text-text-muted mb-1",
                                            "Secret Version"
                                        }
                                        div { class: "flex items-center gap-2",
                                            input {
                                                r#type: "text",
                                                readonly: true,
                                                class: "flex-1 px-3 py-1.5 bg-surface border border-border rounded-lg text-text-muted text-xs font-mono cursor-text select-all",
                                                value: "{secret_version}"
                                            }
                                            if is_owner {
                                                button {
                                                    class: "px-3 py-1.5 bg-surface hover:bg-surface-hover border border-border rounded-lg text-text-muted hover:text-text text-xs transition-colors flex items-center gap-1.5",
                                                    title: "Rotate board secret - generates a new encryption key for future messages",
                                                    onclick: move |_| {
                                                        crate::components::confirm_modal::ask_confirm(
                                                            "Rotate board encryption key?",
                                                            "Generate a new encryption key for future messages in this board? Older messages remain readable with previous keys, and the new key will sync to board members.",
                                                            "Rotate key",
                                                            move || {
                                                                info!("Rotating secret for board");
                                                                BOARDS.with_mut(|boards| {
                                                                    if let Some(board_data) = boards.map.get_mut(&board_vk) {
                                                                        match board_data.rotate_secret() {
                                                                            Ok(secrets_delta) => {
                                                                                info!("Secret rotated successfully");
                                                                                let current_state = board_data.board_state.clone();
                                                                                let delta = ChatBoardStateV1Delta {
                                                                                    secrets: Some(secrets_delta),
                                                                                    ..Default::default()
                                                                                };
                                                                                if let Err(e) = board_data.board_state.apply_delta(
                                                                                    &current_state,
                                                                                    &ChatBoardParametersV1 { owner: board_vk },
                                                                                    &Some(delta),
                                                                                ) {
                                                                                    error!("Failed to apply rotation delta: {}", e);
                                                                                    crate::components::app::toasts::show_error(format!(
                                                                                        "Could not rotate the secret: {e}"
                                                                                    ));
                                                                                } else {
                                                                                    board_data.generate_missing_pq_secrets();
                                                                                    mark_needs_sync(board_vk);
                                                                                    crate::components::app::toasts::show(
                                                                                        "Secret rotated. Syncing with the network…",
                                                                                    );
                                                                                }
                                                                            }
                                                                            Err(e) => {
                                                                                error!("Failed to rotate secret: {}", e);
                                                                                crate::components::app::toasts::show_error(format!(
                                                                                    "Could not rotate the secret: {e}"
                                                                                ));
                                                                            }
                                                                        }
                                                                    }
                                                                });
                                                            },
                                                        );
                                                    },
                                                    Ld { icon: LdRefreshCw, size: 13, class: "text-accent" }
                                                    span { "Rotate" }
                                                }
                                            }
                                        }
                                    }
                                })
                            } else {
                                None
                            }
                        }
                    }

                    // Danger zone buttons
                    div { class: "pt-3 border-t border-border/60 space-y-3",
                        button {
                            r#type: "button",
                            class: "px-3.5 py-1.5 border border-red-500 text-red-500 hover:bg-red-500/10 rounded-lg transition-colors text-xs font-medium",
                            onclick: move |_| {
                                let name = editing_board
                                    .read()
                                    .as_ref()
                                    .map(|b| {
                                        crate::util::ecies::unseal_bytes_with_secrets(
                                            &b.board_state.configuration.configuration.display.name,
                                            &b.secrets,
                                        )
                                        .ok()
                                        .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
                                        .filter(|s| !s.trim().is_empty())
                                        .unwrap_or_else(|| {
                                            b.board_state
                                                .configuration
                                                .configuration
                                                .display
                                                .name
                                                .to_string_lossy()
                                        })
                                    })
                                    .unwrap_or_else(|| "Board".to_string());
                                if is_modal {
                                    EDIT_BOARD_MODAL.write().board = None;
                                }
                                *crate::components::app::REMOVE_BOARD_MODAL.write() =
                                    Some((board_vk, name));
                            },
                            "Remove board from this device"
                        }
                        div {
                            p { class: "text-xs text-text-muted mb-1.5",
                                "Clear every board and image stored on this device. Boards stay online."
                            }
                            button {
                                class: "px-3.5 py-1.5 border border-red-500/50 text-red-400 hover:bg-red-500/10 rounded-lg transition-colors text-xs",
                                onclick: move |_| crate::util::reset::confirm_and_reset(false),
                                "Reset all local data"
                            }
                        }
                        if cfg!(debug_assertions) {
                            div { class: "pt-2 border-t border-border/60",
                                button {
                                    r#type: "button",
                                    class: "px-3 py-1.5 bg-surface border border-border rounded-lg text-xs text-icon-warn hover:bg-surface-hover transition-colors",
                                    onclick: move |_| {
                                        crate::components::app::sync_info::simulate_board_error(board_vk);
                                    },
                                    "Simulate sync error (dev)"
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

#[component]
pub fn EditBoardModal() -> Element {
    let Some(board_vk) = EDIT_BOARD_MODAL.read().board else {
        return rsx! {};
    };
    if !BOARDS.read().map.contains_key(&board_vk) {
        return rsx! {};
    }

    rsx! {
        // Modal backdrop
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center",
            tabindex: "-1",
            onkeydown: move |evt| {
                if evt.key() == Key::Escape {
                    EDIT_BOARD_MODAL.write().board = None;
                }
            },
            // Overlay
            div {
                class: "absolute inset-0 bg-black/50",
                onclick: move |_| {
                    EDIT_BOARD_MODAL.write().board = None;
                }
            }
            // Modal content
            div {
                class: "relative z-10 w-full max-w-md mx-4 bg-panel rounded-xl shadow-xl border border-border max-h-[90vh] overflow-y-auto",
                BoardSettingsContent { board_vk, is_modal: true }
                // Close button
                button {
                    r#type: "button",
                    aria_label: "Close",
                    title: "Close",
                    class: "absolute top-3 right-3 p-1 text-text-muted hover:text-text transition-colors",
                    onclick: move |_| {
                        EDIT_BOARD_MODAL.write().board = None;
                    },
                    Ld { icon: LdX, size: 16 }
                }
            }
        }
    }
}
