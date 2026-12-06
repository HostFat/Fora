use crate::components::app::{mark_needs_sync, BOARDS};
use crate::i18n::{t, tf};
use crate::util::ecies::{seal_bytes, unseal_bytes_with_secrets};
use dioxus::logger::tracing::*;
use dioxus::prelude::*;
use dioxus_core::Event;
use freenet_scaffold::ComposableState;
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::privacy::{BoardDisplayMetadata, SealedBytes};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;

#[component]
pub fn BoardNameField(
    board_vk: KeySetId,
    config: Configuration,
    is_owner: bool,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let id_prefix = if is_modal { "modal-" } else { "" };
    // Extract and decrypt the board name using version-aware decryption
    let initial_name = {
        let boards = BOARDS.read();
        let secrets = boards
            .map
            .get(&board_vk)
            .map(|board_data| board_data.secrets.clone())
            .unwrap_or_default();
        match unseal_bytes_with_secrets(&config.display.name, &secrets) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(_) => config.display.name.to_string_lossy(),
        }
    };
    let mut board_name = use_signal(|| initial_name);
    let max_board_name = config.max_board_name;

    let update_board_name = move |evt: Event<FormData>| {
        if !is_owner {
            return;
        }

        info!("Updating board name");
        let new_name = evt.value().trim().to_string();
        if new_name.len() > max_board_name {
            crate::components::app::toasts::show_error(tf(
                "The forum name is too long: {used}/{max} bytes",
                &[
                    ("used", &new_name.len().to_string()),
                    ("max", &max_board_name.to_string()),
                ],
            ));
            return;
        }
        if !new_name.is_empty() {
            board_name.set(new_name.clone());

            let owner_key = board_vk;

            // Get signing data and encryption info from board
            let signing_data = BOARDS.with(|boards| {
                if let Some(board_data) = boards.map.get(&owner_key) {
                    Some((
                        board_data.owner_key().clone(),
                        board_data.board_state.clone(),
                        board_data.is_private(),
                        board_data.get_secret().map(|(s, v)| (*s, v)),
                    ))
                } else {
                    error!("Board state not found for current board");
                    None
                }
            });

            let Some((self_sk, board_state_clone, is_private, board_secret_opt)) = signing_data
            else {
                return;
            };

            // Encrypt name if board is private; never fall back to plaintext on a private board.
            let sealed_name = if is_private {
                let Some((secret, version)) = board_secret_opt else {
                    crate::components::app::toasts::show_error(t(
                        "Cannot update a private forum name without the forum encryption key.",
                    ));
                    return;
                };
                seal_bytes(new_name.as_bytes(), &secret, version)
            } else {
                SealedBytes::public(new_name.clone().into_bytes())
            };

            let mut new_config = config.clone();
            new_config.display = BoardDisplayMetadata {
                name: sealed_name,
                description: new_config.display.description.clone(),
            };
            new_config.configuration_version += 1;
            new_config.updated_at = crate::util::get_current_system_time();

            crate::util::safe_spawn_local(async move {
                // Sign locally with the owner key; the delegate may hold a
                // profile key, which the contract rejects.
                let new_authorized_config =
                    AuthorizedConfigurationV1::new(new_config, &self_sk);

                let delta = ChatBoardStateV1Delta {
                    configuration: Some(new_authorized_config),
                    ..Default::default()
                };

                BOARDS.with_mut(|boards| {
                    if let Some(board_data) = boards.map.get_mut(&owner_key) {
                        info!("Applying delta to board state");
                        match ComposableState::apply_delta(
                            &mut board_data.board_state,
                            &board_state_clone,
                            &ChatBoardParametersV1 { owner: owner_key },
                            &Some(delta),
                        ) {
                            Ok(_) => {
                                info!("Delta applied successfully");
                                // Mark board as needing sync after name change (deferred)
                                mark_needs_sync(owner_key);
                                crate::components::app::toasts::show(t(
                                    "Forum name saved. Syncing with the network…",
                                ));
                            }
                            Err(e) => {
                                error!("Failed to apply delta: {:?}", e);
                                crate::components::app::toasts::show_error(tf(
                                    "Forum name: {error}",
                                    &[("error", &e.to_string())],
                                ));
                            }
                        }
                    }
                });
            });
        } else {
            error!("Board name is empty");
            crate::components::app::toasts::show_error(t("A forum name is required"));
        }
    };

    rsx! {
        div { class: "mb-4",
            div { class: "flex items-center justify-between mb-2",
                label {
                    r#for: "{id_prefix}board-settings-name",
                    class: "block text-sm font-medium text-text-muted",
                    {t("Forum Name")}
                }
                span {
                    class: if board_name.read().len() > max_board_name { "text-xs text-red-400" } else { "text-xs text-text-muted" },
                    {tf("{used}/{max} bytes", &[("used", &board_name.read().len().to_string()), ("max", &max_board_name.to_string())])}
                }
            }
            input {
                id: "{id_prefix}board-settings-name",
                name: "board_name",
                class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent disabled:opacity-50 disabled:cursor-not-allowed",
                dir: "auto",
                value: "{board_name}",
                readonly: !is_owner,
                disabled: !is_owner,
                oninput: move |evt| board_name.set(evt.value().to_string()),
                onchange: update_board_name,
            }
        }
    }
}
