use crate::components::app::{mark_needs_sync, BOARDS};
use crate::i18n::{t, tf};
use dioxus::logger::tracing::*;
use dioxus::prelude::*;
use freenet_scaffold::ComposableState;
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;

/// Owner switch for a demo board: everyone reads, only owner and admins write.
#[component]
pub fn ReadOnlyField(
    board_vk: KeySetId,
    config: Configuration,
    is_owner: bool,
    #[props(default = false)] is_modal: bool,
) -> Element {
    let id_prefix = if is_modal { "modal-" } else { "" };
    let read_only = config.read_only;

    let toggle = move |_| {
        if !is_owner {
            return;
        }
        let owner_key = board_vk;
        let signing_data = BOARDS.with(|boards| {
            boards
                .map
                .get(&owner_key)
                .map(|board| (board.owner_key().clone(), board.board_state.clone()))
        });
        let Some((self_sk, parent_state)) = signing_data else {
            error!("Board state not found for current board");
            return;
        };

        let mut new_config = config.clone();
        new_config.read_only = !new_config.read_only;
        new_config.configuration_version += 1;
        new_config.updated_at = crate::util::get_current_system_time();

        // Sign locally with the owner key; the delegate may hold a profile.
        let authorized = AuthorizedConfigurationV1::new(new_config, &self_sk);
        let delta = ChatBoardStateV1Delta {
            configuration: Some(authorized),
            ..Default::default()
        };
        let result = BOARDS.with_mut(|boards| {
            let Some(board_data) = boards.map.get_mut(&owner_key) else {
                return Err(t("Forum state not found for current forum"));
            };
            ComposableState::apply_delta(
                &mut board_data.board_state,
                &parent_state,
                &ChatBoardParametersV1 { owner: owner_key },
                &Some(delta),
            )
        });
        match result {
            Ok(()) => {
                info!("Read-only mode toggled");
                crate::components::app::toasts::show(t(
                    "Forum mode saved. Syncing with the network…",
                ));
                mark_needs_sync(owner_key);
            }
            Err(error) => {
                error!("Failed to change read-only mode: {error}");
                crate::components::app::toasts::show_error(tf(
                    "Forum mode: {error}",
                    &[("error", &error)],
                ));
            }
        }
    };

    rsx! {
        div { class: "mt-4",
            label { class: "flex items-start gap-3 cursor-pointer",
                input {
                    id: "{id_prefix}board-read-only-mode",
                    name: "read_only_mode",
                    r#type: "checkbox",
                    checked: read_only,
                    disabled: !is_owner,
                    class: "mt-1",
                    onchange: toggle,
                }
                div {
                    span { class: "block text-sm font-medium text-text", {t("Demo mode (read-only)")} }
                    span { class: "block text-xs text-text-muted",
                        {t("Only the owner and admins can post, edit, react or report. Everyone else reads the forum. The switch stays off for normal forums.")}
                    }
                }
            }
        }
    }
}
