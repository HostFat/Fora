//! Clear the boards and the image index stored on this device.
//!
//! The boards stay on the network. This is the recovery path when the stored
//! blob cannot be loaded, and the deliberate cleanup for a device that should
//! forget everything.

use crate::components::app::chat_delegate::reset_local_data;
use crate::components::app::{toasts, BOARDS};
use std::time::Duration;

fn clear_fora_local_storage(skip_legacy: bool) {
    #[cfg(target_arch = "wasm32")]
    {
        let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) else {
            return;
        };
        let len = storage.length().unwrap_or(0);
        let mut keys_to_remove = Vec::new();
        for idx in 0..len {
            if let Ok(Some(key)) = storage.key(idx) {
                if skip_legacy && key == "fora-skip-legacy" {
                    continue;
                }
                if key.starts_with("fora-") || key.starts_with("fora_") {
                    keys_to_remove.push(key);
                }
            }
        }
        for key in keys_to_remove {
            let _ = storage.remove_item(&key);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = skip_legacy;
    }
}

/// Ask for confirmation via the in-app `ConfirmModal` (avoiding `window.confirm`,
/// which is deprecated inside cross-origin Freenet web-container iframes), then
/// delete the local stores and reload.
pub fn confirm_and_reset(skip_legacy: bool) {
    crate::components::confirm_modal::ask_confirm(
        crate::i18n::t("Reset all local data"),
        crate::i18n::t(
            "Clear every forum, identity and cached image stored on this device. Forums stay online on Freenet.",
        ),
        crate::i18n::t("Reset local data"),
        move || {
            wasm_bindgen_futures::spawn_local(async move {
                // Clear the chat delegate and write the skip-legacy marker first so a
                // slow or unreachable DM delegate cannot prevent the board reset.
                match reset_local_data(skip_legacy).await {
                    Ok(()) => {
                        if let Err(error) = crate::components::app::dm_delegate::reset().await {
                            dioxus::logger::tracing::warn!(
                                "Could not reset the DM delegate: {error}"
                            );
                        }
                        BOARDS.with_mut(|boards| {
                            boards.map.clear();
                            boards.profiles.clear();
                            boards.forgotten_profiles.clear();
                            boards.forgotten_hd_profiles.clear();
                            boards.archived_hd_profile_names.clear();
                            boards.board_order.clear();
                            boards.archived.clear();
                            boards.owned_images.clear();
                            boards.removed.clear();
                            boards.removed_at.clear();
                            boards.joined_at.clear();
                            boards.blocked_image_hashes.clear();
                            boards.current_board_key = None;
                        });
                        crate::board_data::Boards::clear_cached_key_vault();
                        crate::util::hd_wallet::clear_in_memory_hd_seed();
                        crate::util::owned_images::clear_all_tombstones();
                        clear_fora_local_storage(skip_legacy);
                        crate::components::app::search_index::clear_memory();
                        crate::components::app::select_board(None);
                        toasts::show("Local data cleared. Reloading…");
                        // Let the delete requests and the toast reach the screen.
                        crate::util::sleep(Duration::from_millis(1000)).await;
                        crate::util::reload_app(Some("/"));
                    }
                    Err(error) => {
                        toasts::show_error(format!("Could not clear the local data: {error}"));
                    }
                }
            });
        },
    );
}
