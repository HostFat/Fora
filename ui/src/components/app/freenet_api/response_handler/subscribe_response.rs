use crate::components::app::sync_info::{BoardSyncStatus, SYNC_INFO};
use crate::components::app::BOARDS;
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::ReadableExt;
use freenet_stdlib::prelude::ContractKey;
use fora_core::board_state::member::MemberId;

/// Handle a subscribe response from the network.
/// Returns `true` if a re-PUT should be scheduled (subscription failed but we have local state).
pub fn handle_subscribe_response(key: ContractKey, subscribed: bool) -> bool {
    info!("Received subscribe response for key {key}, subscribed: {subscribed}");

    // Get the owner VK for this contract first, then release the read lock
    let owner_vk_opt = {
        let sync_info = SYNC_INFO.read();
        sync_info.get_owner_vk_for_instance_id(key.id())
    };

    if let Some(owner_vk) = owner_vk_opt {
        if subscribed {
            info!(
                "Successfully subscribed to contract for board: {:?}",
                MemberId::from(owner_vk)
            );

            // Update the sync status to subscribed in a separate block
            crate::util::defer(move || {
                {
                    SYNC_INFO
                        .write()
                        .update_sync_status(&owner_vk, BoardSyncStatus::Subscribed);
                }
                // A local change may have been applied while the board was still
                // subscribing, and its request may have been lost with the old
                // connection. Re-check only when something is still unconfirmed.
                if SYNC_INFO.read().has_unacked(&owner_vk) {
                    crate::components::app::mark_needs_sync(owner_vk);
                }
            });
            false
        } else {
            warn!("Failed to subscribe to contract: {}", key.id());

            // Only re-PUT if we have real non-spectator local state for this board.
            // Spectator and placeholder boards must not trigger 20s re-PUT loops.
            let has_local_state = BOARDS
                .read()
                .map
                .get(&owner_vk)
                .is_some_and(|b| !b.spectator && !b.is_placeholder_state());

            if has_local_state {
                // We have local state but the contract doesn't exist on the network.
                // Set status to Disconnected to trigger a re-PUT on the next ProcessBoards cycle.
                info!(
                    "Subscription failed for board {:?} but we have local state - will re-PUT contract",
                    MemberId::from(owner_vk)
                );
                crate::util::defer(move || {
                    SYNC_INFO
                        .write()
                        .update_sync_status(&owner_vk, BoardSyncStatus::Disconnected);
                });
                true // Signal that a re-PUT should be scheduled
            } else {
                // No local state - this is a genuine error (e.g., trying to join a board that doesn't exist)
                warn!(
                    "Subscription failed for board {:?} and no local state available",
                    MemberId::from(owner_vk)
                );
                crate::util::defer(move || {
                    SYNC_INFO.write().update_sync_status(
                        &owner_vk,
                        BoardSyncStatus::Error(
                            "Subscription failed - contract not found on network".to_string(),
                        ),
                    );
                });
                false
            }
        }
    } else {
        warn!("Could not find owner VK for contract ID: {}", key.id());
        false
    }
}
