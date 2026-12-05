use crate::components::app::freenet_api::board_synchronizer::BoardSynchronizer;
use crate::components::app::freenet_api::error::SynchronizerError;
use crate::components::app::sync_info::{BoardSyncStatus, SYNC_INFO};
use crate::components::app::BOARDS;
use crate::util::owner_vk_to_contract_key;
use dioxus::logger::tracing::{error, info, warn};
use dioxus::prelude::ReadableExt;
use freenet_stdlib::prelude::ContractKey;
use fora_core::board_state::member::MemberId;

pub async fn handle_put_response(
    board_synchronizer: &mut BoardSynchronizer,
    key: ContractKey,
) -> Result<(), SynchronizerError> {
    let contract_id = key.id();
    info!("Received PutResponse for contract ID: {}", contract_id);

    // An image blob contract: complete the waiting upload and stop here.
    if let Ok(instance) = <[u8; 32]>::try_from(contract_id.as_bytes()) {
        if crate::util::images::complete_blob_put(&instance) {
            info!("Image blob confirmed by the node: {instance:?}");
            return Ok(());
        }
    }

    // Get the owner VK first, then release the read lock
    let owner_vk_opt = {
        let sync_info = SYNC_INFO.read();
        sync_info.get_owner_vk_for_instance_id(contract_id)
    };
    // A PutResponse for a board that is already tracked must not reset its
    // sync state: resetting it back to AwaitingSubscription makes the next
    // ProcessBoards send the PUT again.
    let already_tracked = owner_vk_opt.is_some();

    // If not found in SYNC_INFO, try fallback lookup from boards
    // This handles the case where the board creator's SYNC_INFO wasn't properly initialized
    let owner_vk_opt = if owner_vk_opt.is_none() {
        warn!(
            "Owner VK not found in SYNC_INFO for contract ID: {}, trying fallback from boards",
            contract_id
        );

        let boards = BOARDS.read();
        let mut found_owner_vk = None;

        for owner_key in boards.map.keys() {
            let fora_contract_key = owner_vk_to_contract_key(owner_key);
            if fora_contract_key.id() == contract_id {
                info!(
                    "Found matching owner key in boards: {:?}",
                    MemberId::from(*owner_key)
                );
                found_owner_vk = Some(*owner_key);
                break;
            }
        }

        found_owner_vk
    } else {
        owner_vk_opt
    };

    match owner_vk_opt {
        Some(owner_vk) => {
            info!(
                "Found owner VK for contract ID {}: {:?}",
                contract_id,
                MemberId::from(owner_vk)
            );

            // Register the board only the first time it is seen. Re-registering
            // on every PutResponse resets the status to AwaitingSubscription,
            // which makes the synchronizer send another PUT in a loop.
            if !already_tracked {
                crate::util::defer(move || {
                    SYNC_INFO.with_mut(|sync_info| {
                        sync_info.register_new_board(owner_vk);
                    });
                });
            }

            let current_status = SYNC_INFO.read().sync_status_of(&owner_vk);

            // The node accepted the published state: every revision it carried
            // is confirmed, and the posts waiting for a badge can clear.
            crate::util::defer(move || {
                SYNC_INFO.with_mut(|info| info.mark_acked(&owner_vk));
            });

            // Only issue a separate Subscribe when the board is not already
            // Subscribed or Subscribing (e.g. `board_synchronizer::process_boards`
            // already puts with `subscribe: true` and marks `Subscribing`, and
            // `republish_board` callers send `Subscribe` right after putting).
            // Never mark `Subscribed` prematurely before `SubscribeResponse` confirms.
            if matches!(
                current_status,
                Some(BoardSyncStatus::Subscribed) | Some(BoardSyncStatus::Subscribing)
            ) {
                info!(
                    "Board {:?} is already {:?}; skipping redundant Subscribe after PUT",
                    MemberId::from(owner_vk),
                    current_status
                );
            } else {
                let subscribe_result = board_synchronizer.subscribe_to_contract(&key).await;

                if let Err(e) = subscribe_result {
                    error!("Failed to subscribe to contract after PUT: {}", e);
                    let error_msg = e.to_string();
                    crate::util::defer(move || {
                        SYNC_INFO
                            .write()
                            .update_sync_status(&owner_vk, BoardSyncStatus::Error(error_msg));
                    });
                } else {
                    crate::util::defer(move || {
                        SYNC_INFO.with_mut(|sync_info| {
                            if sync_info.sync_status_of(&owner_vk)
                                != Some(BoardSyncStatus::Subscribed)
                            {
                                sync_info.update_sync_status(
                                    &owner_vk,
                                    BoardSyncStatus::Subscribing,
                                );
                            }
                        });
                    });
                }
            }

            // Log the current state of all boards after successful PUT
            let boards_count = {
                let boards = BOARDS.read();
                boards.map.len()
            };
            info!("Current boards count after PutResponse: {}", boards_count);

            // Get board information in a separate block
            let board_info: Vec<(MemberId, String)> = {
                let boards = BOARDS.read();
                boards
                    .map
                    .keys()
                    .map(|board_key| {
                        let contract_key = owner_vk_to_contract_key(board_key);
                        let fora_contract_id = contract_key.id();
                        (MemberId::from(*board_key), fora_contract_id.to_string())
                    })
                    .collect()
            };

            // Log board information
            for (member_id, contract_id) in board_info {
                info!(
                    "Board in map: {:?}, contract ID: {}",
                    member_id, contract_id
                );
            }
        }
        None => {
            warn!(
                "Warning: Could not find owner VK for contract ID: {}",
                contract_id
            );
        }
    }

    Ok(())
}
