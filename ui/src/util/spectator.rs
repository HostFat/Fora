//! Open a public board in read-only mode without joining it.
//!
//! The link carries only the board's public key. The client keeps a local
//! identity that is never published, fetches the state and subscribes, so the
//! contract grows by nothing for any number of visitors.

use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::sync_info::SYNC_INFO;
use crate::components::app::{BOARDS, WEB_API};
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use fora_core::board_state::ChatBoardStateV1;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use std::collections::HashMap;

/// Fetch attempts for read-only boards: owner key -> (last attempt ms, count).
static SPECTATOR_FETCHES: GlobalSignal<HashMap<KeySetId, (f64, u32)>> =
    Global::new(HashMap::new);

/// Register the board locally (if needed), select it and let the tick fetch it.
pub fn open_spectator_board(owner_vk: KeySetId) -> Result<(), String> {
    if BOARDS.read().map.contains_key(&owner_vk) {
        crate::components::app::select_board(Some(owner_vk));
        return Ok(());
    }

    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let contract_key = crate::util::owner_vk_to_contract_key(&owner_vk);
    let board_data = crate::board_data::BoardData {
        owner_vk,
        board_state: ChatBoardStateV1::default(),
        self_sk: ForaSigningKey::from_bytes(&seed),
        owner_sk: None,
        owner_profile_id: None,
        profile_id: None,
        contract_key,
        secrets: HashMap::new(),
        category_secrets: HashMap::new(),
        old_category_secrets: HashMap::new(),
        collapsed_groups: Vec::new(),
        last_visit: 0,
        topic_read: HashMap::new(),
        topic_drafts: HashMap::new(),
        pending_uploads: Vec::new(),
        subscribed_categories: Vec::new(),
        notification_mode: crate::board_data::NotificationMode::MentionsAndReplies,
        mail_visibility: crate::util::mail::MailVisibility::Hidden,
        nickname_requests: Vec::new(),
        current_secret_version: None,
        last_secret_rotation: None,
        key_migrated_to_delegate: false,
        self_authorized_member: None,
        invite_chain: Vec::new(),
        self_member_info: None,
        spectator: true,
        owner_hd_index: None,
        standalone: false,
    };

    BOARDS.with_mut(|boards| {
        boards.removed.retain(|vk| *vk != owner_vk);
        boards.map.insert(owner_vk, board_data);
    });
    crate::components::app::select_board(Some(owner_vk));
    crate::util::safe_spawn_local(async {
        if let Err(error) = save_boards_to_delegate().await {
            warn!("Could not store the read-only board: {error}");
        }
    });

    SYNC_INFO.with_mut(|sync_info| sync_info.register_new_board(owner_vk));
    info!(
        "Opening board {:?} as a spectator, contract {}",
        fora_core::board_state::member::MemberId::from(&owner_vk),
        contract_key.id()
    );
    // The synchronizer fetches the state on its next pass: at this point the
    // WebSocket may still be connecting.
    Ok(())
}

/// Ask for the state of every read-only board that still has none.
///
/// The request cannot be sent once when the link opens: the delegate load and
/// the WebSocket race, and a response that arrives too early is dropped. The
/// housekeeping tick retries a few times and stops once the state arrives.
pub async fn fetch_pending_spectator_boards() {
    let now = crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as f64)
        .unwrap_or(0.0);
    let pending: Vec<KeySetId> = {
        let boards = BOARDS.read();
        let attempts = SPECTATOR_FETCHES.read();
        boards
            .map
            .iter()
            .filter(|(_, board)| board.spectator)
            .filter(|(_, board)| {
                board.board_state.members.members.is_empty()
                    && board.board_state.topics.entries.is_empty()
                    && board.board_state.sections.sections.is_empty()
            })
            .filter(|(key, _)| {
                let (last, count) = attempts.get(*key).copied().unwrap_or((0.0, 0));
                // A contract that no neighbour has seen yet can take minutes to
                // route. Back off instead of giving up after a few tries.
                let delay = crate::util::retry::spectator_delay_ms(count);
                count < 20 && now - last > delay
            })
            .map(|(key, _)| *key)
            .collect()
    };
    for owner_vk in pending {
        let contract_key = crate::util::owner_vk_to_contract_key(&owner_vk);
        let request = ContractRequest::Get {
            key: *contract_key.id(),
            return_contract_code: true,
            subscribe: true,
            // Do not hold the request loop while a cold contract is routed.
            blocking_subscribe: false,
        };
        if WEB_API.read().is_none() {
            return;
        }
        match crate::components::app::send_client_request(ClientRequest::ContractOp(request)).await {
            Ok(_) => {
                info!(
                    "Requesting state for read-only board {:?}",
                    fora_core::board_state::member::MemberId::from(&owner_vk)
                );
                SPECTATOR_FETCHES.with_mut(|fetches| {
                    let entry = fetches.entry(owner_vk).or_insert((0.0, 0));
                    entry.0 = now;
                    entry.1 += 1;
                });
            }
            Err(error) => warn!(
                "Could not request the state for read-only board {:?}: {error}",
                fora_core::board_state::member::MemberId::from(&owner_vk)
            ),
        }
    }
}
