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

/// After this many unsuccessful fetch attempts without receiving contract state,
/// stop showing an infinite loading spinner and mark the preview as unavailable.
pub const SPECTATOR_UNAVAILABLE_AFTER_ATTEMPTS: u32 = 3;

/// Return `true` when a read-only preview board has repeatedly failed to load
/// from Freenet and should stop spinning.
pub fn is_spectator_unavailable(owner_vk: &KeySetId) -> bool {
    SPECTATOR_FETCHES
        .read()
        .get(owner_vk)
        .is_some_and(|(_, count)| *count >= SPECTATOR_UNAVAILABLE_AFTER_ATTEMPTS)
}

/// Clear tracked fetch attempts for a read-only board (on state load or removal).
pub fn reset_spectator_fetch(owner_vk: &KeySetId) {
    SPECTATOR_FETCHES.with_mut(|fetches| {
        fetches.remove(owner_vk);
    });
}

/// Immediately mark a read-only preview board as unavailable (e.g. after fast
/// timeout or explicit `"contract not found"` response from the node) and
/// auto-hide its Explore directory entry on this device.
pub fn mark_spectator_unavailable(owner_vk: KeySetId) {
    let still_awaiting = BOARDS.peek().map.get(&owner_vk).is_some_and(|b| {
        b.spectator && b.is_awaiting_initial_sync()
    });
    if !still_awaiting {
        return;
    }
    let was_already_unavailable = is_spectator_unavailable(&owner_vk);
    let now = crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as f64)
        .unwrap_or(0.0);
    SPECTATOR_FETCHES.with_mut(|fetches| {
        let entry = fetches.entry(owner_vk).or_insert((now, 0));
        entry.0 = now;
        if entry.1 < SPECTATOR_UNAVAILABLE_AFTER_ATTEMPTS {
            entry.1 = SPECTATOR_UNAVAILABLE_AFTER_ATTEMPTS;
        }
    });
    if !was_already_unavailable {
        if let Some(listing) =
            crate::components::app::directory_contract::listing_for_board(&owner_vk)
        {
            let b58 = bs58::encode(owner_vk.as_bytes()).into_string();
            crate::components::app::hide_directory_board(b58, listing.name);
            crate::components::app::toasts::show(crate::i18n::t(
                "Forum could not be reached on Freenet and was hidden from Explore.",
            ));
        }
    }
}

/// Send one `ContractRequest::Get` for a single read-only preview board and
/// record the attempt timestamp. Returns `true` when the GET was transmitted.
async fn send_spectator_get(owner_vk: KeySetId) -> bool {
    if WEB_API.read().is_none() {
        return false;
    }
    let still_awaiting = BOARDS.peek().map.get(&owner_vk).is_some_and(|b| {
        b.spectator && b.is_awaiting_initial_sync()
    });
    if !still_awaiting {
        return false;
    }
    let contract_key = crate::util::owner_vk_to_contract_key(&owner_vk);
    let request = ContractRequest::Get {
        key: *contract_key.id(),
        return_contract_code: true,
        subscribe: true,
        blocking_subscribe: false,
    };
    let now = crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as f64)
        .unwrap_or(0.0);
    match crate::components::app::send_client_request(ClientRequest::ContractOp(request)).await {
        Ok(_) => {
            info!(
                "Requesting state for read-only board {:?}",
                fora_core::board_state::member::MemberId::from(&owner_vk)
            );
            SPECTATOR_FETCHES.with_mut(|fetches| {
                let entry = fetches.entry(owner_vk).or_insert((0.0, 0));
                entry.0 = now;
                entry.1 = entry.1.saturating_add(1);
            });
            true
        }
        Err(error) => {
            warn!(
                "Could not request the state for read-only board {:?}: {error}",
                fora_core::board_state::member::MemberId::from(&owner_vk)
            );
            false
        }
    }
}

/// Fast interactive fetch schedule (~12s total) for a preview board the user
/// just opened or retried:
/// - Waits for `WEB_API` to become available before starting the countdown
/// - t = 0s: immediate `GET`
/// - t = 5s: quick second `GET` if state has not arrived
/// - t = 12s: mark unavailable (and auto-hide from Explore) only if at least
///   one `GET` was actually transmitted and still went unanswered
fn spawn_fast_spectator_fetch(owner_vk: KeySetId) {
    crate::util::safe_spawn_local(async move {
        for _ in 0..30 {
            if WEB_API.peek().is_some() {
                break;
            }
            let still_waiting = BOARDS
                .peek()
                .map
                .get(&owner_vk)
                .is_some_and(|b| b.spectator && b.is_awaiting_initial_sync());
            if !still_waiting || is_spectator_unavailable(&owner_vk) {
                return;
            }
            crate::util::sleep(std::time::Duration::from_millis(500)).await;
        }
        if WEB_API.peek().is_none() {
            return;
        }

        let mut sent_any = send_spectator_get(owner_vk).await;
        crate::util::sleep(std::time::Duration::from_secs(5)).await;
        let still_waiting = BOARDS
            .peek()
            .map
            .get(&owner_vk)
            .is_some_and(|b| b.spectator && b.is_awaiting_initial_sync());
        if !still_waiting || is_spectator_unavailable(&owner_vk) {
            return;
        }
        sent_any |= send_spectator_get(owner_vk).await;
        if !sent_any {
            return;
        }
        crate::util::sleep(std::time::Duration::from_secs(7)).await;
        let still_waiting = BOARDS
            .peek()
            .map
            .get(&owner_vk)
            .is_some_and(|b| b.spectator && b.is_awaiting_initial_sync());
        if still_waiting && !is_spectator_unavailable(&owner_vk) {
            mark_spectator_unavailable(owner_vk);
        }
    });
}

/// Reset retry state and immediately re-request a read-only preview board from Freenet.
pub fn retry_spectator_board(owner_vk: KeySetId) {
    reset_spectator_fetch(&owner_vk);
    spawn_fast_spectator_fetch(owner_vk);
}

/// Hide an unreachable preview forum from Explore, drop its local placeholder,
/// and return to Explore so dead test forums do not clutter the user's list.
pub fn remove_and_hide_unavailable_preview(owner_vk: KeySetId) {
    let b58 = bs58::encode(owner_vk.as_bytes()).into_string();
    let known_name = crate::components::app::directory_contract::listing_for_board(&owner_vk)
        .map(|l| l.name)
        .unwrap_or_default();
    crate::components::app::hide_directory_board(b58, known_name);
    crate::components::board_list::remove_board_from_device(owner_vk);
    if let Some(win) = web_sys::window() {
        let _ = win.location().set_hash("/explore");
    }
    crate::components::app::toasts::show(crate::i18n::t(
        "Unavailable forum removed and hidden from Explore.",
    ));
}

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
        let now_ms = fora_core::board_state::rate_limit::system_time_ms(
            crate::util::get_current_system_time(),
        );
        let prev_removed = boards.removed_at.get(&owner_vk).copied().unwrap_or(0);
        boards.mark_board_joined(owner_vk, now_ms.max(prev_removed.saturating_add(1)));
        boards.map.insert(owner_vk, board_data);
    });
    crate::components::app::select_board(Some(owner_vk));
    crate::util::safe_spawn_local(async {
        if let Err(error) = save_boards_to_delegate().await {
            warn!("Could not store the read-only board: {error}");
        }
    });

    SYNC_INFO.with_mut(|sync_info| sync_info.register_new_board(owner_vk));
    reset_spectator_fetch(&owner_vk);
    info!(
        "Opening board {:?} as a spectator, contract {}",
        fora_core::board_state::member::MemberId::from(&owner_vk),
        contract_key.id()
    );
    // Trigger an immediate fast fetch schedule (~12s timeout) instead of
    // waiting for the 60s background housekeeping tick.
    spawn_fast_spectator_fetch(owner_vk);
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
            .filter(|(_, board)| board.spectator && board.is_awaiting_initial_sync())
            .filter(|(key, _)| {
                let (last, count) = attempts.get(*key).copied().unwrap_or((0.0, 0));
                // A contract that no neighbour has seen yet can take minutes to
                // route. Back off instead of giving up after a few tries.
                let delay = crate::util::retry::spectator_delay_ms(count);
                count < 20 && (count == 0 || now - last > delay)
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
                let new_count = {
                    let mut count_after = 0u32;
                    SPECTATOR_FETCHES.with_mut(|fetches| {
                        let entry = fetches.entry(owner_vk).or_insert((0.0, 0));
                        entry.0 = now;
                        entry.1 += 1;
                        count_after = entry.1;
                    });
                    count_after
                };
                // Automatically hide persistently unreachable directory listings
                // from Explore on this device (reversible under Directory Settings).
                if new_count == SPECTATOR_UNAVAILABLE_AFTER_ATTEMPTS {
                    if let Some(listing) =
                        crate::components::app::directory_contract::listing_for_board(&owner_vk)
                    {
                        let b58 = bs58::encode(owner_vk.as_bytes()).into_string();
                        crate::components::app::hide_directory_board(b58, listing.name);
                        crate::components::app::toasts::show(crate::i18n::t(
                            "Forum could not be reached on Freenet and was hidden from Explore.",
                        ));
                    }
                }
            }
            Err(error) => warn!(
                "Could not request the state for read-only board {:?}: {error}",
                fora_core::board_state::member::MemberId::from(&owner_vk)
            ),
        }
    }
}
