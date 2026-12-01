use crate::board_data::BoardData;
use crate::components::app::freenet_api::board_synchronizer::BoardSynchronizer;
use crate::components::app::freenet_api::error::SynchronizerError;
use crate::components::app::notifications::mark_initial_sync_complete;
use crate::components::app::sync_info::{BoardSyncStatus, SYNC_INFO};
use crate::components::app::{BOARDS, CURRENT_BOARD, PENDING_INVITES, WEB_API};
use crate::constants::{load_contract_code, WasmAsset};
use crate::invites::PendingBoardStatus;
use crate::util::ecies::decrypt_secret_from_member_blob;
use crate::util::{owner_vk_to_contract_key, to_cbor_vec, try_from_cbor_slice};
use dioxus::logger::tracing::{error, info, warn};
use dioxus::prelude::ReadableExt;
use freenet_scaffold::ComposableState;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::prelude::{
    ContractContainer, ContractKey, ContractWasmAPIVersion, Parameters, WrappedContract,
    WrappedState,
};
use plaza_core::board_state::member::MemberId;
use plaza_core::board_state::member_info::{AuthorizedMemberInfo, MemberInfo};
use plaza_core::board_state::privacy::{PrivacyMode, SealedBytes};
use plaza_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1};
use x25519_dalek::PublicKey as X25519PublicKey;

pub async fn handle_get_response(
    _board_synchronizer: &mut BoardSynchronizer,
    key: ContractKey,
    _contract: Vec<u8>,
    state: Vec<u8>,
) -> Result<(), SynchronizerError> {
    info!("Received get response for key {key}");

    // Image blobs are matched by instance id: they have no board owner and no
    // sync info entry.
    if let Ok(instance) = <[u8; 32]>::try_from(key.id().as_bytes()) {
        if crate::util::images::handle_image_response(instance, &state) {
            return Ok(());
        }
    }

    // First try to find the owner_vk from SYNC_INFO
    let owner_vk = SYNC_INFO.read().get_owner_vk_for_instance_id(key.id());

    // If we couldn't find it in SYNC_INFO, try fallback mechanisms
    let owner_vk = if owner_vk.is_none() {
        // This is a fallback mechanism in case SYNC_INFO wasn't properly set up
        warn!(
            "Owner VK not found in SYNC_INFO for contract ID: {}, trying fallback",
            key.id()
        );

        // First try PENDING_INVITES
        let pending_invites = PENDING_INVITES.read();
        let mut found_owner_vk = None;

        for (owner_key, _) in pending_invites.map.iter() {
            let contract_key = owner_vk_to_contract_key(owner_key);
            if contract_key.id() == key.id() {
                info!(
                    "Found matching owner key in pending invites: {:?}",
                    MemberId::from(*owner_key)
                );
                found_owner_vk = Some(*owner_key);
                break;
            }
        }
        drop(pending_invites);

        // If not in pending invites, try boards (for refresh after suspension)
        if found_owner_vk.is_none() {
            let boards = BOARDS.read();
            for (owner_key, board_data) in boards.map.iter() {
                if board_data.contract_key.id() == key.id() {
                    info!(
                        "Found matching owner key in existing boards: {:?}",
                        MemberId::from(*owner_key)
                    );
                    found_owner_vk = Some(*owner_key);
                    break;
                }
            }
        }

        found_owner_vk
    } else {
        owner_vk
    };

    // Now check if this is for a pending invitation or an existing board needing refresh
    if let Some(owner_vk) = owner_vk {
        let is_pending_invite = PENDING_INVITES.read().map.contains_key(&owner_vk);
        let is_existing_board = BOARDS.read().map.contains_key(&owner_vk);

        if is_pending_invite {
            info!("This is a subscription for a pending invitation, adding state");
            let retrieved_state: ChatBoardStateV1 = match try_from_cbor_slice::<ChatBoardStateV1>(
                &state,
            ) {
                Ok(parsed) => parsed,
                Err(e) => {
                    warn!("Ignoring malformed board state in pending-invite GET response: {e}");
                    return Ok(());
                }
            };

            // Remove the invitation now, before any deferred UI work runs,
            // while keeping a copy so we can restore it if the PUT below fails.
            // The node can deliver another GET for the same key immediately,
            // and leaving the entry here re-enters this branch in a loop.
            let Some(removed_invite) =
                PENDING_INVITES.with_mut(|pending| pending.map.remove(&owner_vk))
            else {
                return Ok(());
            };
            let (
                self_sk,
                authorized_member,
                preferred_nickname,
                link_category_keys,
                profile_id,
            ) = (
                removed_invite.invitee_signing_key.clone(),
                removed_invite.authorized_member.clone(),
                removed_invite.preferred_nickname.clone(),
                removed_invite.category_keys.clone(),
                removed_invite.profile_id.clone(),
            );

            // Prepare the member ID for checking
            let member_id: MemberId = authorized_member.member.member_vk.into();

            // Clone self_sk before moving into defer closure, since it's needed later for signing key migration
            let self_sk_for_migration = self_sk.clone();
            // Clone retrieved_state before it's moved into the defer closure,
            // since we need it for the PUT request below
            let retrieved_state_for_put = retrieved_state.clone();

            // Update the board data
            crate::util::defer(move || {
                BOARDS.with_mut(|boards| {
                // Joining or importing a board clears a previous Leave.
                boards.removed.retain(|vk| *vk != owner_vk);
                // Get the entry for this board
                let entry = boards.map.entry(owner_vk);

                // Check if this is a new entry before inserting
                let is_new_entry = matches!(entry, std::collections::hash_map::Entry::Vacant(_));

                // Insert or get the existing board data
                let board_data = entry.or_insert_with(|| {
                    // Create new board data if it doesn't exist
                    BoardData {
                        owner_vk,
                        board_state: retrieved_state.clone(),
                        self_sk: self_sk.clone(),
                        owner_sk: None,
                        owner_profile_id: None,
                        profile_id: profile_id.clone(),
                        contract_key: key,
                        secrets: std::collections::HashMap::new(),
                        category_secrets: std::collections::HashMap::new(),
                        old_category_secrets: std::collections::HashMap::new(),
                        collapsed_groups: Vec::new(),
                        last_visit: 0,
                        topic_read: std::collections::HashMap::new(),
                        topic_drafts: std::collections::HashMap::new(),
                        pending_uploads: Vec::new(),
                        subscribed_categories: Vec::new(),
                        notification_mode: crate::board_data::NotificationMode::All,
                        mail_visibility: crate::util::mail::MailVisibility::Hidden,
                        nickname_requests: Vec::new(),
                        current_secret_version: None,
                        last_secret_rotation: None,
                        key_migrated_to_delegate: false, // Will be checked/migrated on startup
                        self_authorized_member: None,
                        invite_chain: vec![],
                        self_member_info: None,
                        spectator: false,
                    }
                });

                // If the board already existed, update self_sk and merge state
                if !is_new_entry {
                    // This is an explicit join: the user chose the invitee
                    // identity even when this device also holds the owner key.
                    // Keep the owner key for the owner profile, but make the
                    // invitee the active posting identity.
                    if board_data.owner_sk.is_none()
                        && board_data.self_sk.verifying_key()
                            == board_data.current_owner_key()
                    {
                        board_data.owner_sk = Some(board_data.self_sk.clone());
                    }
                    board_data.self_sk = self_sk.clone();
                    board_data.profile_id = profile_id.clone();
                    // Reset migration flag so the new key gets migrated
                    board_data.key_migrated_to_delegate = false;

                    // Create parameters for merge
                    let params = ChatBoardParametersV1 { owner: owner_vk };

                    // Clone current state to avoid borrow issues during merge
                    let current_state = board_data.board_state.clone();

                    // Merge the retrieved state into the existing state
                    if let Err(e) =
                        board_data
                            .board_state
                            .merge(&current_state, &params, &retrieved_state)
                    {
                        error!("Failed to merge invited board state: {e}");
                    }
                }

                // Keys carried by the invite link belong to this member. They
                // are stored even before any key holder distributes an official
                // blob, so the categories open right away.
                board_data.apply_category_keys(&link_category_keys);

                // Decrypt ALL board secret versions if this is a private board
                if board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private {
                    let current_version = board_data.board_state.secrets.current_version;

                    // Extract encrypted secret data to avoid borrow issues
                    let member_secrets: Vec<_> = board_data
                        .board_state
                        .secrets
                        .encrypted_secrets
                        .iter()
                        .filter(|s| s.secret.member_id == member_id)
                        .map(|s| (
                            s.secret.secret_version,
                            s.secret.ciphertext.clone(),
                            s.secret.nonce,
                            s.secret.sender_ephemeral_public_key,
                        ))
                        .collect();

                    if member_secrets.is_empty() {
                        warn!("No encrypted secrets found for member {:?}", member_id);
                    } else {
                        info!("Found {} encrypted secrets for member {:?}", member_secrets.len(), member_id);
                        for (version, ciphertext, nonce, ephemeral_key_bytes) in member_secrets {
                            let ephemeral_key = X25519PublicKey::from(ephemeral_key_bytes);

                            match decrypt_secret_from_member_blob(
                                &ciphertext,
                                &nonce,
                                &ephemeral_key,
                                &self_sk,
                            ) {
                                Ok(decrypted_secret) => {
                                    info!("Successfully decrypted board secret version {} for member {:?}", version, member_id);
                                    board_data.set_secret(decrypted_secret, version);
                                }
                                Err(e) => {
                                    warn!("Failed to decrypt board secret version {}: {}", version, e);
                                }
                            }
                        }
                    }

                    // Ensure current_secret_version is set to the actual current version
                    board_data.current_secret_version = Some(current_version);
                    board_data.decrypt_pq_board_secrets();
                }

                // Set the member's nickname in member_info regardless of whether they were already in the board.
                // Never fall back to plaintext on a Private board if the secret has not arrived yet.
                let preferred_nickname_sealed = if board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private {
                    if let Some((secret, version)) = board_data.get_secret() {
                        use crate::util::ecies::encrypt_with_symmetric_key;
                        let (ciphertext, nonce) =
                            encrypt_with_symmetric_key(secret, preferred_nickname.as_bytes(), version);
                        Some(SealedBytes::Private {
                            ciphertext,
                            nonce,
                            secret_version: version,
                            declared_len_bytes: preferred_nickname.len() as u32,
                        })
                    } else {
                        warn!("Private board has no local secret yet; deferring nickname publication to avoid plaintext leak");
                        None
                    }
                } else {
                    Some(SealedBytes::public(preferred_nickname.clone().into_bytes()))
                };

                // Store membership credentials for future rejoin.
                // We do NOT apply the member to board_state here — membership
                // is published atomically with the first message to avoid
                // post_apply_cleanup pruning a member with no messages.
                board_data.self_authorized_member = Some(authorized_member.clone());

                if let Some(preferred_nickname_sealed) = preferred_nickname_sealed {
                    let member_info = MemberInfo {
                        member_id,
                        version: 0,
                        preferred_nickname: preferred_nickname_sealed,
                    };

                    let authorized_member_info =
                        AuthorizedMemberInfo::new_with_member_key(member_info.clone(), &self_sk);

                    board_data.self_member_info = Some(authorized_member_info.clone());
                    // The nickname goes to the profile contract; the board only
                    // receives the member record with the first message.
                    let signer_key = self_sk.verifying_key();
                    crate::util::safe_spawn_local(async move {
                        if let Err(e) = crate::components::app::profile_contract::record_member_info(
                            owner_vk,
                            authorized_member_info,
                            signer_key,
                        )
                        .await
                        {
                            warn!("Failed to record member profile info on join: {}", e);
                        }
                    });
                }
                // Capture invite chain from current state
                if let Ok(chain) = board_data.board_state.members.get_invite_chain(
                    &authorized_member,
                    &ChatBoardParametersV1 { owner: owner_vk },
                ) {
                    board_data.invite_chain = chain;
                }
                // Publish the member record into its deterministic shard
                // bucket so sectioned boards do not rewrite the parent board
                // on every join.
                let shard_entry = crate::components::app::member_contract::build_member_shard_entry(
                    board_data,
                    authorized_member.clone(),
                );
                crate::util::safe_spawn_local(async move {
                    if let Err(e) = crate::components::app::member_contract::record_member(
                        owner_vk,
                        shard_entry,
                    )
                    .await
                    {
                        warn!("Failed to record member shard entry on join: {}", e);
                    }
                });

                board_data.decrypt_category_secrets();
            });
            });

            // Make sure SYNC_INFO is properly set up for this board
            crate::util::defer(move || {
                SYNC_INFO.with_mut(|sync_info| {
                    sync_info.register_new_board(owner_vk);
                    // Set to Subscribing — will become Subscribed when handle_put_response()
                    // in put_response.rs processes the PUT reply
                    sync_info.update_sync_status(&owner_vk, BoardSyncStatus::Subscribing);
                });
            });

            // PUT the contract with lazily loaded WASM + subscribe in one request.
            // This registers the contract code and parameters with the local node,
            // which is required for subsequent UPDATEs (sending messages) to succeed.
            // Without this PUT, the node has the state but not the contract code,
            // causing all UPDATEs to fail with "missing contract parameters".
            let put_result = if WEB_API.read().is_some() {
                match load_contract_code(WasmAsset::BoardContract).await {
                    Ok(contract_code) => {
                        let parameters = ChatBoardParametersV1 { owner: owner_vk };
                        let params_bytes = to_cbor_vec(&parameters);
                        let parameters = Parameters::from(params_bytes);

                        let contract_container = ContractContainer::from(
                            ContractWasmAPIVersion::V1(WrappedContract::new(
                                contract_code,
                                parameters,
                            )),
                        );

                        let wrapped_state =
                            WrappedState::new(to_cbor_vec(&retrieved_state_for_put));

                        let put_request = ContractRequest::Put {
                            contract: contract_container,
                            state: wrapped_state,
                            related_contracts: Default::default(),
                            subscribe: true,
                            blocking_subscribe: false,
                        };

                        match crate::components::app::send_client_request(
                            ClientRequest::ContractOp(put_request),
                        )
                        .await
                        {
                            Ok(_) => {
                                info!(
                                    "Sent PUT+subscribe for invited board {:?}",
                                    MemberId::from(owner_vk)
                                );
                                Ok(())
                            }
                            Err(e) => {
                                error!(
                                    "Failed to PUT contract for invited board {:?}: {}",
                                    MemberId::from(owner_vk),
                                    e
                                );
                                Err(e.to_string())
                            }
                        }
                    }
                    Err(e) => {
                        error!(
                            "Failed to load board contract WASM for invited board {:?}: {}",
                            MemberId::from(owner_vk),
                            e
                        );
                        Err(e)
                    }
                }
            } else {
                Err("WebAPI not available".to_string())
            };

            if let Err(e) = put_result {
                crate::util::defer(move || {
                    SYNC_INFO
                        .write()
                        .update_sync_status(&owner_vk, BoardSyncStatus::Error(e.clone()));
                });
                // Restore the invite so the normal retry flow can pick it up
                let mut retry_invite = removed_invite;
                retry_invite.status = PendingBoardStatus::PendingSubscription;
                crate::util::defer(move || {
                    PENDING_INVITES.with_mut(|pending_invites| {
                        pending_invites.map.insert(owner_vk, retry_invite);
                    });
                });
            } else {
                // PUT was sent successfully — proceed with UI updates and key migration.
                // Subscription confirmation happens when handle_put_response() in
                // put_response.rs processes the reply from the node.

                // Mark initial sync complete for notifications
                crate::util::defer(move || {
                    mark_initial_sync_complete(&owner_vk);
                });

                // Close the invitation modal by updating PENDING_INVITES directly.
                // PENDING_INVITES is a GlobalSignal — writing to it re-renders the modal.
                crate::util::defer(move || {
                    PENDING_INVITES.with_mut(|pending| {
                        if let Some(join) = pending.map.get_mut(&owner_vk) {
                            join.status = PendingBoardStatus::Subscribed;
                            info!(
                                "Marked invitation as Subscribed for {:?}",
                                MemberId::from(owner_vk)
                            );
                        }
                        // The board is now in BOARDS. Keeping the invitation
                        // here would make every later GET run the join branch
                        // again, PUT, and trigger another GET in a loop.
                        pending.map.remove(&owner_vk);
                    });
                    crate::components::app::select_board(Some(owner_vk));
                });

                // Publish the stored membership as soon as the board is
                // current, instead of waiting for the next housekeeping tick.
                log::info!("join: scheduling stored membership publication");
                crate::util::defer(|| {
                    log::info!("join: deferred membership publication");
                    crate::util::membership::restore_self_membership();
                });
                // The deferred call above can run before the board insertion
                // callback has completed; retry shortly after.
                wasm_bindgen_futures::spawn_local(async {
                    futures_timer::Delay::new(std::time::Duration::from_millis(500)).await;
                    log::info!("join: delayed membership publication");
                    crate::util::membership::restore_self_membership();
                });

                {
                    // Migrate the signing key to delegate for this new board
                    let signing_key_clone = self_sk_for_migration.clone();
                    wasm_bindgen_futures::spawn_local(async move {
                        let board_key = owner_vk.to_bytes();
                        let migrated =
                            crate::signing::migrate_signing_key(board_key, &signing_key_clone)
                                .await;
                        if migrated {
                            // Must defer signal mutations from spawn_local to
                            // avoid RefCell already borrowed panics in Dioxus runtime
                            crate::util::defer(move || {
                                BOARDS.with_mut(|boards| {
                                    if let Some(board_data) = boards.map.get_mut(&owner_vk) {
                                        board_data.key_migrated_to_delegate = true;
                                        info!("Signing key migrated to delegate for new board");
                                    }
                                });
                            });
                        }
                    });

                    // Mark board as needing sync so it gets saved to delegate storage.
                    // We do NOT trigger ProcessBoards because we haven't modified the
                    // board state — membership will be published with the first message.
                    crate::components::app::mark_needs_sync(owner_vk);

                    // Joining changes no board state, so no delta will trigger the
                    // usual save. Persist the board explicitly, waiting for the
                    // initial delegate load so an empty in-memory map cannot
                    // overwrite the stored boards.
                    wasm_bindgen_futures::spawn_local(async move {
                        for _ in 0..40 {
                            if *crate::components::app::BOARDS_LOADED.read() {
                                break;
                            }
                            futures_timer::Delay::new(std::time::Duration::from_millis(250)).await;
                        }
                        if let Err(e) =
                            crate::components::app::chat_delegate::save_boards_to_delegate().await
                        {
                            error!("Failed to save the joined board to the delegate: {}", e);
                        }
                    });
                }
            }
        } else if is_existing_board {
            // This is a refresh GET for an already-subscribed board (e.g., after wake from suspension)
            let retrieved_state: ChatBoardStateV1 = match try_from_cbor_slice::<ChatBoardStateV1>(
                &state,
            ) {
                Ok(parsed) => parsed,
                Err(e) => {
                    warn!("Ignoring malformed board state in existing-board GET response: {e}");
                    return Ok(());
                }
            };
            info!(
                "GET response for existing board {:?}: {} members, {} owner transfers",
                MemberId::from(owner_vk),
                retrieved_state.members.members.len(),
                retrieved_state.ownership.transfers.len()
            );

            crate::util::defer(move || {
                let mut merged_ok = false;
                BOARDS.with_mut(|boards| {
                    if let Some(board_data) = boards.map.get_mut(&owner_vk) {
                        // Create parameters for merge
                        let params = ChatBoardParametersV1 { owner: owner_vk };

                        // Clone current state to avoid borrow issues during merge
                        let current_state = board_data.board_state.clone();

                        // A read-only visitor starts from a placeholder state that
                        // has no owner: merging would trip the owner check. Take the
                        // fetched state as it is, the visitor never writes.
                        if board_data.spectator {
                            board_data.board_state = retrieved_state.clone();
                            info!(
                                "Loaded the state of read-only board {:?}",
                                MemberId::from(owner_vk)
                            );
                            board_data.capture_self_membership_data(&params);
                            board_data.decrypt_board_secrets();
                            board_data.decrypt_pq_board_secrets();
                            board_data.decrypt_category_secrets();
                            merged_ok = true;
                        } else {
                            // Merge the retrieved state into the existing state
                            match board_data.board_state.merge(
                                &current_state,
                                &params,
                                &retrieved_state,
                            ) {
                                Ok(_) => {
                                    info!(
                                        "Successfully merged refreshed state for board {:?}",
                                        MemberId::from(owner_vk)
                                    );
                                    // Migration: capture self membership data for old boards
                                    board_data.capture_self_membership_data(&params);

                                    // Decrypt any newly distributed board/PQ/category secrets
                                    board_data.decrypt_board_secrets();
                                    board_data.decrypt_pq_board_secrets();
                                    board_data.decrypt_category_secrets();
                                    merged_ok = true;
                                }
                                Err(e) => {
                                    error!(
                                        "Failed to merge refreshed state for board {:?}: {}",
                                        MemberId::from(owner_vk),
                                        e
                                    );
                                }
                            }
                        }
                    }
                });

                // Update sync info and document title after BOARDS.with_mut completes
                SYNC_INFO.with_mut(|sync_info| {
                    sync_info.update_sync_status(&owner_vk, BoardSyncStatus::Subscribed);
                });
                crate::components::app::document_title::update_document_title();

                if merged_ok {
                    crate::util::safe_spawn_local(async {
                        if let Err(e) =
                            crate::components::app::chat_delegate::save_boards_to_delegate().await
                        {
                            error!(
                                "Failed to save boards to delegate after GET refresh: {}",
                                e
                            );
                        }
                    });
                }
            });
        }
    }

    Ok(())
}
