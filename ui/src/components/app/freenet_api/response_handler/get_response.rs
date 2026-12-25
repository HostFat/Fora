use crate::board_data::BoardData;
use crate::components::app::freenet_api::board_synchronizer::BoardSynchronizer;
use crate::components::app::freenet_api::error::SynchronizerError;
use crate::components::app::sync_info::{BoardSyncStatus, SYNC_INFO};
use crate::components::app::{BOARDS, PENDING_INVITES, WEB_API};
use crate::constants::{load_contract_code, WasmAsset};
use crate::invites::PendingBoardStatus;
use crate::util::{owner_vk_to_contract_key, to_cbor_vec, try_from_cbor_slice};
use dioxus::logger::tracing::{debug, error, info, warn};
use dioxus::prelude::ReadableExt;
use freenet_scaffold::ComposableState;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::prelude::{
    ContractContainer, ContractKey, ContractWasmAPIVersion, Parameters, WrappedContract,
    WrappedState,
};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_info::{AuthorizedMemberInfo, MemberInfo};
use fora_core::board_state::privacy::{PrivacyMode, SealedBytes};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;

/// Guards against duplicate GET responses re-entering the pending-invite PUT
/// branch while an invite PUT is already in flight.
static IN_FLIGHT_INVITE_PUTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<KeySetId>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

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
    let owner_vk = SYNC_INFO.peek().get_owner_vk_for_instance_id(key.id());

    // If we couldn't find it in SYNC_INFO, try fallback mechanisms
    let owner_vk = if owner_vk.is_none() {
        // This is a fallback mechanism in case SYNC_INFO wasn't properly set up
        warn!(
            "Owner VK not found in SYNC_INFO for contract ID: {}, trying fallback",
            key.id()
        );

        // First try PENDING_INVITES
        let pending_invites = PENDING_INVITES.peek();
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
            let boards = BOARDS.peek();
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
        let is_pending_invite = PENDING_INVITES
            .peek()
            .map
            .get(&owner_vk)
            .is_some_and(|join| !matches!(join.status, PendingBoardStatus::Subscribed))
            && !IN_FLIGHT_INVITE_PUTS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&owner_vk);
        let is_existing_board = BOARDS.peek().map.contains_key(&owner_vk);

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
            crate::components::app::contract_migration::inspect_board_lineage(
                owner_vk,
                &retrieved_state,
            );

            // Mark this invite as in-flight so back-to-back GET responses cannot
            // re-enter this branch while PUT is running, without removing the
            // entry from PENDING_INVITES (so ReceiveInvitationModal stays on its
            // Subscribing state and observes Subscribed cleanly).
            {
                let mut in_flight = IN_FLIGHT_INVITE_PUTS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !in_flight.insert(owner_vk) {
                    return Ok(());
                }
            }
            let Some(invite_snapshot) = PENDING_INVITES
                .peek()
                .map
                .get(&owner_vk)
                .filter(|join| !matches!(join.status, PendingBoardStatus::Subscribed))
                .cloned()
            else {
                IN_FLIGHT_INVITE_PUTS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&owner_vk);
                return Ok(());
            };
            let (
                self_sk,
                authorized_member,
                preferred_nickname,
                link_category_keys,
                profile_id,
            ) = (
                invite_snapshot.invitee_signing_key.clone(),
                invite_snapshot.authorized_member.clone(),
                invite_snapshot.preferred_nickname.clone(),
                invite_snapshot.category_keys.clone(),
                invite_snapshot.profile_id.clone(),
            );

            // Prepare the member ID for checking (works for both full and compact QR invites)
            let member_id: MemberId = authorized_member
                .as_ref()
                .map(|m| m.member.id())
                .unwrap_or_else(|| self_sk.member_id());

            // Clone self_sk before moving into defer closure, since it's needed later for signing key migration
            let self_sk_for_migration = self_sk.clone();
            let self_profile_id_for_shards = self_sk.member_id();
            let needs_secrets_for_shards =
                retrieved_state.configuration.configuration.privacy_mode == PrivacyMode::Private
                    || retrieved_state
                        .sections
                        .sections
                        .iter()
                        .any(|entry| !entry.section.deleted && !entry.section.allowed_roles.is_empty());
            // Clone retrieved_state before it's moved into the defer closure,
            // since we need it for the PUT request below
            let retrieved_state_for_put = retrieved_state.clone();

            // Update the board data
            crate::util::defer(move || {
                BOARDS.with_mut(|boards| {
                // Joining or importing a board clears a previous Leave.
                let joined_now = fora_core::board_state::rate_limit::system_time_ms(
                    crate::util::get_current_system_time(),
                );
                boards.mark_board_joined(owner_vk, joined_now);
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
                        topic_read_replies: std::collections::HashMap::new(),
                        read_all_before: 0,
                        participated_topics: std::collections::HashSet::new(),
                        topic_drafts: std::collections::HashMap::new(),
                        pending_uploads: Vec::new(),
                        subscribed_categories: Vec::new(),
                        notification_mode: crate::board_data::NotificationMode::All,
                        notification_mode_updated_at: 0,
                        mail_visibility: crate::util::mail::MailVisibility::Hidden,
                        nickname_requests: Vec::new(),
                        current_secret_version: None,
                        last_secret_rotation: None,
                        key_migrated_to_delegate: false, // Will be checked/migrated on startup
                        self_authorized_member: None,
                        invite_chain: vec![],
                        self_member_info: None,
                        self_avatar: None,
                        self_stats: None,
                        spectator: false,
                        owner_hd_index: None,
                        standalone: false,
                    }
                });

                // If the board already existed, update self_sk and merge state
                if !is_new_entry {
                    let was_spectator = board_data.spectator;
                    board_data.spectator = false;
                    // This is an explicit join: the user chose the invitee
                    // identity even when this device also holds the owner key.
                    // Keep the owner key for the owner profile, but make the
                    // invitee the active posting identity.
                    if !was_spectator
                        && board_data.owner_sk.is_none()
                        && board_data.self_sk.member_id() == board_data.current_owner_id()
                    {
                        board_data.owner_sk = Some(board_data.self_sk.clone());
                    }
                    board_data.self_sk = self_sk.clone();
                    board_data.profile_id = profile_id.clone();
                    // Reset migration flag so the new key gets migrated
                    board_data.key_migrated_to_delegate = false;

                    // If the existing entry was a spectator placeholder (empty
                    // default state), replace it cleanly instead of failing merge.
                    let is_empty_placeholder = was_spectator
                        && board_data.board_state.members.members.is_empty()
                        && board_data.board_state.topics.entries.is_empty()
                        && board_data.board_state.sections.sections.is_empty()
                        && board_data
                            .board_state
                            .configuration
                            .configuration
                            .configuration_version
                            == 0;
                    if is_empty_placeholder {
                        board_data.board_state = retrieved_state.clone();
                    } else {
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
                            if was_spectator {
                                board_data.board_state = retrieved_state.clone();
                            }
                        }
                    }
                }

                // Keys carried by the invite link belong to this member. They
                // are stored even before any key holder distributes an official
                // blob, so the categories open right away.
                board_data.apply_category_keys(&link_category_keys);

                // Decrypt ALL board secret versions if this is a private board
                if board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private {
                    let current_version = board_data.board_state.secrets.current_version;
                    board_data.decrypt_board_secrets();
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

                let pending_profile_info = preferred_nickname_sealed.map(|sealed| {
                    let member_info = MemberInfo {
                        member_id,
                        version: 0,
                        preferred_nickname: sealed,
                    };
                    let authorized_member_info =
                        AuthorizedMemberInfo::new_with_member_key(member_info, &self_sk);
                    board_data.self_member_info = Some(authorized_member_info.clone());
                    (authorized_member_info, self_sk.verifying_key())
                });

                if let Some(auth_member) = authorized_member.clone() {
                    // Store membership credentials for future rejoin.
                    // We do NOT apply the member to board_state here — membership
                    // is published atomically with the first message to avoid
                    // post_apply_cleanup pruning a member with no messages.
                    board_data.self_authorized_member = Some(auth_member.clone());

                    if let Some((authorized_member_info, signer_key)) = pending_profile_info {
                        // The nickname goes to the profile contract; the board only
                        // receives the member record with the first message.
                        crate::util::safe_spawn_local(async move {
                            if let Err(e) =
                                crate::components::app::profile_contract::record_member_info(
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
                        &auth_member,
                        &board_data.board_state,
                        &ChatBoardParametersV1 { owner: owner_vk },
                    ) {
                        board_data.invite_chain = chain;
                    }
                    // Publish the member record into its deterministic shard
                    // bucket so sectioned boards do not rewrite the parent board
                    // on every join.
                    let shard_entry =
                        crate::components::app::member_contract::build_member_shard_entry(
                            board_data,
                            auth_member,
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
                } else {
                    // Compact QR invite: the inviter already published the invitee's
                    // AuthorizedMember record to their deterministic member shard.
                    // Subscribe to that shard so the record arrives, then publish our nickname.
                    let bucket =
                        fora_core::board_state::member_shards::member_shard_bucket(&member_id);
                    crate::util::safe_spawn_local(async move {
                        if let Err(e) =
                            crate::components::app::member_contract::load_member_shard(
                                owner_vk, bucket,
                            )
                            .await
                        {
                            warn!(
                                "Failed to subscribe to invitee member shard {bucket} for compact QR join: {e}"
                            );
                        }
                        // Give the node a brief moment to deliver the shard GET response
                        // before reading the member proof and publishing our nickname.
                        for _ in 0..10 {
                            let found =
                                crate::components::app::member_contract::cached_member_entry(
                                    owner_vk, member_id,
                                );
                            if let Some(entry) = found {
                                crate::util::defer(move || {
                                    BOARDS.with_mut(|boards| {
                                        if let Some(board_data) = boards.map.get_mut(&owner_vk) {
                                            if board_data.self_authorized_member.is_none() {
                                                board_data.self_authorized_member =
                                                    Some(entry.member.clone());
                                            }
                                            if board_data.invite_chain.is_empty()
                                                && !entry.invite_chain.is_empty()
                                            {
                                                board_data.invite_chain =
                                                    entry.invite_chain.clone();
                                            }
                                        }
                                    });
                                });
                                break;
                            }
                            crate::util::sleep(std::time::Duration::from_millis(250)).await;
                        }
                        if let Some((authorized_member_info, signer_key)) = pending_profile_info {
                            if let Err(e) =
                                crate::components::app::profile_contract::record_member_info(
                                    owner_vk,
                                    authorized_member_info,
                                    signer_key,
                                )
                                .await
                            {
                                warn!(
                                    "Failed to record member profile info after compact QR join: {}",
                                    e
                                );
                            }
                        }
                    });
                }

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
                            // Never use subscribe:true on PUT; handle_put_response
                            // subscribes once the node confirms the contract is cached.
                            subscribe: false,
                            blocking_subscribe: false,
                        };

                        match crate::components::app::send_client_request(
                            ClientRequest::ContractOp(put_request),
                        )
                        .await
                        {
                            Ok(_) => {
                                info!(
                                    "Sent PUT for invited board {:?}",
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

            IN_FLIGHT_INVITE_PUTS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&owner_vk);

            if let Err(e) = put_result {
                crate::util::defer(move || {
                    SYNC_INFO
                        .write()
                        .update_sync_status(&owner_vk, BoardSyncStatus::Error(e.clone()));
                });
                // Restore the invite so the normal retry flow can pick it up
                let mut retry_invite = invite_snapshot;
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

                // Load our secret shard (for private/restricted boards) and the
                // board-wide moderation shard immediately once the invite join succeeds.
                wasm_bindgen_futures::spawn_local(async move {
                    if needs_secrets_for_shards {
                        let _ = crate::components::app::secret_contract::load_own_secret_shard(
                            owner_vk,
                            self_profile_id_for_shards,
                        )
                        .await;
                    }
                    let _ = crate::components::app::moderation_contract::load_moderation(
                        owner_vk, None,
                    )
                    .await;
                });

                // Keep the Subscribed entry in PENDING_INVITES so ReceiveInvitationModal
                // can observe PendingBoardStatus::Subscribed, clear it, and navigate to
                // `/forum/{board_id}`. Subsequent GETs ignore Subscribed entries.
                crate::util::defer(move || {
                    PENDING_INVITES.with_mut(|pending| {
                        if let Some(join) = pending.map.get_mut(&owner_vk) {
                            join.status = PendingBoardStatus::Subscribed;
                            info!(
                                "Marked invitation as Subscribed for {:?}",
                                MemberId::from(owner_vk)
                            );
                        }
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

                    // Mark board as needing sync (which also persists to delegate).
                    crate::components::app::mark_needs_sync(owner_vk);

                    // If the initial delegate load hasn't finished yet, mark_needs_sync's
                    // immediate save will skip; wait for BOARDS_LOADED and persist once.
                    if !*crate::components::app::BOARDS_LOADED.peek() {
                        wasm_bindgen_futures::spawn_local(async move {
                            for _ in 0..40 {
                                if *crate::components::app::BOARDS_LOADED.peek() {
                                    break;
                                }
                                futures_timer::Delay::new(std::time::Duration::from_millis(250))
                                    .await;
                            }
                            if let Err(e) =
                                crate::components::app::chat_delegate::save_boards_to_delegate()
                                    .await
                            {
                                error!("Failed to save the joined board to the delegate: {}", e);
                            }
                        });
                    }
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
            crate::components::app::contract_migration::inspect_board_lineage(
                owner_vk,
                &retrieved_state,
            );
            info!(
                "GET response for existing board {:?}: {} members, {} owner transfers",
                MemberId::from(owner_vk),
                retrieved_state.members.members.len(),
                retrieved_state.ownership.transfers.len()
            );

            crate::util::defer(move || {
                let mut merged_ok = false;
                let mut board_changed = false;
                let mut distributed_secrets = false;
                BOARDS.with_mut(|boards| {
                    if let Some(board_data) = boards.map.get_mut(&owner_vk) {
                        // Create parameters for merge
                        let params = ChatBoardParametersV1 { owner: owner_vk };

                        // Clone current state to avoid borrow issues during merge
                        let current_state = board_data.board_state.clone();
                        let meta_before = (
                            board_data.secrets.len(),
                            board_data.current_secret_version,
                            board_data.category_secrets.len(),
                            board_data.self_authorized_member.is_some(),
                            board_data.self_member_info.is_some(),
                        );

                        // A read-only visitor starts from a placeholder state that
                        // has no owner: merging would trip the owner check. Take the
                        // fetched state as it is, the visitor never writes.
                        if board_data.spectator {
                            let state_changed = current_state != retrieved_state;
                            if state_changed {
                                board_data.board_state = retrieved_state.clone();
                            }
                            crate::util::spectator::reset_spectator_fetch(&owner_vk);
                            if state_changed {
                                info!(
                                    "Loaded the state of read-only board {:?}",
                                    MemberId::from(owner_vk)
                                );
                            }
                            board_data.capture_self_membership_data(&params);
                            board_data.decrypt_board_secrets();
                            board_data.decrypt_pq_board_secrets();
                            board_data.decrypt_category_secrets();
                            let meta_after = (
                                board_data.secrets.len(),
                                board_data.current_secret_version,
                                board_data.category_secrets.len(),
                                board_data.self_authorized_member.is_some(),
                                board_data.self_member_info.is_some(),
                            );
                            board_changed = state_changed || meta_after != meta_before;
                            merged_ok = true;
                        } else {
                            // An HD-vault restored or backup-imported board starts from
                            // an unsigned placeholder (`owner_member_id == [0; 32]`).
                            // Merging into it would populate `owner_keys` and then fail
                            // on `configuration` with "Cannot change the owner_member_id",
                            // leaving a half-mutated unpublishable state. Replace it
                            // atomically once the fetched state verifies, and for normal
                            // boards merge into a scratch clone so failed merges never
                            // partially mutate `board_data.board_state`.
                            let apply_result: Result<ChatBoardStateV1, String> =
                                if board_data.is_placeholder_state() {
                                    if crate::board_data::is_placeholder_board_state(
                                        &retrieved_state,
                                        &owner_vk,
                                    ) {
                                        Err(
                                            "Ignoring uninitialized placeholder state from GET"
                                                .to_string(),
                                        )
                                    } else {
                                        retrieved_state
                                            .verify_with_section(&params, None)
                                            .map(|()| retrieved_state.clone())
                                    }
                                } else {
                                    let mut candidate = current_state.clone();
                                    candidate
                                        .merge(&current_state, &params, &retrieved_state)
                                        .map(|()| candidate)
                                };
                            match apply_result {
                                Ok(next_state) => {
                                    let was_placeholder = board_data.is_placeholder_state();
                                    let state_changed = was_placeholder || next_state != current_state;
                                    if state_changed {
                                        board_data.board_state = next_state;
                                    }
                                    if was_placeholder {
                                        info!(
                                            "Replaced placeholder state with verified network state for board {:?}",
                                            MemberId::from(owner_vk)
                                        );
                                    } else if state_changed {
                                        info!(
                                            "Successfully merged refreshed state for board {:?}",
                                            MemberId::from(owner_vk)
                                        );
                                    } else {
                                        debug!(
                                            "Refresh GET for board {:?} matched local state (no changes)",
                                            MemberId::from(owner_vk)
                                        );
                                    }
                                    // Migration: capture self membership data for old boards
                                    board_data.capture_self_membership_data(&params);

                                    // Decrypt any newly distributed board/PQ/category secrets
                                    board_data.decrypt_board_secrets();
                                    board_data.decrypt_pq_board_secrets();
                                    board_data.decrypt_category_secrets();

                                    // Distribute missing board, category, and hybrid PQ secrets
                                    // to newly joined members discovered via refresh GET.
                                    if board_data.is_current_owner()
                                        && board_data.distribute_missing_board_secrets()
                                    {
                                        distributed_secrets = true;
                                    }
                                    if board_data.can_distribute_category_keys() {
                                        if let Some(category_delta) =
                                            board_data.generate_missing_category_secrets()
                                        {
                                            let state_before = board_data.board_state.clone();
                                            if board_data
                                                .board_state
                                                .apply_delta(
                                                    &state_before,
                                                    &params,
                                                    &Some(ChatBoardStateV1Delta {
                                                        category_secrets: Some(category_delta),
                                                        ..Default::default()
                                                    }),
                                                )
                                                .is_ok()
                                            {
                                                distributed_secrets = true;
                                            }
                                        }
                                    }
                                    let mut pq_changed =
                                        board_data.generate_missing_pq_category_secrets();
                                    if board_data.is_private() && board_data.is_current_owner() {
                                        pq_changed |= board_data.generate_missing_pq_secrets();
                                    }
                                    if pq_changed {
                                        distributed_secrets = true;
                                    }

                                    // Auto-populate `owner_display_badge` once for legacy
                                    // split-owner forums (or after an ownership transfer) so
                                    // other nodes see the `Owner` badge instead of `Admin`.
                                    // Never overrides an explicit `Hidden` preference.
                                    if !board_data.spectator && board_data.is_active_owner() {
                                        let self_id = MemberId::from(&board_data.self_sk.verifying_key());
                                        if self_id != board_data.current_owner_id()
                                            && board_data.board_state.effective_owner_display_badge()
                                                == fora_core::board_state::configuration::OwnerDisplayBadge::Unset
                                        {
                                            let state_before = board_data.board_state.clone();
                                            let mut next_cfg = state_before
                                                .configuration
                                                .configuration
                                                .clone();
                                            next_cfg.owner_display_badge =
                                                fora_core::board_state::configuration::OwnerDisplayBadge::Member(
                                                    self_id,
                                                );
                                            next_cfg.configuration_version =
                                                next_cfg.configuration_version.saturating_add(1);
                                            next_cfg.updated_at =
                                                crate::util::get_current_system_time();
                                            let authorized =
                                                fora_core::board_state::configuration::AuthorizedConfigurationV1::new(
                                                    next_cfg,
                                                    board_data.owner_key(),
                                                );
                                            if board_data
                                                .board_state
                                                .apply_delta(
                                                    &state_before,
                                                    &params,
                                                    &Some(ChatBoardStateV1Delta {
                                                        configuration: Some(authorized),
                                                        ..Default::default()
                                                    }),
                                                )
                                                .is_ok()
                                            {
                                                distributed_secrets = true;
                                                info!(
                                                    "Auto-populated owner_display_badge for split-owner board {:?}",
                                                    MemberId::from(owner_vk)
                                                );
                                            }
                                        }
                                    }

                                    let meta_after = (
                                        board_data.secrets.len(),
                                        board_data.current_secret_version,
                                        board_data.category_secrets.len(),
                                        board_data.self_authorized_member.is_some(),
                                        board_data.self_member_info.is_some(),
                                    );
                                    board_changed =
                                        state_changed || distributed_secrets || meta_after != meta_before;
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

                // Record the actual network snapshot (`retrieved_state`, NOT the
                // merged local+remote state) as `last_synced_state` so any unpushed
                // local edits or newly distributed secrets still diff cleanly and
                // get published on the next sync tick without echoing remote data.
                SYNC_INFO.with_mut(|sync_info| {
                    sync_info.update_sync_status(&owner_vk, BoardSyncStatus::Subscribed);
                    if merged_ok {
                        sync_info.update_last_synced_state(&owner_vk, &retrieved_state);
                    }
                });
                crate::components::app::document_title::update_document_title();

                if distributed_secrets {
                    crate::components::app::mark_needs_sync(owner_vk);
                } else if merged_ok && board_changed {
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
