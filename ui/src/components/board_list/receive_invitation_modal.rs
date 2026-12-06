use crate::board_data::Boards;
use crate::components::app::freenet_api::freenet_synchronizer::SynchronizerMessage;
use crate::components::app::{mark_needs_sync, Route, BOARDS, PENDING_INVITES, SYNCHRONIZER};
use crate::components::members::Invitation;
use crate::i18n::{t, tf};
use crate::invites::{PendingBoardJoin, PendingBoardStatus};
use dioxus::logger::tracing::{error, info};
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::crypto::KeySetId;

/// Main component for the invitation modal
#[component]
pub fn ReceiveInvitationModal(invitation: Invitation) -> Element {
    // No event listener needed — PENDING_INVITES is a GlobalSignal.
    // When get_response.rs sets status to Subscribed, this component
    // re-renders via render_invitation_content reading PENDING_INVITES.
    let nav = navigator();
    let board_key = invitation.board;

    // Check if invitation is already subscribed and navigate away inside an effect
    let pending_status = PENDING_INVITES
        .read()
        .map
        .get(&board_key)
        .map(|join| join.status.clone());
    let is_subscribed = matches!(pending_status, Some(PendingBoardStatus::Subscribed));

    use_effect(move || {
        let subscribed = PENDING_INVITES
            .read()
            .map
            .get(&board_key)
            .is_some_and(|join| matches!(join.status, PendingBoardStatus::Subscribed));
        if subscribed {
            PENDING_INVITES.with_mut(|pending| {
                pending.map.remove(&board_key);
            });
            crate::components::app::select_board(Some(board_key));
            info!(
                "Invitation accepted, navigating to forum {:?}",
                MemberId::from(board_key)
            );
            let board_id = bs58::encode(board_key.as_bytes()).into_string();
            nav.push(Route::Posts { board_id });
        }
    });

    if is_subscribed {
        return rsx! {};
    }

    rsx! {
        // Modal backdrop - no click dismiss to prevent accidental invitation loss
        div {
            class: "fixed inset-0 z-50 flex items-center justify-center",
            role: "dialog",
            aria_modal: "true",
            // Overlay (non-dismissable)
            div {
                class: "absolute inset-0 bg-black/50",
            }
            // Modal content
            div {
                class: "relative z-10 w-full max-w-md mx-4 bg-panel rounded-xl shadow-xl border border-border",
                div {
                    class: "p-6",
                    h1 { class: "text-xl font-semibold text-text mb-4", {t("Invitation Received")} }
                    {render_invitation_content(invitation.clone())}
                }
            }
        }
    }
}

/// Renders the content of the invitation modal based on the invitation data
fn render_invitation_content(inv: Invitation) -> Element {
    // Clone the status to release the read guard before any branch can mutate
    let status = {
        let pending_invites = PENDING_INVITES.read();
        pending_invites
            .map
            .get(&inv.board)
            .map(|join| join.status.clone())
    };

    match status {
        Some(PendingBoardStatus::PendingSubscription) => render_pending_subscription_state(),
        Some(PendingBoardStatus::Subscribing) => render_subscribing_state(),
        Some(PendingBoardStatus::Error(e)) => render_error_state(&e, inv.board),
        Some(PendingBoardStatus::Subscribed) => rsx! {},
        None => render_invitation_options(inv),
    }
}

/// Renders the state when waiting to subscribe to board data
fn render_pending_subscription_state() -> Element {
    rsx! {
        div {
            class: "text-center py-4",
            p { class: "mb-4 text-text", {t("Preparing to subscribe to forum...")} }
            div { class: "w-full h-2 bg-surface rounded-full overflow-hidden",
                div { class: "h-full bg-accent animate-pulse w-1/2" }
            }
        }
    }
}

/// Renders the loading state when subscribing to board data
fn render_subscribing_state() -> Element {
    rsx! {
        div {
            class: "text-center py-4",
            p { class: "mb-4 text-text", {t("Subscribing to forum...")} }
            div { class: "w-full h-2 bg-surface rounded-full overflow-hidden",
                div { class: "h-full bg-blue-500 animate-pulse w-2/3" }
            }
        }
    }
}

/// Renders the error state when board retrieval fails
fn render_error_state(error: &str, board_key: KeySetId) -> Element {
    rsx! {
        div {
            class: "bg-red-500/10 border border-red-500/20 rounded-lg p-4",
            p { class: "mb-4 text-red-400", {tf("Failed to retrieve forum: {error}", &[("error", error)])} }
            div {
                class: "flex gap-3",
                button {
                    class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white font-medium rounded-lg transition-colors",
                    onmounted: move |cx| {
                        let element = cx.data();
                        wasm_bindgen_futures::spawn_local(async move {
                            let _ = element.set_focus(true).await;
                        });
                    },
                    onclick: move |_| {
                        // Reset to PendingSubscription so the synchronizer retries
                        PENDING_INVITES.with_mut(|pending| {
                            if let Some(join) = pending.map.get_mut(&board_key) {
                                join.status = PendingBoardStatus::PendingSubscription;
                                join.subscribing_since = None;
                                join.retry_count = 0;
                            }
                        });
                        let _ = SYNCHRONIZER
                            .peek()
                            .get_message_sender()
                            .unbounded_send(SynchronizerMessage::ProcessBoards);
                    },
                    {t("Retry")}
                }
                button {
                    class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors",
                    onclick: move |_| {
                        PENDING_INVITES.write().map.remove(&board_key);
                        navigator().push(Route::Home);
                    },
                    {t("Dismiss")}
                }
            }
        }
    }
}

/// Renders the invitation options based on the user's membership status
fn render_invitation_options(inv: Invitation) -> Element {
    let (current_key_is_member, invited_member_exists) =
        check_membership_status(&inv, &BOARDS.read());

    if current_key_is_member {
        render_already_member()
    } else if invited_member_exists {
        render_restore_access_option(inv)
    } else {
        render_new_invitation(inv)
    }
}

/// Checks the membership status of the user in the board
fn check_membership_status(inv: &Invitation, current_boards: &Boards) -> (bool, bool) {
    if let Some(board_data) = current_boards.map.get(&inv.board) {
        let local_key_id = board_data.self_sk.member_id();
        let current_key_is_member = board_data.is_active_owner()
            || board_data.self_sk.key_set_id() == board_data.owner_vk
            || board_data
                .board_state
                .members
                .members
                .iter()
                .any(|m| m.member.id() == local_key_id);
        let invited_member_exists = inv.invitee.as_ref().is_some_and(|invitee| {
            let invitee_id = invitee.member.id();
            board_data
                .board_state
                .members
                .members
                .iter()
                .any(|m| m.member.id() == invitee_id)
        });
        (current_key_is_member, invited_member_exists)
    } else {
        (false, false)
    }
}

/// Renders the UI when the user is already a member of the board
fn render_already_member() -> Element {
    rsx! {
        p { class: "text-text mb-4", {t("You are already a member of this forum with your current key.")} }
        button {
            class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white font-medium rounded-lg transition-colors",
            onmounted: move |cx| {
                let element = cx.data();
                crate::util::safe_spawn_local(async move {
                    let _ = element.set_focus(true).await;
                });
            },
            onclick: move |_| {
                navigator().push(Route::Home);
            },
            {t("Close")}
        }
    }
}

/// Renders the UI for restoring access to an existing member
fn render_restore_access_option(inv: Invitation) -> Element {
    let board = inv.board;
    let member_id = inv
        .invitee
        .as_ref()
        .map(|invitee| invitee.member.id())
        .unwrap_or_else(|| inv.invitee_signing_key.member_id());
    let invitee = inv.invitee.clone();
    let restore_sk = inv.invitee_signing_key.clone();

    rsx! {
        p { class: "text-text mb-2", {t("This invitation is for a member that already exists in the forum.")} }
        p { class: "text-text-muted mb-4", {t("If you lost access to your previous key, you can use this invitation to restore access with your current key.")} }
        div {
            class: "flex gap-3",
            button {
                class: "px-4 py-2 bg-yellow-500 hover:bg-yellow-600 text-white font-medium rounded-lg transition-colors",
                onmounted: move |cx| {
                    let element = cx.data();
                    crate::util::safe_spawn_local(async move {
                        let _ = element.set_focus(true).await;
                    });
                },
                onclick: {
                    let invitee = invitee.clone();
                    let restore_sk = restore_sk.clone();
                    move |_| {
                        if let Some(invitee) = invitee.clone() {
                            // Use with_mut for atomic update: restore both the
                            // signed member entry and the local signing key.
                            BOARDS.with_mut(|boards| {
                                if let Some(board_data) = boards.map.get_mut(&board) {
                                    board_data.self_sk = restore_sk.clone();
                                    if let Some(member) = board_data
                                        .board_state
                                        .members
                                        .members
                                        .iter_mut()
                                        .find(|m| m.member.id() == member_id)
                                    {
                                        *member = invitee;
                                    }
                                }
                            });
                            crate::util::safe_spawn_local(async {
                                let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
                            });
                            // Mark board as needing sync after restoring member access (deferred)
                            mark_needs_sync(board);
                        }
                        let board_id = bs58::encode(board.as_bytes()).into_string();
                        navigator().push(Route::Posts { board_id });
                    }
                },
                {t("Restore Access")}
            }
            button {
                class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors",
                onclick: move |_| {
                    navigator().push(Route::Home);
                },
                {t("Cancel")}
            }
        }
    }
}

/// Renders the UI for a new invitation as a proper component so its `use_signal`
/// hook is never called conditionally inside a parent render.
fn render_new_invitation(inv: Invitation) -> Element {
    rsx! { NewInvitationView { inv } }
}

#[component]
fn NewInvitationView(inv: Invitation) -> Element {
    let inv_for_accept = inv.clone();
    let inv_for_enter = inv.clone();

    // Generate a default nickname from the invitee's derived MemberId
    let member_id = inv.invitee_signing_key.member_id();
    let encoded = bs58::encode(member_id.as_bytes()).into_string();
    let shortened = encoded.chars().take(6).collect::<String>();
    let default_nickname = format!("User-{}", shortened);

    // Create a signal for the nickname
    let mut nickname = use_signal(|| default_nickname);

    rsx! {
        p { class: "text-text mb-2", {t("You have been invited to join a new forum.")} }
        if let Some(name) = inv.board_name.as_deref().filter(|s| !s.trim().is_empty()) {
            p { class: "text-base font-medium text-text mb-2 break-words", "{name}" }
        }
        p { class: "text-text-muted mb-4", {t("Choose a nickname to use in this forum:")} }

        div { class: "mb-4",
            input {
                class: "w-full px-3 py-2 bg-surface border border-border rounded-lg text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent",
                r#type: "text",
                value: "{nickname}",
                onmounted: move |cx| {
                    let element = cx.data();
                    wasm_bindgen_futures::spawn_local(async move {
                        let _ = element.set_focus(true).await;
                    });
                },
                oninput: move |evt| nickname.set(evt.value().clone()),
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Enter && !nickname.read().trim().is_empty() {
                        evt.prevent_default();
                        accept_invitation(inv_for_enter.clone(), nickname.read().clone());
                    }
                },
                placeholder: t("Your preferred nickname")
            }
        }

        p { class: "text-text mb-4", {t("Would you like to accept the invitation?")} }
        div {
            class: "flex gap-3",
            button {
                class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white font-medium rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed",
                disabled: nickname.read().trim().is_empty(),
                onclick: move |_| {
                    accept_invitation(inv_for_accept.clone(), nickname.read().clone());
                },
                {t("Accept")}
            }
            button {
                class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors",
                onclick: move |_| {
                    navigator().push(Route::Home);
                },
                {t("Decline")}
            }
        }
    }
}

/// Handles the invitation acceptance process
fn accept_invitation(inv: Invitation, nickname: String) {
    let board_owner = inv.board;
    let authorized_member = inv.invitee.clone();
    let invitee_signing_key = inv.invitee_signing_key.clone();
    let member_id = invitee_signing_key.member_id();

    // Use the user-provided nickname
    let nickname = if nickname.trim().is_empty() {
        // Fallback to generated nickname if somehow empty
        let encoded = bs58::encode(member_id.as_bytes()).into_string();
        let shortened = encoded.chars().take(6).collect::<String>();
        format!("User-{}", shortened)
    } else {
        nickname
    };

    info!(
        "Adding forum to pending invites: {:?}",
        MemberId::from(board_owner)
    );

    // Add to pending invites
    PENDING_INVITES.with_mut(|pending_invites| {
        pending_invites.map.insert(
            board_owner,
            PendingBoardJoin {
                authorized_member: authorized_member.clone(),
                invitee_signing_key: invitee_signing_key.clone(),
                preferred_nickname: nickname.clone(),
                status: PendingBoardStatus::PendingSubscription,
                subscribing_since: None,
                retry_count: 0,
                category_keys: Vec::new(),
                profile_id: None,
            },
        );
    });

    info!("Requesting board state for invitation");

    // Trigger board processing so the synchronizer subscribes to the board
    // for the pending invite we just inserted.
    let result = SYNCHRONIZER
        .peek()
        .get_message_sender()
        .unbounded_send(SynchronizerMessage::ProcessBoards)
        .map_err(|e| tf("Failed to send message: {error}", &[("error", &e.to_string())]));

    match result {
        Ok(_) => {
            info!("Successfully requested board state for invitation");
            crate::components::app::toasts::show(t("Invitation accepted. Joining the forum…"));
        }
        Err(e) => {
            // Log detailed error information
            error!("Failed to request board state for invitation: {}", e);
            error!(
                "Error details: invitation for forum with owner key: {:?}",
                MemberId::from(board_owner)
            );
            crate::components::app::toasts::show_error(tf(
                "Could not accept the invitation: {error}",
                &[("error", &e)],
            ));
        }
    }
}
