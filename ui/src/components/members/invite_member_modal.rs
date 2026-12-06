use fora_core::sort::CompactSort;
use crate::board_data::BoardData;
use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::components::icons::Ld;
use crate::components::members::Invitation;
use crate::i18n::{t, tf};
use crate::util::ecies::unseal_bytes_with_secrets;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdCopy, LdRefreshCw, LdX};
use fora_core::board_state::member::{AuthorizedMember, Member};
use fora_core::crypto::ForaSigningKey;

/// Build a universal `https://freenet.org/open` invitation link so recipients
/// on any local Freenet port can open it directly.
fn build_invitation_url(invite_code: &str) -> String {
    crate::util::freenet_open_url(&format!("/invite/{invite_code}"))
}

#[component]
pub fn InviteMemberModal(is_active: Signal<bool>) -> Element {
    // Add a signal to track when a new invitation is generated
    let mut regenerate_trigger = use_signal(|| 0);

    let current_board_data_signal: Memo<Option<BoardData>> = use_memo(move || {
        if !*is_active.read() {
            return None;
        }
        CURRENT_BOARD
            .read()
            .owner_key
            .as_ref()
            .and_then(|key| BOARDS.read().map.get(key).cloned())
    });

    let invitation_future = use_resource(move || {
        let is_open = *is_active.read();
        let owner_key = CURRENT_BOARD.read().owner_key;
        let _trigger = *regenerate_trigger.read(); // Force re-execution on regenerate
        async move {
            if !is_open {
                return Ok::<Option<Invitation>, String>(None);
            }
            let board_data = owner_key.and_then(|key| BOARDS.peek().map.get(&key).cloned());
            if let Some(board_data) = board_data {
                let owner_vk = board_data.owner_vk;

                // Generate new hybrid PQ signing key for invitee from a 32-byte seed
                let seed: [u8; 32] = rand::random();
                let invitee_signing_key = ForaSigningKey::from_bytes(&seed);
                let invitee_verifying_key = invitee_signing_key.verifying_key();

                // Create member struct
                let inviter_id = board_data.self_sk.member_id();
                let member = Member {
                    owner_member_id: owner_vk.into(),
                    invited_by: inviter_id,
                    member_vk: invitee_verifying_key,
                    join_proof: None,
                    open_join: None,
                };

                // Serialize member to CBOR for signing
                let mut member_bytes = Vec::new();
                ciborium::ser::into_writer(&member, &mut member_bytes)
                    .map_err(|e| tf("Failed to serialize member: {error}", &[("error", &e.to_string())]))?;

                // Sign using delegate with fallback to local signing
                let signature = crate::signing::sign_member_with_fallback(
                    board_data.board_key(),
                    member_bytes,
                    &board_data.self_sk,
                )
                .await;

                // Create authorized member with pre-computed signature
                let authorized_member = AuthorizedMember::with_signature(member, signature);

                // Publish the invitee's AuthorizedMember immediately so the
                // compact QR invite link only needs to carry the 32-byte board
                // ID and 32-byte seed (no kilobyte PQ key/signature in URL).
                let extra_ancestors =
                    crate::components::app::member_contract::records_for_parent_board(
                        owner_vk,
                        &board_data.board_state,
                        inviter_id,
                    );
                BOARDS.with_mut(|boards| {
                    if let Some(board) = boards.map.get_mut(&owner_vk) {
                        for ancestor in extra_ancestors {
                            if !board
                                .board_state
                                .members
                                .members
                                .iter()
                                .any(|m| m.member.id() == ancestor.member.id())
                            {
                                board.board_state.members.members.push(ancestor);
                            }
                        }
                        if !board
                            .board_state
                            .members
                            .members
                            .iter()
                            .any(|m| m.member.id() == authorized_member.member.id())
                        {
                            board
                                .board_state
                                .members
                                .members
                                .push(authorized_member.clone());
                        }
                        board
                            .board_state
                            .members
                            .members
                            .compact_sort_by_key(|m| m.member.id());
                    }
                });
                crate::components::app::mark_needs_sync(owner_vk);

                let shard_entry = BOARDS.peek().map.get(&owner_vk).map(|board| {
                    crate::components::app::member_contract::build_member_shard_entry(
                        board,
                        authorized_member.clone(),
                    )
                });
                if let Some(entry) = shard_entry {
                    crate::util::safe_spawn_local(async move {
                        if let Err(err) =
                            crate::components::app::member_contract::record_member(owner_vk, entry)
                                .await
                        {
                            dioxus::logger::tracing::warn!(
                                "Failed to publish personal invite member shard entry: {err}"
                            );
                        }
                    });
                }

                let sealed_name = &board_data.board_state.configuration.configuration.display.name;
                let board_name = match unseal_bytes_with_secrets(sealed_name, &board_data.secrets) {
                    Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                    Err(_) => sealed_name.to_string_lossy(),
                };

                // Build compact QR-friendly invitation (invitee record is already published on Freenet)
                let invitation = Invitation {
                    board: owner_vk,
                    invitee_signing_key,
                    board_name: (!board_name.trim().is_empty()).then_some(board_name),
                    invitee: None,
                };

                Ok::<Option<Invitation>, String>(Some(invitation))
            } else {
                Err(t("No forum selected"))
            }
        }
    });

    if !*is_active.read() {
        return rsx! {};
    }

    rsx! {
        // Backdrop + Modal wrapper (clicking outside the card closes the modal)
        div {
            class: "fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    is_active.set(false);
                }
            },
            onclick: move |_| is_active.set(false),
            div {
                class: "bg-panel border border-border rounded-xl shadow-xl max-w-lg w-full max-h-[90vh] overflow-y-auto",
                onclick: move |e| e.stop_propagation(),

                // Header
                div { class: "px-6 py-4 border-b border-border flex items-center justify-between",
                    h2 { class: "text-lg font-semibold text-text", {t("Personal Invite")} }
                    button {
                        r#type: "button",
                        title: t("Close"),
                        aria_label: t("Close"),
                        class: "p-1 text-text-muted hover:text-text transition-colors",
                        onclick: move |_| is_active.set(false),
                        Ld { icon: LdX, size: 16 }
                    }
                }

                // Body
                div { class: "px-6 py-4",
                    match &*invitation_future.read_unchecked() {
                        Some(Ok(Some(invitation))) => {
                            let board_name = current_board_data_signal()
                                .map(|r| {
                                    let sealed_name = &r.board_state.configuration.configuration.display.name;
                                    match unseal_bytes_with_secrets(sealed_name, &r.secrets) {
                                        Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                                        Err(_) => sealed_name.to_string_lossy(),
                                    }
                                })
                                .unwrap_or_else(|| t("this chat forum"));

                            let invite_code = invitation.to_encoded_string();
                            let invite_url = build_invitation_url(&invite_code);

                            let default_msg = tf(
                                "You've been invited to join the chat board \"{board}\"!\n\nTo join:\n1. Install Freenet from https://freenet.org\n2. Open this link:\n{url}\n\nIMPORTANT: This invitation is for you only — do not share it with anyone else. It contains a unique identity key. If someone else uses this link, you will both share the same identity and neither will work correctly.",
                                &[("board", &board_name), ("url", &invite_url)],
                            );

                            rsx! {
                                // Warning
                                div { class: "mb-4 p-3 bg-warning-bg border-l-4 border-yellow-500 rounded-r-lg",
                                    p { class: "text-sm text-text",
                                        span { class: "font-medium", {t("Share privately with one person only. ")} }
                                        {t("Each invitation creates a unique identity. If multiple people use the same link, they will share one identity and cause conflicts. Generate a new invitation for each person.")}
                                    }
                                }

                                InvitationContent {
                                    invitation_text: default_msg,
                                    invitation_url: invite_url.clone(),
                                    is_active: is_active,
                                    regenerate_trigger: regenerate_trigger
                                }
                            }
                        }
                        Some(Err(err)) => {
                            rsx! {
                                div { class: "text-center py-8",
                                    p { class: "text-red-500 mb-4", "{err}" }
                                    button {
                                        r#type: "button",
                                        class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors",
                                        onclick: move |_| {
                                            let n = *regenerate_trigger.peek();
                                            regenerate_trigger.set(n + 1);
                                        },
                                        {t("Try Again")}
                                    }
                                }
                            }
                        },
                        None | Some(Ok(None)) => {
                            rsx! {
                                div { class: "text-center py-8",
                                    div { class: "w-8 h-8 border-2 border-accent border-t-transparent rounded-full animate-spin mx-auto mb-4" }
                                    p { class: "text-text-muted", {t("Generating invitation...")} }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
#[component]
fn InvitationContent(
    invitation_text: String,
    invitation_url: String,
    is_active: Signal<bool>,
    regenerate_trigger: Signal<i32>,
) -> Element {
    let mut copied_msg = use_signal(|| false);
    let mut copied_link = use_signal(|| false);

    // Clone the texts for use in the closures
    let invitation_text_for_clipboard = invitation_text.clone();
    let invitation_url_for_clipboard = invitation_url.clone();

    let copy_message_to_clipboard = move |_| {
        crate::util::copy_to_clipboard(&invitation_text_for_clipboard);
        copied_msg.set(true);
        copied_link.set(false);
    };

    let copy_link_to_clipboard = {
        move |_| {
            crate::util::copy_to_clipboard(&invitation_url_for_clipboard);
            copied_link.set(true);
            copied_msg.set(false);
        }
    };

    rsx! {
        // Link section
        div { class: "mb-4",
            label { class: "block text-sm font-medium text-text mb-1", {t("Invitation link:")} }
            div { class: "flex gap-2",
                input {
                    class: "flex-1 px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text font-mono truncate",
                    r#type: "text",
                    value: invitation_url,
                    readonly: true
                }
                button {
                    class: "px-3 py-2 bg-accent hover:bg-accent-hover text-white text-sm rounded-lg transition-colors flex items-center gap-2",
                    onclick: copy_link_to_clipboard,
                    Ld { icon: LdCopy, size: 14 }
                    span { {if *copied_link.read() { t("Copied!") } else { t("Copy Link") }} }
                }
            }
        }

        // Full message section
        div { class: "mb-4",
            label { class: "block text-sm font-medium text-text mb-1", {t("Full invitation message:")} }
            div {
                class: "p-3 bg-surface rounded-lg text-xs text-text font-mono whitespace-pre-wrap max-h-40 overflow-y-auto",
                "{invitation_text}"
            }
        }

        // Action buttons
        div { class: "flex flex-wrap gap-2",
            button {
                class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors flex items-center gap-2",
                onclick: copy_message_to_clipboard,
                Ld { icon: LdCopy, size: 14 }
                span { {if *copied_msg.read() { t("Copied!") } else { t("Copy Message") }} }
            }
            button {
                class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors flex items-center gap-2",
                onclick: move |_| {
                    copied_msg.set(false);
                    copied_link.set(false);
                    let current_value = *regenerate_trigger.read();
                    regenerate_trigger.set(current_value + 1);
                },
                Ld { icon: LdRefreshCw, size: 14, class: "text-accent" }
                span { {t("New Invitation")} }
            }
            button {
                class: "px-4 py-2 text-text-muted hover:text-text text-sm rounded-lg transition-colors",
                onclick: move |_| is_active.set(false),
                {t("Close")}
            }
        }
    }
}
