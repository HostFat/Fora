use crate::components::app::{mark_needs_sync, BOARDS, CURRENT_BOARD, MEMBER_INFO_MODAL};
use crate::i18n::{t, tf};
use crate::util::get_current_system_time;
use dioxus::logger::tracing::{error, info};
use dioxus::prelude::*;
use freenet_scaffold::ComposableState;
use fora_core::board_state::ban::{
    AuthorizedBanRevocation, AuthorizedUserBan, BanId, BanRevocationV1, UserBan,
};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use wasm_bindgen_futures::spawn_local;

/// Ban a member and, on a private board owned by us, rotate the board secret.
/// `duration_days` is None for a permanent ban, otherwise the expiry that the
/// UI shows; lifting the ban is a separate signed revocation.
pub async fn ban_member(member_to_ban: MemberId, duration_days: Option<i64>) -> Result<(), String> {
    let (current_board, board_data) = {
        let current = CURRENT_BOARD.read().owner_key.ok_or("No forum selected")?;
        let boards = BOARDS.read();
        let data = boards.map.get(&current).ok_or("Forum not found")?.clone();
        (current, data)
    };
    board_data.ensure_can_write()?;

    let self_id = MemberId::from(&board_data.self_sk.verifying_key());
    let founding_owner_id = MemberId::from(&current_board);
    let current_owner_id = board_data.current_owner_id();
    if member_to_ban == self_id || member_to_ban == current_owner_id {
        return Err("You cannot ban yourself or the current forum owner.".to_string());
    }

    // The owner signs with the owner key; an admin signs as its profile.
    let (signing_key, signer) = board_data.management_signer();
    let board_state_clone = board_data.board_state.clone();
    let banned_by = signer.unwrap_or(current_owner_id);
    let params = ChatBoardParametersV1 {
        owner: current_board,
    };

    // A signed membership proof lets the ban be verified after the target has
    // been removed from the members list. Look in both the parent board and
    // loaded member shards so shard-only members can still be banned.
    let merged_board = board_data.clone().with_merged_topics();
    let members = &merged_board.board_state.members.members;
    let shard_entry =
        crate::components::app::member_contract::find_member_entry(current_board, member_to_ban);
    let target_member = members
        .iter()
        .find(|member| member.member.id() == member_to_ban)
        .cloned()
        .or_else(|| shard_entry.as_ref().map(|entry| entry.member.clone()));
    let mut invite_chain = shard_entry
        .map(|entry| entry.invite_chain)
        .unwrap_or_default();
    if invite_chain.is_empty() {
        if let Some(target) = &target_member {
            let owner_id = MemberId::from(&current_board);
            let target_id = target.member.id();
            let mut current = target.member.invited_by;
            for _ in 0..64 {
                // A token-joined member is self-invited: stop instead of walking
                // the target back to itself and building a 64-entry chain.
                if current == owner_id || current == target_id {
                    break;
                }
                let Some(parent) = members.iter().find(|member| member.member.id() == current) else {
                    break;
                };
                invite_chain.push(parent.clone());
                current = parent.member.invited_by;
            }
        }
    }

    let banned_at = get_current_system_time();
    let expires_at = duration_days
        .map(|days| banned_at + std::time::Duration::from_secs(days.max(1) as u64 * 24 * 60 * 60));
    let banned_ghostkey_fingerprint = target_member
        .as_ref()
        .and_then(|m| m.member.open_join.as_ref())
        .and_then(|oj| oj.ghostkey_fingerprint_if_valid());
    let banned_viso_pk = target_member
        .as_ref()
        .and_then(|m| m.member.open_join.as_ref())
        .and_then(|oj| oj.viso_pk());
    let ban = UserBan {
        owner_member_id: MemberId::from(&current_board),
        banned_at,
        banned_user: member_to_ban,
        expires_at,
        target_member,
        invite_chain,
        banned_ghostkey_fingerprint,
        banned_viso_pk,
    };

    // Sign locally with hybrid PQ (`AuthorizedUserBan::new` attaches signer_key).
    let authorized_ban = AuthorizedUserBan::new(ban, banned_by, &signing_key)
        .with_optional_authority(fora_core::board_state::roles::admin_authority_proof(
            &board_state_clone,
            &banned_by,
        ));

    // A banned member must not keep moderation powers through a role. Revoke
    // every active assignment in the same delta so the ban and the demotion
    // reach the board together.
    let role_revocations: Vec<_> = board_state_clone
        .roles
        .assignments
        .iter()
        .filter(|entry| {
            entry.assignment.member_id == member_to_ban && !entry.assignment.revoked
        })
        .map(|entry| {
            // The revocation must name this signer; `new` would claim the
            // founding owner signed it and fail verification for an admin or
            // a post-handover owner.
            let assignment = fora_core::board_state::roles::RoleAssignment {
                role_id: entry.assignment.role_id,
                member_id: member_to_ban,
                generation: entry.assignment.generation + 1,
                revoked: true,
                signed_at: get_current_system_time(),
            };
            match signer {
                None if current_owner_id == founding_owner_id => {
                    fora_core::board_state::roles::AuthorizedRoleAssignment::new(
                        assignment,
                        &signing_key,
                    )
                }
                None => fora_core::board_state::roles::AuthorizedRoleAssignment::signed_by(
                    assignment,
                    current_owner_id,
                    &signing_key,
                ),
                Some(self_id) => {
                    fora_core::board_state::roles::AuthorizedRoleAssignment::signed_by(
                        assignment,
                        self_id,
                        &signing_key,
                    )
                    .with_optional_authority(
                        fora_core::board_state::roles::admin_authority_proof(
                            &board_state_clone,
                            &self_id,
                        ),
                    )
                }
            }
        })
        .collect();
    let delta = ChatBoardStateV1Delta {
        bans: Some(vec![authorized_ban]),
        roles: Some(fora_core::board_state::roles::RolesDelta {
            roles: Vec::new(),
            assignments: role_revocations,
        }),
        ..Default::default()
    };

    let mut apply_error: Option<String> = None;
    BOARDS.with_mut(|boards| {
        let Some(data) = boards.map.get_mut(&current_board) else {
            return;
        };
        if let Err(e) = data
            .board_state
            .apply_delta(&board_state_clone, &params, &Some(delta))
        {
            apply_error = Some(format!("Failed to apply ban: {:?}", e));
            return;
        }
        info!(
            "Successfully applied ban delta for member {:?}",
            member_to_ban
        );

        // On a private board, rotate the secret so the banned member cannot
        // decrypt messages sent after the ban.
        if data.is_private() && data.is_current_owner() {
            match data.rotate_secret() {
                Ok(secrets_delta) => {
                    let current_state = data.board_state.clone();
                    let rotation_delta = ChatBoardStateV1Delta {
                        secrets: Some(secrets_delta),
                        ..Default::default()
                    };
                    if let Err(e) =
                        data.board_state
                            .apply_delta(&current_state, &params, &Some(rotation_delta))
                    {
                        apply_error = Some(format!("Failed to apply secret rotation: {:?}", e));
                    } else {
                        data.generate_missing_pq_secrets();
                    }
                }
                Err(e) => error!("Failed to rotate secret after ban: {}", e),
            }
        }
    });

    if let Some(e) = apply_error {
        return Err(e);
    }

    mark_needs_sync(current_board);
    info!("Marked board for synchronization after ban");
    Ok(())
}

/// Lift a ban with a signed revocation. Only the board owner can do it.
pub fn lift_ban(ban_id: BanId, banned_user: MemberId) -> Result<(), String> {
    let current_board = CURRENT_BOARD.read().owner_key.ok_or("No forum selected")?;
    let (board_state, owner_sk) = {
        let boards = BOARDS.read();
        let data = boards
            .map
            .get(&current_board)
            .ok_or("Forum not found")?
            .clone();
        data.ensure_can_write()?;
        if !data.is_current_owner() {
            return Err("Only the forum owner can lift a ban".to_string());
        }
        (data.board_state.clone(), data.owner_key().clone())
    };
    let revocation = AuthorizedBanRevocation::new(
        BanRevocationV1 {
            ban_id,
            banned_user,
            revoked_at: get_current_system_time(),
        },
        &owner_sk,
    );
    let delta = ChatBoardStateV1Delta {
        ban_revocations: Some(vec![revocation]),
        ..Default::default()
    };
    let params = ChatBoardParametersV1 {
        owner: current_board,
    };
    let mut error: Option<String> = None;
    BOARDS.with_mut(|boards| {
        let Some(data) = boards.map.get_mut(&current_board) else {
            return;
        };
        if let Err(e) = data
            .board_state
            .apply_delta(&board_state, &params, &Some(delta))
        {
            error = Some(format!("Failed to lift ban: {e}"));
        }
    });
    if let Some(error) = error {
        return Err(error);
    }
    mark_needs_sync(current_board);
    Ok(())
}

/// Lift every ban whose expiry has passed. Only the owner signs revocations,
/// so other clients do nothing and wait for the owner.
pub fn auto_lift_expired_bans() {
    let Some(current_board) = CURRENT_BOARD.read().owner_key else {
        return;
    };
    let now = chrono::Utc::now().timestamp_millis();
    let expired: Vec<(BanId, MemberId)> = {
        let boards = BOARDS.read();
        let Some(data) = boards.map.get(&current_board) else {
            return;
        };
        if !data.is_current_owner() {
            return;
        }
        data.board_state
            .bans
            .0
            .iter()
            .filter_map(|ban| {
                let until = ban
                    .ban
                    .expires_at?
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()?;
                (until.as_millis() as i64 <= now).then(|| (ban.id(), ban.ban.banned_user))
            })
            .collect()
    };
    for (ban_id, banned_user) in expired {
        if let Err(e) = lift_ban(ban_id, banned_user) {
            error!("Failed to lift an expired ban: {}", e);
        }
    }
}

#[component]
pub fn BanButton(
    member_to_ban: MemberId,
    /// Whether to render the trigger. The member modal hides it for members
    /// that are not downstream of the viewer.
    #[props(default = true)]
    show_trigger: bool,
    nickname: String,
) -> Element {
    let mut show_confirmation = use_signal(|| false);
    let mut duration_days = use_signal(|| 0i64);

    let execute_ban = move |_| {
        show_confirmation.set(false);
        let days = *duration_days.read();
        // Close the member modal immediately for better UX
        MEMBER_INFO_MODAL.with_mut(|modal| {
            modal.member = None;
        });
        spawn_local(async move {
            match ban_member(member_to_ban, if days > 0 { Some(days) } else { None }).await {
                Ok(()) => {
                    crate::components::app::toasts::show(t("Member banned. Syncing with the network…"));
                }
                Err(e) => {
                    error!("Failed to ban member: {}", e);
                    crate::components::app::toasts::show_error(tf(
                        "Could not ban member: {error}",
                        &[("error", &e)],
                    ));
                }
            }
        });
    };

    if show_trigger {
        rsx! {
            div { class: "mt-4",
                button {
                    r#type: "button",
                    class: "px-4 py-2 bg-red-500 hover:bg-red-600 text-white font-medium rounded-lg transition-colors",
                    onclick: move |_| show_confirmation.set(true),
                    {t("Ban User")}
                }

                if *show_confirmation.read() {
                    // Confirmation modal
                    div {
                        class: "fixed inset-0 z-50 flex items-center justify-center",
                        role: "dialog",
                        aria_modal: "true",
                        tabindex: "-1",
                        onmounted: move |evt| {
                            spawn(async move {
                                let _ = evt.set_focus(true).await;
                            });
                        },
                        onkeydown: move |evt: KeyboardEvent| {
                            if evt.key() == Key::Escape {
                                evt.prevent_default();
                                evt.stop_propagation();
                                show_confirmation.set(false);
                            }
                        },
                        // Overlay
                        div {
                            class: "absolute inset-0 bg-black/50",
                            onclick: move |_| show_confirmation.set(false)
                        }
                        // Modal content
                        div {
                            class: "relative z-10 w-full max-w-md mx-4 bg-panel rounded-xl shadow-xl border border-border",
                            // Header
                            div {
                                class: "px-6 py-4 border-b border-border flex items-center justify-between",
                                h2 { class: "text-lg font-semibold text-text", {t("Confirm Ban")} }
                                button {
                                    r#type: "button",
                                    title: t("Close"),
                                    aria_label: t("Close"),
                                    class: "p-1 text-text-muted hover:text-text transition-colors",
                                    onclick: move |_| show_confirmation.set(false),
                                    crate::components::icons::Ld {
                                        icon: dioxus_free_icons::icons::ld_icons::LdX,
                                        size: 16,
                                    }
                                }
                            }

                            // Body
                            div {
                                class: "px-6 py-4",
                                p { class: "text-text",
                                    {t("Are you sure you want to ban ")}
                                    span { class: "font-semibold", "{nickname}" }
                                    " ("
                                    {t("ID")}
                                    ": "
                                    code { class: "text-sm bg-surface px-1 rounded", "{member_to_ban}" }
                                    ")? "
                                    {t("The member is removed from the forum. You can lift the ban later from Manage → Moderation → Banned.")}
                                }
                                div { class: "flex flex-wrap items-center gap-2 mt-3 text-sm",
                                    span { class: "text-text-muted", {t("Duration")} }
                                    for (label, days) in [
                                        (t("Permanent"), 0i64),
                                        (t("1 day"), 1),
                                        (t("7 days"), 7),
                                        (t("30 days"), 30),
                                    ] {
                                        button {
                                            key: "{days}",
                                            r#type: "button",
                                            class: if *duration_days.read() == days {
                                                "px-2 py-1 rounded bg-accent text-white"
                                            } else {
                                                "px-2 py-1 rounded bg-surface text-text-muted hover:text-text"
                                            },
                                            onclick: move |_| duration_days.set(days),
                                            "{label}"
                                        }
                                    }
                                }
                                p { class: "text-xs text-text-muted mt-2",
                                    {t("A timed ban still needs a lift: the contract cannot read a clock, so an expired ban is shown as expired in Manage → Moderation → Banned until a moderator lifts it.")}
                                }
                            }

                            // Footer
                            div {
                                class: "px-6 py-4 border-t border-border flex justify-end gap-3",
                                button {
                                    class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text rounded-lg transition-colors",
                                    onclick: move |_| show_confirmation.set(false),
                                    {t("Cancel")}
                                }
                                button {
                                    class: "px-4 py-2 bg-red-500 hover:bg-red-600 text-white font-medium rounded-lg transition-colors",
                                    onclick: execute_ban,
                                    {t("Yes, Ban User")}
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        rsx! { "" }
    }
}
