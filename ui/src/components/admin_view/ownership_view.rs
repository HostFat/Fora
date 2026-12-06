use dioxus::prelude::*;
use fora_core::board_state::admin::{
    Admin, AdminRevocation, AdminsDelta, AuthorizedAdmin, AuthorizedAdminRevocation,
};
use fora_core::board_state::configuration::AuthorizedConfigurationV1;
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId, MembersDelta};
use fora_core::board_state::ownership::{
    required_succession_quorum, AuthorizedKeyDeactivation, AuthorizedOwnerTransfer,
    AuthorizedSuccessionVoteV1, KeyDeactivationV1, OutgoingOwnerAction, OwnerTransferV1,
    OwnershipDelta, SuccessionVoteV1,
};
use fora_core::board_state::rate_limit::system_time_ms;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::util::sign_struct;
use crate::i18n::{t, tf};
use crate::util::get_current_system_time;
use crate::util::message_actions::{apply_state_delta, ActionContext};
use std::time::Duration;

/// Yield one browser turn so disabled/busy UI state paints before
/// synchronous SLH-DSA-SHA2-128s governance signing (~150-300 ms in WASM).
async fn yield_before_governance_sign() {
    #[cfg(target_arch = "wasm32")]
    {
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            if let Some(win) = web_sys::window() {
                let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, 0);
            } else {
                let _ = resolve.call0(&wasm_bindgen::JsValue::NULL);
            }
        });
        let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    }
}

/// Look up a member's verifying key from the parent board state, falling back
/// to the sharded member directory when the member is not materialized on the
/// parent board yet.
fn resolve_member_verifying_key(
    ctx: &ActionContext,
    target: MemberId,
) -> Option<fora_core::crypto::VerifyingKeySet> {
    ctx.board_state
        .members
        .members
        .iter()
        .find(|member| member.member.id() == target)
        .map(|member| member.member.member_vk.clone())
        .or_else(|| {
            crate::components::app::member_contract::find_member_entry(ctx.current_board, target)
                .map(|entry| entry.member.member.member_vk)
        })
}

/// Hand the board to `target`: promote it when needed, then send the transfer,
/// the outgoing owner's new membership and its admin change.
///
/// The work runs in one spawned task. Applying a state delta subscribes the
/// open views, so it must not run inside the click handler itself.
#[allow(clippy::too_many_arguments)]
fn start_transfer(
    target: MemberId,
    owner_id: MemberId,
    parameters: ChatBoardParametersV1,
    outgoing: OutgoingOwnerAction,
    confirmed: bool,
    mut error: Signal<Option<String>>,
    mut confirmed_signal: Signal<bool>,
    mut busy: Signal<bool>,
    mut revision: Signal<u32>,
) {
    if *busy.peek() {
        return;
    }
    if !confirmed {
        error.set(Some(t("Tick the confirmation to hand the forum over")));
        return;
    }

    busy.set(true);
    error.set(None);
    // Detached so navigating away never cancels a transfer or its delegate save mid-flight;
    // component-local signal writes use `try_write()` so unmounting never panics.
    crate::util::safe_spawn_local(async move {
        // Read the board again: the view may hold a state from before the
        // target's membership arrived, and the contract verifies the transfer
        // against the state it is given.
        let Some(ctx) = ActionContext::from_current_board() else {
            if let Ok(mut err) = error.try_write() {
                *err = Some(t("The forum context is not available"));
            }
            if let Ok(mut b) = busy.try_write() {
                *b = false;
            }
            return;
        };
        let shard_records = crate::components::app::member_contract::records_for_parent_board(
            ctx.current_board,
            &ctx.board_state,
            target,
        );
        let Some(target_key) = resolve_member_verifying_key(&ctx, target) else {
            if let Ok(mut err) = error.try_write() {
                *err = Some(t("The chosen member is not on this forum"));
            }
            if let Ok(mut b) = busy.try_write() {
                *b = false;
            }
            return;
        };
        let now = get_current_system_time();
        // Records are signed just before the transfer so they resolve the
        // outgoing owner as their authority.
        let signed_at = now;
        let transferred_at = now + Duration::from_millis(2);

        // Only admins can receive the board: promote a plain member first.
        let target_is_admin = ctx
            .board_state
            .admin
            .admins
            .iter()
            .any(|admin| admin.admin.id() == target);
        if !target_is_admin || !shard_records.is_empty() {
            let admin_delta = if target_is_admin {
                None
            } else {
                let admin = Admin {
                    member_id: target,
                    generation: ctx.board_state.admin.next_generation(&target),
                    signed_at,
                    appointed_at: None,
                    can_edit_news: false,
                };
                Some(AdminsDelta::new(vec![AuthorizedAdmin::new(
                    admin,
                    &ctx.owner_sk,
                )]))
            };
            let delta = ChatBoardStateV1Delta {
                admin: admin_delta,
                members: if shard_records.is_empty() {
                    None
                } else {
                    Some(MembersDelta::new(shard_records))
                },
                ..Default::default()
            };
            if let Err(e) = apply_state_delta(&ctx, delta) {
                if let Ok(mut err) = error.try_write() {
                    *err = Some(tf(
                        "Could not promote the target to admin: {error}",
                        &[("error", &e.to_string())],
                    ));
                }
                if let Ok(mut b) = busy.try_write() {
                    *b = false;
                }
                return;
            }
        }
        let Some(ctx) = ActionContext::from_current_board() else {
            if let Ok(mut err) = error.try_write() {
                *err = Some(t("The forum context is gone after the promotion"));
            }
            if let Ok(mut b) = busy.try_write() {
                *b = false;
            }
            return;
        };

        let generation = ctx.board_state.ownership.transfers.len() as u64 + 1;

        let owner_key = ctx.owner_sk.verifying_key();
        let profile_key = ctx.self_sk.verifying_key();
        let split_profile = profile_key != owner_key;
        let profile_id = MemberId::from(&profile_key);
        // The identity that stays visible on the board after the handover.
        let outgoing_id = if split_profile { profile_id } else { owner_id };
        // A handover to this client's own profile makes that profile the owner;
        // it must not be deactivated in the same bundle.
        let deactivate_profile = split_profile && target != profile_id;

        // Yield one frame so the busy button state paints before SLH-DSA signing.
        yield_before_governance_sign().await;

        let mut delta = ChatBoardStateV1Delta::default();
        let mut deactivations = Vec::new();
        if outgoing == OutgoingOwnerAction::Deactivate {
            deactivations.push(AuthorizedKeyDeactivation::new(
                KeyDeactivationV1 {
                    member: owner_id,
                    key: owner_key.clone(),
                    generation: 1,
                    deactivated_at: signed_at,
                },
                &ctx.owner_sk,
            ));
            // The owner key never posts on a split board: retire the visible
            // profile too. The contract wants each key to sign its own record.
            if deactivate_profile {
                deactivations.push(AuthorizedKeyDeactivation::new(
                    KeyDeactivationV1 {
                        member: profile_id,
                        key: profile_key.clone(),
                        generation: 1,
                        deactivated_at: signed_at,
                    },
                    &ctx.self_sk,
                ));
            }
        }
        delta.ownership = Some(OwnershipDelta {
            transfers: vec![AuthorizedOwnerTransfer::new(
                OwnerTransferV1 {
                    from: owner_id,
                    to: target,
                    to_key: target_key,
                    generation,
                    transferred_at,
                    outgoing,
                },
                &ctx.owner_sk,
            )],
            deactivations,
            ..Default::default()
        });

        // The outgoing identity rejoins as a member (and optionally an admin).
        // On a split board that identity is the profile, which is usually
        // already a member; the owner key never posts. A later handover finds
        // it already on the list: publishing a self-invitation again is
        // rejected as such.
        let membership_key = if split_profile {
            profile_key.clone()
        } else {
            owner_key.clone()
        };
        let membership_id = MemberId::from(&membership_key);
        let already_member = ctx
            .board_state
            .members
            .members
            .iter()
            .any(|member| member.member.id() == membership_id);
        let deactivating = outgoing == OutgoingOwnerAction::Deactivate;
        if !(already_member || split_profile && deactivating) {
            delta.members = Some(MembersDelta::new(vec![AuthorizedMember::new(
                Member {
                    owner_member_id: parameters.owner_id(),
                    invited_by: owner_id,
                    member_vk: membership_key,
                    join_proof: None,
                    open_join: None,
                },
                &ctx.owner_sk,
            )]));
        }
        let next_admin_generation =
            ctx.board_state.admin.next_generation(&outgoing_id);
        let outgoing_is_admin = ctx
            .board_state
            .admin
            .admins
            .iter()
            .any(|admin| admin.admin.id() == outgoing_id);
        if outgoing == OutgoingOwnerAction::KeepAdmin {
            // Adding a newer record would move its signed time past an earlier
            // transfer that names this owner as the target, which makes that
            // transfer invalid. Keep the record that is already there.
            if !outgoing_is_admin {
                delta.admin = Some(AdminsDelta::new(vec![AuthorizedAdmin::new(
                    Admin {
                        member_id: outgoing_id,
                        generation: next_admin_generation,
                        signed_at,
                        appointed_at: None,
                        can_edit_news: false,
                    },
                    &ctx.owner_sk,
                )]));
            }
        } else if outgoing_is_admin && outgoing_id != target {
            // Revoking the target's admin record in the same bundle would make
            // the transfer invalid: the successor must still be an admin at
            // the transfer time. A handover to the outgoing identity itself
            // needs no revocation.
            let appointed_at = ctx
                .board_state
                .admin
                .admins
                .iter()
                .find(|admin| admin.admin.id() == outgoing_id)
                .map(|admin| admin.admin.effective_appointed_at());
            let revocation = AdminRevocation {
                member_id: outgoing_id,
                generation: next_admin_generation,
                signed_at,
                appointed_at,
            };
            let authorized = AuthorizedAdminRevocation::with_signature(
                revocation,
                sign_struct(revocation, &ctx.owner_sk),
            );
            delta.admin = Some(AdminsDelta::revocation(vec![authorized]));
        }

        match apply_state_delta(&ctx, delta) {
            Ok(()) => {
                if let Ok(mut err) = error.try_write() {
                    *err = None;
                }
                if let Ok(mut c) = confirmed_signal.try_write() {
                    *c = false;
                }
                if let Ok(mut r) = revision.try_write() {
                    *r = r.wrapping_add(1);
                }
                crate::components::app::toasts::show(
                    t("Ownership transferred. Syncing with the network…"),
                );
                // A handover to the outgoing identity makes that identity the
                // owner; its admin record is now redundant. The contract drops
                // it during cleanup, but write the revocation too for states
                // that have not been normalized yet.
                if outgoing == OutgoingOwnerAction::KeepAdmin
                    && outgoing_id == target
                    && outgoing_is_admin
                {
                    if let Some(fresh) = ActionContext::from_current_board() {
                        if let Some(existing_admin) = fresh
                            .board_state
                            .admin
                            .admins
                            .iter()
                            .find(|admin| admin.admin.id() == outgoing_id)
                        {
                            let revocation = AuthorizedAdminRevocation::new_at_with_appointment(
                                outgoing_id,
                                fresh.board_state.admin.next_generation(&outgoing_id),
                                get_current_system_time()
                                    + std::time::Duration::from_millis(2),
                                Some(existing_admin.admin.signed_at),
                                &fresh.owner_sk,
                            );
                            let _ = apply_state_delta(
                                &fresh,
                                ChatBoardStateV1Delta {
                                    admin: Some(AdminsDelta::revocation(vec![revocation])),
                                    ..Default::default()
                                },
                            );
                        }
                    }
                }
                // A transfer is not something to lose on a quick reload: write
                // it now instead of waiting for the periodic save.
                if let Err(error) =
                    crate::components::app::chat_delegate::save_boards_and_wait().await
                {
                    dioxus::logger::tracing::warn!(
                        "Could not save the ownership transfer: {error}"
                    );
                }
            }
            Err(e) => {
                let msg = tf("Transfer failed: {error}", &[("error", &e.to_string())]);
                crate::components::app::toasts::show_error(msg.clone());
                if let Ok(mut err) = error.try_write() {
                    *err = Some(msg);
                }
            }
        }
        if let Ok(mut b) = busy.try_write() {
            *b = false;
        }
    });
}

/// Save the owner-configured emergency succession timelock (grace period in seconds).
fn save_succession_timelock(
    timelock_secs: u64,
    mut error: Signal<Option<String>>,
    mut busy: Signal<bool>,
    mut revision: Signal<u32>,
) {
    if *busy.peek() {
        return;
    }
    busy.set(true);
    error.set(None);
    let Some(ctx) = ActionContext::from_current_board() else {
        error.set(Some(t("The forum context is not available")));
        busy.set(false);
        return;
    };
    let mut next_cfg = ctx.board_state.configuration.configuration.clone();
    next_cfg.configuration_version += 1;
    next_cfg.succession_timelock_secs = timelock_secs;
    next_cfg.updated_at = get_current_system_time();
    let delta = ChatBoardStateV1Delta {
        configuration: Some(AuthorizedConfigurationV1::new(next_cfg, &ctx.owner_sk)),
        ..Default::default()
    };
    match apply_state_delta(&ctx, delta) {
        Ok(()) => {
            error.set(None);
            let next_rev = revision.peek().wrapping_add(1);
            revision.set(next_rev);
            crate::components::app::toasts::show(t("Succession grace period updated."));
        }
        Err(e) => {
            let msg = tf(
                "Could not update succession grace period: {error}",
                &[("error", &e.to_string())],
            );
            crate::components::app::toasts::show_error(msg.clone());
            error.set(Some(msg));
        }
    }
    busy.set(false);
}

fn format_timelock(secs: u64) -> String {
    if secs == 0 {
        t("None (immediate once quorum is reached)")
    } else if secs.is_multiple_of(86_400) {
        let days = secs / 86_400;
        if days == 1 {
            t("1 day")
        } else {
            tf("{days} days", &[("days", &days.to_string())])
        }
    } else if secs.is_multiple_of(3_600) {
        let hours = secs / 3_600;
        if hours == 1 {
            t("1 hour")
        } else {
            tf("{hours} hours", &[("hours", &hours.to_string())])
        }
    } else {
        tf("{secs} seconds", &[("secs", &secs.to_string())])
    }
}

/// Cast an admin vote for emergency succession. When enough votes have matured
/// past `succession_timelock_secs` to reach the required strict-majority quorum
/// (`>= 2` active admins), emit the succession transfer in the same delta.
#[allow(clippy::too_many_arguments)]
fn cast_succession_vote(
    target: MemberId,
    owner_id: MemberId,
    parameters: ChatBoardParametersV1,
    confirmed: bool,
    mut error: Signal<Option<String>>,
    mut confirmed_signal: Signal<bool>,
    mut busy: Signal<bool>,
    mut revision: Signal<u32>,
) {
    if *busy.peek() {
        return;
    }
    if !confirmed {
        error.set(Some(
            t("Tick the confirmation before casting a succession vote"),
        ));
        return;
    }
    busy.set(true);
    error.set(None);
    crate::util::safe_spawn_local(async move {
        let Some(ctx) = ActionContext::from_current_board() else {
            if let Ok(mut err) = error.try_write() {
                *err = Some(t("The forum context is not available"));
            }
            if let Ok(mut b) = busy.try_write() {
                *b = false;
            }
            return;
        };
        let active_admins = ctx
            .board_state
            .ownership
            .current_active_admins(&ctx.board_state, &parameters);
        let Some(quorum) = required_succession_quorum(active_admins.len()) else {
            if let Ok(mut err) = error.try_write() {
                *err = Some(t("Emergency succession requires at least 2 active admins"));
            }
            if let Ok(mut b) = busy.try_write() {
                *b = false;
            }
            return;
        };
        let voter_sk = ctx.self_sk.clone();
        let voter_vk = voter_sk.verifying_key();
        let voter_id = MemberId::from(&voter_vk);
        if !active_admins.contains(&voter_id) {
            if let Ok(mut err) = error.try_write() {
                *err = Some(t("Only active admins can vote for succession"));
            }
            if let Ok(mut b) = busy.try_write() {
                *b = false;
            }
            return;
        }
        let Some(target_key) = resolve_member_verifying_key(&ctx, target)
            .or_else(|| {
                (target == parameters.owner_id())
                    .then(|| ctx.board_state.founding_owner_keys(&parameters).ok())
                    .flatten()
            })
            .or_else(|| ctx.board_state.ownership.owner_key_of(&target))
        else {
            if let Ok(mut err) = error.try_write() {
                *err = Some(t("The chosen admin key is not available on this forum"));
            }
            if let Ok(mut b) = busy.try_write() {
                *b = false;
            }
            return;
        };

        let generation = ctx.board_state.ownership.transfers.len() as u64 + 1;
        let now = get_current_system_time();
        let transferred_at = now + Duration::from_millis(2);
        let transfer_ms = system_time_ms(transferred_at);
        let timelock_ms = (ctx
            .board_state
            .configuration
            .configuration
            .succession_timelock_secs as i64)
            .saturating_mul(1_000);

        let existing_own_vote = ctx
            .board_state
            .ownership
            .succession_votes
            .iter()
            .find(|entry| {
                entry.vote.generation == generation
                    && entry.vote.from == owner_id
                    && entry.vote.to == target
                    && entry.vote.voter == voter_id
            })
            .cloned();

        // Keep an already-recorded vote for the same target so its timelock
        // age is preserved instead of resetting `signed_at` to `now`.
        let my_vote = existing_own_vote.unwrap_or_else(|| {
            AuthorizedSuccessionVoteV1::new(
                SuccessionVoteV1 {
                    from: owner_id,
                    to: target,
                    to_key: target_key.clone(),
                    generation,
                    voter: voter_id,
                    voter_key: voter_vk,
                    signed_at: now,
                },
                &voter_sk,
            )
        });

        let mut approvals: Vec<AuthorizedSuccessionVoteV1> = ctx
            .board_state
            .ownership
            .succession_votes
            .iter()
            .filter(|entry| {
                entry.vote.generation == generation
                    && entry.vote.from == owner_id
                    && entry.vote.to == target
                    && entry.vote.voter != voter_id
            })
            .cloned()
            .collect();
        approvals.push(my_vote.clone());

        let matured_count = approvals
            .iter()
            .filter(|entry| {
                transfer_ms >= system_time_ms(entry.vote.signed_at).saturating_add(timelock_ms)
            })
            .count();
        let finalized = approvals.len() >= quorum && matured_count >= quorum;
        if finalized {
            yield_before_governance_sign().await;
        }
        let transfers = if finalized {
            vec![AuthorizedOwnerTransfer::new_by_succession(
                OwnerTransferV1 {
                    from: owner_id,
                    to: target,
                    to_key: target_key,
                    generation,
                    transferred_at,
                    outgoing: OutgoingOwnerAction::Member,
                },
                approvals,
                &voter_sk,
            )]
        } else {
            Vec::new()
        };

        let delta = ChatBoardStateV1Delta {
            ownership: Some(OwnershipDelta {
                transfers,
                deactivations: Vec::new(),
                succession_votes: vec![my_vote],
            }),
            ..Default::default()
        };
        match apply_state_delta(&ctx, delta) {
            Ok(()) => {
                if let Ok(mut err) = error.try_write() {
                    *err = None;
                }
                if let Ok(mut c) = confirmed_signal.try_write() {
                    *c = false;
                }
                if let Ok(mut r) = revision.try_write() {
                    *r = r.wrapping_add(1);
                }
                if finalized {
                    crate::components::app::toasts::show(
                        t("Quorum reached: ownership transferred to the successor. Syncing…"),
                    );
                } else if timelock_ms > 0 {
                    crate::components::app::toasts::show(
                        t("Succession vote recorded. Finalization unlocks after the grace period elapses."),
                    );
                } else {
                    crate::components::app::toasts::show(
                        t("Succession vote recorded. Waiting for remaining admin quorum…"),
                    );
                }
                let _ = crate::components::app::chat_delegate::save_boards_and_wait().await;
            }
            Err(e) => {
                let msg = tf("Succession vote failed: {error}", &[("error", &e.to_string())]);
                crate::components::app::toasts::show_error(msg.clone());
                if let Ok(mut err) = error.try_write() {
                    *err = Some(msg);
                }
            }
        }
        if let Ok(mut b) = busy.try_write() {
            *b = false;
        }
    });
}

#[component]
pub fn OwnershipView() -> Element {
    use_effect(move || {
        if let Some(owner) = crate::components::app::CURRENT_BOARD.read().owner_key {
            crate::util::safe_spawn_local(async move {
                crate::components::app::member_contract::load_all_member_shards(owner).await;
                crate::components::app::profile_contract::load_all_profile_shards(owner).await;
            });
        }
    });

    let error = use_signal(|| None::<String>);
    let mut outcome = use_signal(|| OutgoingOwnerAction::KeepAdmin);
    let mut confirmed = use_signal(|| false);
    let mut revealed_candidate_id = use_signal(|| None::<MemberId>);
    let mut succession_confirmed = use_signal(|| false);
    let busy = use_signal(|| false);

    // Re-read the board when a transfer lands: the component is not otherwise
    // subscribed to the board state it copies here.
    let revision = use_signal(|| 0u32);
    let _ = revision.read();
    let board = ActionContext::from_current_board();
    let Some(ctx) = board else {
        return rsx! {
            div { class: "bg-surface rounded-lg p-4 text-text-muted", {t("No forum selected.")} }
        };
    };

    let parameters = ChatBoardParametersV1 {
        owner: ctx.current_board,
    };
    let owner_id = ctx.board_state.ownership.current_owner(&parameters);
    let is_owner = ctx.owner_sk.member_id() == owner_id;
    let self_id = ctx.self_sk.member_id();
    let active_admins = ctx
        .board_state
        .ownership
        .current_active_admins(&ctx.board_state, &parameters);
    let is_active_admin = !is_owner && active_admins.contains(&self_id);
    let succession_quorum = required_succession_quorum(active_admins.len());
    let pending_votes = ctx.board_state.ownership.succession_votes.clone();
    let timelock_secs = ctx
        .board_state
        .configuration
        .configuration
        .succession_timelock_secs;
    let timelock_ms = (timelock_secs as i64).saturating_mul(1_000);
    let now_ms = system_time_ms(get_current_system_time());

    let mut merged_members = ctx.board_state.members.clone();
    crate::components::app::member_contract::apply_to_members(
        ctx.current_board,
        &ctx.board_state,
        &mut merged_members,
    );

    let board_for_names = crate::components::app::BOARDS
        .read()
        .map
        .get(&ctx.current_board)
        .cloned()
        .map(|b| b.with_merged_topics());

    // Members that can receive the board: a valid key, not the current owner
    // (including the owner's own active posting profile on split-profile boards),
    // and not deactivated. An admin target skips the promotion step.
    let candidates: Vec<(MemberId, String, bool)> = merged_members
        .members
        .iter()
        .filter(|member| {
            let id = member.member.id();
            id != owner_id
                && id != self_id
                && !ctx.board_state.ownership.is_deactivated_now(&id)
        })
        .map(|member| {
            let id = member.member.id();
            let name = board_for_names
                .as_ref()
                .and_then(|b| b.display_nickname(id))
                .or_else(|| {
                    ctx.board_state
                        .member_info
                        .member_info
                        .iter()
                        .find(|info| info.member_info.member_id == id)
                        .and_then(|info| {
                            board_for_names
                                .as_ref()
                                .and_then(|b| {
                                    crate::util::ecies::unseal_bytes_with_secrets(
                                        &info.member_info.preferred_nickname,
                                        &b.secrets,
                                    )
                                    .ok()
                                    .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
                                    .filter(|s| !s.is_empty())
                                })
                                .or_else(|| {
                                    info.member_info
                                        .preferred_nickname
                                        .is_public()
                                        .then(|| info.member_info.preferred_nickname.to_string_lossy())
                                })
                        })
                })
                .unwrap_or_else(|| crate::util::format_short_member_id(&id.to_string()));
            let is_admin = ctx
                .board_state
                .admin
                .admins
                .iter()
                .any(|admin| admin.admin.id() == id);
            (id, name, is_admin)
        })
        .collect();

    let history = ctx.board_state.ownership.transfers.clone();
    let deactivations = ctx.board_state.ownership.deactivations.clone();
    let names: std::collections::HashMap<MemberId, String> = ctx
        .board_state
        .member_info
        .member_info
        .iter()
        .filter_map(|info| {
            let member_id = info.member_info.member_id;
            let resolved = board_for_names
                .as_ref()
                .and_then(|b| {
                    b.display_nickname(member_id).or_else(|| {
                        crate::util::ecies::unseal_bytes_with_secrets(
                            &info.member_info.preferred_nickname,
                            &b.secrets,
                        )
                        .ok()
                        .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
                        .filter(|s| !s.is_empty())
                    })
                })
                .or_else(|| {
                    info.member_info
                        .preferred_nickname
                        .is_public()
                        .then(|| info.member_info.preferred_nickname.to_string_lossy())
                });
            resolved.map(|name| (member_id, name))
        })
        .collect();
    let founding_owner = parameters.owner_id();
    let name_of = |id: MemberId| -> String {
        if id == founding_owner {
            return t("Owner (founding key)");
        }
        board_for_names
            .as_ref()
            .and_then(|b| b.display_nickname(id))
            .or_else(|| names.get(&id).cloned())
            .unwrap_or_else(|| format!("{}", id))
    };

    rsx! {
        div { class: "space-y-4",
            div { class: "bg-surface rounded-lg p-4",
                h2 { class: "text-lg font-semibold text-text mb-1", {t("Ownership")} }
                p { class: "text-text-muted text-sm",
                    {t("The owner can hand the forum to an administrator. The forum, its messages and its settings stay in place; the new owner gets every owner power and can transfer again.")}
                }
                p { class: "text-text-muted text-sm mt-2",
                    {t("Current owner: ")}
                    span { class: "text-text font-medium", "{name_of(owner_id)}" }
                }
            }

            if let Some(err) = error.read().as_ref() {
                div { class: "bg-red-500/10 border border-red-500/30 rounded-lg p-3 text-red-300 text-sm",
                    "{err}"
                }
            }

            if is_owner {
                div { class: "bg-surface rounded-lg p-4 space-y-3",
                    h3 { class: "text-text font-medium", {t("Transfer this forum")} }
                    if candidates.is_empty() {
                        p { class: "text-text-muted text-sm",
                            {t("No member can receive the forum: the only member with a key is the current owner.")}
                        }
                    } else {
                        p { class: "text-text-muted text-xs",
                            {t("A plain member is promoted to admin in the same transfer.")}
                        }
                        div { class: "space-y-2 text-sm text-text-muted",
                            label { class: "flex items-center gap-2",
                                input {
                                    r#type: "radio",
                                    name: "outgoing",
                                    checked: *outcome.read() == OutgoingOwnerAction::KeepAdmin,
                                    onchange: move |_| outcome.set(OutgoingOwnerAction::KeepAdmin),
                                }
                                {t("I stay as an admin")}
                            }
                            label { class: "flex items-center gap-2",
                                input {
                                    r#type: "radio",
                                    name: "outgoing",
                                    checked: *outcome.read() == OutgoingOwnerAction::Member,
                                    onchange: move |_| outcome.set(OutgoingOwnerAction::Member),
                                }
                                {t("I become a plain member")}
                            }
                            label { class: "flex items-center gap-2",
                                input {
                                    r#type: "radio",
                                    name: "outgoing",
                                    checked: *outcome.read() == OutgoingOwnerAction::Deactivate,
                                    onchange: move |_| outcome.set(OutgoingOwnerAction::Deactivate),
                                }
                                {t("I deactivate my key on this forum (shown as a deactivated user)")}
                            }
                        }
                        label { class: "flex items-center gap-2 text-sm text-text",
                            input {
                                r#type: "checkbox",
                                checked: *confirmed.read(),
                                onchange: move |event| confirmed.set(event.checked()),
                            }
                            {t("I understand the new owner can transfer the forum again and can remove me.")}
                        }
                        div { class: "flex flex-col gap-2",
                            for (id, name, is_admin) in candidates.iter() {
                                {
                                    let member = *id;
                                    let member_id_str = member.to_string();
                                    let click_parameters = parameters.clone();
                                    let is_revealed = *revealed_candidate_id.read() == Some(member);
                                    rsx! {
                                        div { key: "{member}", class: "flex flex-col gap-1.5",
                                            div { class: "flex flex-wrap items-center gap-2",
                                                button {
                                                    r#type: "button",
                                                    class: "px-3 py-1.5 bg-bg border border-border rounded-lg text-sm text-text hover:bg-surface-hover disabled:opacity-50",
                                                    disabled: *busy.read(),
                                                    onclick: move |_| start_transfer(
                                                        member,
                                                        owner_id,
                                                        click_parameters.clone(),
                                                        *outcome.peek(),
                                                        *confirmed.peek(),
                                                        error,
                                                        confirmed,
                                                        busy,
                                                        revision,
                                                    ),
                                                    {if *is_admin {
                                                        tf("Transfer to {name} (admin)", &[("name", name)])
                                                    } else {
                                                        tf("Transfer to {name}", &[("name", name)])
                                                    }}
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "px-2 py-1 text-xs rounded-md bg-panel border border-border text-text-muted hover:text-text transition-colors",
                                                    title: t("Show or hide full member ID"),
                                                    onclick: move |_| {
                                                        let next = if *revealed_candidate_id.peek() == Some(member) {
                                                            None
                                                        } else {
                                                            Some(member)
                                                        };
                                                        revealed_candidate_id.set(next);
                                                    },
                                                    {if is_revealed { t("Hide ID") } else { t("ID") }}
                                                }
                                            }
                                            if is_revealed {
                                                div { class: "flex items-center gap-2 bg-panel border border-border rounded-md px-2.5 py-1.5 text-xs",
                                                    code { class: "font-mono text-text-muted break-all flex-1 min-w-0", "{member_id_str}" }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-2 py-0.5 rounded bg-surface hover:bg-surface-hover text-text flex-shrink-0",
                                                        onclick: {
                                                            let copy_id = member_id_str.clone();
                                                            move |_| {
                                                                crate::util::copy_to_clipboard(&copy_id);
                                                                crate::components::app::toasts::show(t("Member ID copied."));
                                                            }
                                                        },
                                                        {t("Copy")}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if is_owner {
                div { class: "bg-surface rounded-lg p-4 space-y-3",
                    h3 { class: "text-text font-medium", {t("Emergency succession grace period")} }
                    p { class: "text-text-muted text-xs",
                        {tf(
                            "Set a waiting period before an admin-quorum succession can be finalized. Gives you time to revoke compromised admins if they vote while you are still active. Current: {timelock}.",
                            &[("timelock", &format_timelock(timelock_secs))],
                        )}
                    }
                    div { class: "flex flex-wrap gap-2",
                        for (label, secs) in [
                            (t("None"), 0u64),
                            (t("24 hours"), 86_400u64),
                            (t("7 days"), 604_800u64),
                            (t("30 days"), 2_592_000u64),
                        ] {
                            {
                                let active = timelock_secs == secs;
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: if active {
                                            "px-3 py-1.5 bg-accent/20 border border-accent rounded-lg text-xs text-text font-medium"
                                        } else {
                                            "px-3 py-1.5 bg-bg border border-border rounded-lg text-xs text-text-muted hover:text-text hover:bg-surface-hover disabled:opacity-50"
                                        },
                                        disabled: *busy.read() || active,
                                        onclick: move |_| save_succession_timelock(secs, error, busy, revision),
                                        "{label}"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if is_active_admin || !pending_votes.is_empty() {
                div { class: "bg-surface rounded-lg p-4 space-y-3",
                    h3 { class: "text-text font-medium", {t("Emergency succession (admin quorum)")} }
                    p { class: "text-text-muted text-sm",
                        {t("If the current owner becomes permanently unreachable, a strict majority of active admins (at least 2) can elect one of the active admins as the new owner.")}
                    }
                    if let Some(quorum) = succession_quorum {
                        p { class: "text-text-muted text-xs",
                            {tf(
                                "Active admins: {count} — Votes required for quorum: {quorum} — Grace period: {timelock}",
                                &[
                                    ("count", &active_admins.len().to_string()),
                                    ("quorum", &quorum.to_string()),
                                    ("timelock", &format_timelock(timelock_secs)),
                                ],
                            )}
                        }
                    } else {
                        p { class: "text-amber-300 text-xs",
                            {tf(
                                "At least 2 active admins are required to enable emergency succession (currently {count}).",
                                &[("count", &active_admins.len().to_string())],
                            )}
                        }
                    }
                    if !pending_votes.is_empty() {
                        div { class: "space-y-1 text-xs text-text-muted",
                            p { class: "text-text font-medium", {t("Pending succession votes:")} }
                            for vote in pending_votes.iter() {
                                {
                                    let matured = timelock_ms == 0
                                        || now_ms
                                            >= system_time_ms(vote.vote.signed_at)
                                                .saturating_add(timelock_ms);
                                    let voter_name = name_of(vote.vote.voter);
                                    let target_name = name_of(vote.vote.to);
                                    let line_text = if timelock_ms == 0 {
                                        tf(
                                            "{voter} voted for {target}",
                                            &[("voter", &voter_name), ("target", &target_name)],
                                        )
                                    } else if matured {
                                        tf(
                                            "{voter} voted for {target} (matured)",
                                            &[("voter", &voter_name), ("target", &target_name)],
                                        )
                                    } else {
                                        let rem_secs = (system_time_ms(vote.vote.signed_at)
                                            .saturating_add(timelock_ms)
                                            .saturating_sub(now_ms)
                                            / 1_000)
                                            .max(1);
                                        let mins = ((rem_secs + 59) / 60).to_string();
                                        tf(
                                            "{voter} voted for {target} (unlocks in ~{mins}m)",
                                            &[
                                                ("voter", &voter_name),
                                                ("target", &target_name),
                                                ("mins", &mins),
                                            ],
                                        )
                                    };
                                    rsx! {
                                        p {
                                            "{line_text}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if is_active_admin {
                        if let Some(quorum) = succession_quorum {
                            label { class: "flex items-center gap-2 text-sm text-text",
                                input {
                                    r#type: "checkbox",
                                    checked: *succession_confirmed.read(),
                                    onchange: move |event| succession_confirmed.set(event.checked()),
                                }
                                {t("I confirm the current owner is unreachable and I vote to transfer ownership by admin quorum.")}
                            }
                            div { class: "flex flex-wrap gap-2",
                                for admin_id in active_admins.iter() {
                                    {
                                        let target_admin = *admin_id;
                                        let target_name = name_of(target_admin);
                                        let my_existing = pending_votes.iter().find(|entry| {
                                            entry.vote.to == target_admin
                                                && entry.vote.voter == self_id
                                        });
                                        let other_for_target: Vec<_> = pending_votes
                                            .iter()
                                            .filter(|entry| {
                                                entry.vote.to == target_admin
                                                    && entry.vote.voter != self_id
                                            })
                                            .collect();
                                        let total_with_me = other_for_target.len() + 1;
                                        let matured_other = other_for_target
                                            .iter()
                                            .filter(|entry| {
                                                now_ms
                                                    >= system_time_ms(entry.vote.signed_at)
                                                        .saturating_add(timelock_ms)
                                            })
                                            .count();
                                        let my_matured = timelock_ms == 0
                                            || my_existing.is_some_and(|entry| {
                                                now_ms
                                                    >= system_time_ms(entry.vote.signed_at)
                                                        .saturating_add(timelock_ms)
                                            });
                                        let matured_total =
                                            matured_other + usize::from(my_matured);
                                        let will_finalize =
                                            total_with_me >= quorum && matured_total >= quorum;
                                        let click_parameters = parameters.clone();
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-bg border border-border rounded-lg text-sm text-text hover:bg-surface-hover disabled:opacity-50",
                                                disabled: *busy.read(),
                                                onclick: move |_| cast_succession_vote(
                                                    target_admin,
                                                    owner_id,
                                                    click_parameters.clone(),
                                                    *succession_confirmed.peek(),
                                                    error,
                                                    succession_confirmed,
                                                    busy,
                                                    revision,
                                                ),
                                                {if will_finalize && my_existing.is_some() {
                                                    tf(
                                                        "Finalize succession for {name} ({count}/{quorum})",
                                                        &[
                                                            ("name", &target_name),
                                                            ("count", &total_with_me.to_string()),
                                                            ("quorum", &quorum.to_string()),
                                                        ],
                                                    )
                                                } else if will_finalize {
                                                    tf(
                                                        "Vote & finalize for {name} ({count}/{quorum})",
                                                        &[
                                                            ("name", &target_name),
                                                            ("count", &total_with_me.to_string()),
                                                            ("quorum", &quorum.to_string()),
                                                        ],
                                                    )
                                                } else if my_existing.is_some() {
                                                    tf(
                                                        "Voted for {name} ({count}/{quorum})",
                                                        &[
                                                            ("name", &target_name),
                                                            ("count", &total_with_me.to_string()),
                                                            ("quorum", &quorum.to_string()),
                                                        ],
                                                    )
                                                } else {
                                                    tf(
                                                        "Vote for {name} ({count}/{quorum})",
                                                        &[
                                                            ("name", &target_name),
                                                            ("count", &other_for_target.len().to_string()),
                                                            ("quorum", &quorum.to_string()),
                                                        ],
                                                    )
                                                }}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "bg-surface rounded-lg p-4",
                h3 { class: "text-text font-medium mb-2", {t("History")} }
                if history.is_empty() {
                    p { class: "text-text-muted text-sm", {t("The founding owner still holds the forum.")} }
                } else {
                    div { class: "space-y-2 text-sm",
                        for entry in history.iter() {
                            {
                                let change = &entry.transfer;
                                let when = format_transfer_time_utc(change.transferred_at);
                                let outgoing = match change.outgoing {
                                    OutgoingOwnerAction::KeepAdmin => t("kept as admin"),
                                    OutgoingOwnerAction::Member => t("became a member"),
                                    OutgoingOwnerAction::Deactivate => t("deactivated"),
                                };
                                let method = if entry.is_succession() {
                                    tf(
                                        " - via admin quorum ({count} admins)",
                                        &[("count", &entry.succession_approvals.len().to_string())],
                                    )
                                } else {
                                    String::new()
                                };
                                let digest = change.digest();
                                let signature: String = entry
                                    .signature
                                    .to_bytes()
                                    .iter()
                                    .take(8)
                                    .map(|byte| format!("{byte:02x}"))
                                    .collect();
                                rsx! {
                                    div { class: "bg-bg rounded-lg p-3",
                                        p { class: "text-text",
                                            "{name_of(change.from)} -> {name_of(change.to)}"
                                        }
                                        p { class: "text-text-muted text-xs",
                                            {tf(
                                                "generation {generation} - {when} - outgoing owner {outgoing}{method}",
                                                &[
                                                    ("generation", &change.generation.to_string()),
                                                    ("when", &when),
                                                    ("outgoing", &outgoing),
                                                    ("method", &method),
                                                ],
                                            )}
                                        }
                                        p { class: "text-text-muted text-xs font-mono",
                                            {tf(
                                                "digest {digest} - signature {signature}...",
                                                &[
                                                    ("digest", &format!("{digest:016x}")),
                                                    ("signature", &signature),
                                                ],
                                            )}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if !deactivations.is_empty() {
                    div { class: "mt-3 text-sm text-text-muted",
                        {t("Deactivated identities: ")}
                        for entry in deactivations.iter() {
                            span { class: "text-text", "{name_of(entry.deactivation.member)} " }
                        }
                    }
                }
            }
        }
    }
}

fn format_unix_secs_utc(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| chrono::DateTime::<chrono::Utc>::from_timestamp(s, 0))
        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "—".to_string())
}

fn format_transfer_time_utc(at: std::time::SystemTime) -> String {
    at.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| format_unix_secs_utc(d.as_secs()))
        .unwrap_or_else(|| "—".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn format_transfer_time_utc_handles_out_of_range_system_time() {
        assert_eq!(
            format_transfer_time_utc(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14 22:13 UTC"
        );
        // Far-future timestamp beyond chrono::NaiveDate::MAX must not panic on any target.
        assert_eq!(format_unix_secs_utc(10_000_000_000_000), "—");
        assert_eq!(format_unix_secs_utc(u64::MAX), "—");
        if let Some(far_future) = UNIX_EPOCH.checked_add(Duration::from_secs(10_000_000_000_000)) {
            assert_eq!(format_transfer_time_utc(far_future), "—");
        }
        if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(1)) {
            assert_eq!(format_transfer_time_utc(pre_epoch), "—");
        }
    }
}
