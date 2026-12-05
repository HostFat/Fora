//! Warning and suspension records.

use crate::util::message_actions::{apply_state_delta, ActionContext};
use crate::util::get_current_system_time;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_moderation::{
    AuthorizedSuspension, AuthorizedWarning, SuspensionV1, SuspensionsDelta, WarningV1,
    WarningsDelta,
};
use fora_core::board_state::reports::ReportReason;
use fora_core::board_state::roles::{
    admin_authority_proof, AuthorizedRoleAssignment, RoleAssignment, RolesDelta,
};
use fora_core::board_state::ChatBoardStateV1Delta;

pub fn warn_member(
    ctx: &ActionContext,
    target: MemberId,
    reason: ReportReason,
) -> Result<(), String> {
    let warning = WarningV1 {
        target,
        reason,
        created_at: chrono::Utc::now().timestamp_millis(),
    };
    let (signing_key, signer) = ctx.management_signer();
    let authority = signer.and_then(|signer_id| admin_authority_proof(&ctx.board_state, &signer_id));
    let warning_entry = AuthorizedWarning::new(warning, &signing_key)
        .with_optional_authority(authority);
    let owner = ctx.current_board;
    let entry_for_net = warning_entry.clone();
    let delta = ChatBoardStateV1Delta {
        warnings: Some(WarningsDelta {
            warnings: vec![warning_entry],
        }),
        ..Default::default()
    };
    let result = apply_state_delta(ctx, delta);
    if result.is_ok() {
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(e) = crate::components::app::moderation_contract::record_warning(
                owner,
                entry_for_net,
            )
            .await
            {
                dioxus::logger::tracing::warn!("Publish warning to moderation-contract failed: {e}");
            }
        });
    }
    result
}

/// Suspend a member for `days` days. The contract stores the record; clients
/// stop the member from posting until it ends.
pub fn suspend_member(
    ctx: &ActionContext,
    target: MemberId,
    reason: ReportReason,
    days: i64,
) -> Result<(), String> {
    let now = chrono::Utc::now().timestamp_millis();
    let generation = ctx
        .board_state
        .suspensions
        .suspensions
        .iter()
        .filter(|entry| entry.suspension.target == target)
        .map(|entry| entry.suspension.generation)
        .max()
        .unwrap_or(0)
        + 1;
    let suspension = SuspensionV1 {
        target,
        reason,
        until: now + days.max(1) * 24 * 60 * 60 * 1000,
        created_at: now,
        generation,
    };
    // A suspended member must not keep moderation powers. The contract cannot
    // read a clock, so the role assignment is revoked explicitly; the owner
    // re-assigns it after the suspension if the member should keep the role.
    let (signing_key, signer) = ctx.management_signer();
    let authority = signer.and_then(|signer_id| admin_authority_proof(&ctx.board_state, &signer_id));
    let role_revocations: Vec<_> = ctx
        .board_state
        .roles
        .assignments
        .iter()
        .filter(|entry| entry.assignment.member_id == target && !entry.assignment.revoked)
        .map(|entry| {
            let assignment = RoleAssignment {
                role_id: entry.assignment.role_id,
                member_id: target,
                generation: entry.assignment.generation + 1,
                revoked: true,
                signed_at: get_current_system_time(),
            };
            match signer {
                Some(signer_id) => {
                    // Name the real signer: an admin's revocation signed through
                    // `new` would claim the owner's key and fail verification.
                    AuthorizedRoleAssignment::signed_by(assignment, signer_id, &signing_key)
                        .with_optional_authority(admin_authority_proof(&ctx.board_state, &signer_id))
                }
                None if signing_key.member_id() == MemberId::from(&ctx.current_board) => {
                    AuthorizedRoleAssignment::new(assignment, &signing_key)
                }
                None => AuthorizedRoleAssignment::signed_by(
                    assignment,
                    signing_key.member_id(),
                    &signing_key,
                ),
            }
        })
        .collect();
    let susp_entry = AuthorizedSuspension::new(suspension, &signing_key)
        .with_optional_authority(authority);
    let owner = ctx.current_board;
    let entry_for_net = susp_entry.clone();
    let delta = ChatBoardStateV1Delta {
        suspensions: Some(SuspensionsDelta {
            suspensions: vec![susp_entry],
        }),
        roles: Some(RolesDelta {
            roles: Vec::new(),
            assignments: role_revocations,
        }),
        ..Default::default()
    };
    let result = apply_state_delta(ctx, delta);
    if result.is_ok() {
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(e) = crate::components::app::moderation_contract::record_suspension(
                owner,
                entry_for_net,
            )
            .await
            {
                dioxus::logger::tracing::warn!("Publish suspension to moderation-contract failed: {e}");
            }
        });
    }
    result
}

/// End an active suspension by writing a record that expires immediately
/// before the current time.
pub fn lift_suspension(ctx: &ActionContext, target: MemberId) -> Result<(), String> {
    let now = chrono::Utc::now().timestamp_millis();
    let generation = ctx
        .board_state
        .suspensions
        .suspensions
        .iter()
        .filter(|entry| entry.suspension.target == target)
        .map(|entry| entry.suspension.generation)
        .max()
        .unwrap_or(0)
        + 1;
    let suspension = SuspensionV1 {
        target,
        reason: ReportReason::Other,
        until: now,
        created_at: now - 1,
        generation,
    };
    let (signing_key, signer) = ctx.management_signer();
    let authority = signer.and_then(|signer_id| admin_authority_proof(&ctx.board_state, &signer_id));
    let susp_entry = AuthorizedSuspension::new(suspension, &signing_key)
        .with_optional_authority(authority);
    let owner = ctx.current_board;
    let entry_for_net = susp_entry.clone();
    let delta = ChatBoardStateV1Delta {
        suspensions: Some(SuspensionsDelta {
            suspensions: vec![susp_entry],
        }),
        ..Default::default()
    };
    let result = apply_state_delta(ctx, delta);
    if result.is_ok() {
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(e) = crate::components::app::moderation_contract::record_suspension(
                owner,
                entry_for_net,
            )
            .await
            {
                dioxus::logger::tracing::warn!("Publish suspension lift to moderation-contract failed: {e}");
            }
        });
    }
    result
}
