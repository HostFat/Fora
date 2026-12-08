//! Verification and deterministic CRDT merge helpers for `plaza-topic`.

use fora_core::sort::CompactSort;
use crate::types::*;
use crate::{
    value_hash, verify_topic_struct_with_algs, AuthorizedAuthorityRootV1, MemberStatusProofV1,
    SectionId, AUTHORITY_ROOT_VERSION, MAX_JOIN_DEPTH, MAX_POSTS, MAX_POST_BYTES,
};
use ed25519_dalek::VerifyingKey as Ed25519VerifyingKey;
use freenet_scaffold::ComposableState;
use fora_core::board_state::admin::{AdminsV1, AuthorizedAdmin};
use fora_core::board_state::ban::{BanRevocationsV1, BansV1};
use fora_core::board_state::configuration::{
    AuthorizedConfigurationV1, Configuration, EditHistoryPolicy,
};
use fora_core::board_state::invites::{join_message, AuthorizedInviteToken};
use fora_core::board_state::member::{AuthorizedMember, MemberId, MembersV1};
use fora_core::board_state::member_moderation::{AuthorizedSuspension, SuspensionsV1};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::ownership::OwnershipV1;
use fora_core::board_state::rate_limit::{system_time_from_ms, system_time_ms};
use fora_core::board_state::roles::{
    resolve_signer_key, verify_moderation_authority, AuthorityProof, AuthorizedRole,
    AuthorizedRoleAssignment, ModerationPower, Role, RoleAssignment, RoleId, RolesV1,
};
use fora_core::board_state::{ChatBoardParametersV1, OwnerKeysV1};
use fora_core::crypto::{
    sig_tie_hash, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use fora_core::ChatBoardStateV1;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;
use std::time::SystemTime;

static DUMMY_VIEW_CONFIG_SIG: OnceLock<SignatureSet> = OnceLock::new();

fn dummy_view_config_sig() -> SignatureSet {
    DUMMY_VIEW_CONFIG_SIG
        .get_or_init(|| {
            let dummy = ForaSigningKey::from_bytes(&[0u8; 32]);
            dummy.sign_cbor(SIGNING_DOMAIN_BOARD, &0u8)
        })
        .clone()
}

pub(crate) fn policy_applies_at(policy: &TopicPolicyV1, created_at: i64) -> bool {
    policy.updated_at <= 0 || created_at >= policy.updated_at
}

pub(crate) fn is_owner_or_admin_at(
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
    member: &MemberId,
    at_ms: i64,
) -> bool {
    let at = system_time_from_ms(at_ms);
    if verify_owner_or_admin(view, board_params, member, None, at).is_ok() {
        return true;
    }
    if view.ownership.is_deactivated_at(member, at) {
        return false;
    }
    if at != SystemTime::UNIX_EPOCH
        && view.admin.revoked.iter().any(|rev| {
            rev.id() == *member
                && rev.revocation.signed_at != SystemTime::UNIX_EPOCH
                && system_time_ms(rev.revocation.signed_at) > at_ms
                && rev
                    .revocation
                    .appointed_at
                    .is_some_and(|appointed| system_time_ms(appointed) <= at_ms)
        })
    {
        return true;
    }
    false
}

/// Whether `role` was active (not yet deleted) at `at_ms`.
pub(crate) fn role_active_at(role: &Role, at_ms: i64) -> bool {
    if !role.deleted {
        return true;
    }
    role.signed_at != SystemTime::UNIX_EPOCH && system_time_ms(role.signed_at) > at_ms
}

/// Whether `assignment` was active (not yet revoked) at `at_ms`.
pub(crate) fn assignment_active_at(assignment: &RoleAssignment, at_ms: i64) -> bool {
    if !assignment.revoked {
        return true;
    }
    assignment.signed_at != SystemTime::UNIX_EPOCH && system_time_ms(assignment.signed_at) > at_ms
}

/// Roles held by `member_id` at `at_ms`, honoring post-dated role deletions
/// and assignment revocations so historical records stay verifiable.
pub(crate) fn active_roles_of_at<'a>(
    roles: &'a RolesV1,
    member_id: &MemberId,
    at_ms: i64,
) -> Vec<&'a Role> {
    let mut result = Vec::new();
    for assignment in &roles.assignments {
        if assignment.assignment.member_id != *member_id
            || !assignment_active_at(&assignment.assignment, at_ms)
        {
            continue;
        }
        if let Some(role) = roles
            .roles
            .iter()
            .find(|r| r.role.id == assignment.assignment.role_id)
        {
            if role_active_at(&role.role, at_ms) {
                result.push(&role.role);
            }
        }
    }
    result
}

/// Whether `member_id` held `power` over `scope_chain` at `at_ms`.
pub(crate) fn has_moderation_power_at(
    roles: &RolesV1,
    member_id: &MemberId,
    power: ModerationPower,
    scope_chain: &[MessageId],
    at_ms: i64,
) -> bool {
    active_roles_of_at(roles, member_id, at_ms)
        .iter()
        .any(|role| {
            let enabled = match power {
                ModerationPower::Edit => role.can_edit_posts,
                ModerationPower::Delete => role.can_delete_posts,
                ModerationPower::Close => role.can_close_posts,
                ModerationPower::Pin => role.can_pin_posts,
                ModerationPower::Move => role.can_move_posts,
            };
            enabled
                && (role.scope.is_empty()
                    || role.scope.iter().any(|scope_id| scope_chain.contains(scope_id)))
        })
}

pub(crate) fn build_board_view(
    board_owner_keys: &Option<VerifyingKeySet>,
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    params: &TopicParamsV1,
) -> ChatBoardStateV1 {
    let mut configuration = Configuration {
        max_admins: 1_000_000,
        max_user_bans: 1_000_000,
        max_message_size: MAX_POST_BYTES,
        owner_member_id: params.owner_id(),
        ..Default::default()
    };
    let config_sig = if let Some(src) = &authority.source_configuration {
        configuration.required_sig_algs = src.configuration.required_sig_algs.clone();
        configuration.succession_timelock_secs = src.configuration.succession_timelock_secs;
        configuration.updated_at = src.configuration.updated_at;
        src.signature.clone()
    } else {
        dummy_view_config_sig()
    };
    let mut roles = authority.roles.clone();
    let mut bans = authority.bans.clone();
    let mut ban_revocations = authority.ban_revocations.clone();
    let mut suspensions = authority.suspensions.clone();
    let mut members: Vec<AuthorizedMember> = participants
        .iter()
        .map(|p| p.record.certificate.member.clone())
        .collect();
    if authority.root.is_some() {
        for proof in &authority.member_proofs {
            if !proof.status.roles.is_empty() || !proof.status.assignments.is_empty() {
                let proof_roles = RolesV1 {
                    roles: proof.status.roles.clone(),
                    assignments: proof.status.assignments.clone(),
                };
                roles = merge_roles(&roles, &proof_roles);
            }
            if !proof.status.bans.is_empty() {
                bans = merge_bans(&bans, &BansV1(proof.status.bans.clone()));
            }
            if !proof.status.revocations.is_empty() {
                ban_revocations = merge_revocations(
                    &ban_revocations,
                    &BanRevocationsV1 {
                        revocations: proof.status.revocations.clone(),
                    },
                );
            }
            if !proof.status.suspensions.is_empty() {
                suspensions = merge_suspensions(
                    &suspensions,
                    &SuspensionsV1 {
                        suspensions: proof.status.suspensions.clone(),
                    },
                );
            }
            members.push(proof.status.member.clone());
        }
    }
    let mut seen_members = HashSet::new();
    members.retain(|member| seen_members.insert(member.member.id()));
    ChatBoardStateV1 {
        owner_keys: OwnerKeysV1(board_owner_keys.clone()),
        configuration: AuthorizedConfigurationV1::with_signature(configuration, config_sig),
        ownership: authority.ownership.clone(),
        admin: authority.admins.clone(),
        roles,
        bans,
        ban_revocations,
        suspensions,
        members: MembersV1 { members },
        ..Default::default()
    }
}

pub(crate) fn verify_participant_record(
    authority: &TopicAuthorityV1,
    participant: &AuthorizedParticipantV1,
    view: &ChatBoardStateV1,
    params: &TopicParamsV1,
    board_params: &ChatBoardParametersV1,
    required: &[AlgId],
) -> Result<(), String> {
    let record = &participant.record;
    if record.joined_at < 0 || record.joined_at == i64::MAX {
        return Err("participant joined_at timestamp is out of range".to_string());
    }
    if record.member_id != MemberId::from(&record.member_vk) {
        return Err("participant id does not match its key".to_string());
    }
    if record.member_vk.get(AlgId::ED25519).is_none()
        || record.member_vk.get(AlgId::ML_DSA_65).is_none()
    {
        return Err(
            "participant verifying key must include Ed25519 and ML-DSA-65".to_string(),
        );
    }
    if record.certificate.member.member.id() != record.member_id {
        return Err("participant certificate is for another member".to_string());
    }
    if record.certificate.member.member.member_vk != record.member_vk {
        return Err("participant key does not match its certificate".to_string());
    }
    verify_topic_struct_with_algs(&record, &participant.signature, &record.member_vk, required)
        .map_err(|error| format!("invalid participant signature: {error}"))?;
    verify_participant_certificate(
        authority,
        view,
        &record.certificate,
        record.joined_at,
        params,
        board_params,
    )
}

pub(crate) fn verify_participants_list(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    view: &ChatBoardStateV1,
    params: &TopicParamsV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    let required = view.required_sig_algs()?;
    let mut ids = HashSet::new();
    for participant in participants {
        verify_participant_record(authority, participant, view, params, board_params, &required)?;
        if !ids.insert(participant.record.member_id) {
            return Err("duplicate participant".to_string());
        }
    }
    Ok(())
}

pub(crate) fn verify_board_config_snapshot(
    authority: &TopicAuthorityV1,
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
    owner_id: MemberId,
    auth_cfg: &AuthorizedConfigurationV1,
) -> Result<(), String> {
    let cfg = &auth_cfg.configuration;
    if cfg.owner_member_id != owner_id {
        return Err("board configuration belongs to another board".to_string());
    }
    let cfg_owner_key = authority
        .ownership
        .owner_key_at(view, board_params, cfg.updated_at)?;
    auth_cfg
        .verify_signature(&cfg_owner_key)
        .map_err(|error| format!("invalid board configuration signature: {error}"))?;
    cfg.validate()
}

/// Resolve the authoritative board configuration for join policy enforcement.
///
/// Prefers `authority.source_configuration` whenever present unless a verified
/// owner-signed `certificate.board_config` has a strictly higher
/// `(owner_epoch, configuration_version)`, preventing callers from supplying a
/// stale `certificate.board_config` to bypass newer board join restrictions.
fn resolve_join_configuration<'a>(
    authority: &'a TopicAuthorityV1,
    view: &ChatBoardStateV1,
    certificate: &'a ParticipantCertificateV1,
    board_params: &ChatBoardParametersV1,
    owner_id: MemberId,
) -> Result<Option<&'a AuthorizedConfigurationV1>, String> {
    let auth_cfg = authority.source_configuration.as_ref();
    let cert_cfg = certificate.board_config.as_ref();
    if let Some(c) = cert_cfg {
        verify_board_config_snapshot(authority, view, board_params, owner_id, c)?;
    }
    if let Some(a) = auth_cfg {
        verify_board_config_snapshot(authority, view, board_params, owner_id, a)?;
    }
    let chosen = match (auth_cfg, cert_cfg) {
        (Some(a), Some(c)) => {
            let a_rank = (
                authority.ownership.epoch_at(a.configuration.updated_at),
                a.configuration.configuration_version,
            );
            let c_rank = (
                authority.ownership.epoch_at(c.configuration.updated_at),
                c.configuration.configuration_version,
            );
            if c_rank > a_rank {
                Some(c)
            } else {
                Some(a)
            }
        }
        (Some(a), None) => Some(a),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    };
    Ok(chosen)
}

fn verify_invite_join_credential(
    authority: &TopicAuthorityV1,
    member: &fora_core::board_state::member::Member,
    joined_at: i64,
    join_cfg: Option<&AuthorizedConfigurationV1>,
    is_token_join: bool,
) -> Result<(), String> {
    let kind_label = if is_token_join {
        "invite links"
    } else {
        "direct invites"
    };
    let member_id = member.id();
    if let Some(auth_cfg) = join_cfg {
        let cfg = &auth_cfg.configuration;
        let require_gk_on_invite =
            cfg.ghostkey_only_join && !cfg.allow_invites_without_ghostkey;
        if let Some(cred) = &member.open_join {
            let min_bits = if !require_gk_on_invite && cfg.require_pow_for_invites {
                cfg.min_identity_pow_bits
            } else {
                0
            };
            let verified = cred.verify_against_policy(
                &member_id,
                min_bits,
                cfg.ghostkey_bypass_min_usd,
                require_gk_on_invite,
            )?;
            if let Some(gk) = &verified.ghostkey {
                if is_ghostkey_banned(authority, &gk.fingerprint, member_id, joined_at) {
                    return Err("this GhostKey is banned from this board".to_string());
                }
            }
            if let Some(vpk) = &verified.viso_pk {
                if is_viso_pk_banned(authority, vpk, member_id, joined_at) {
                    return Err("this Viso identity is banned from this board".to_string());
                }
            }
        } else if require_gk_on_invite {
            let min_usd = cfg.ghostkey_bypass_min_usd.unwrap_or(1).max(1);
            return Err(format!(
                "this board requires a GhostKey certificate (>= ${min_usd}) even for {kind_label}"
            ));
        } else if cfg.require_pow_for_invites && cfg.min_identity_pow_bits > 0 {
            return Err(format!(
                "this board requires a {}-bit identity PoW (or eligible GhostKey) even for {kind_label}",
                cfg.min_identity_pow_bits
            ));
        }
    } else if let Some(cred) = &member.open_join {
        let verified = cred.verify_against_policy(&member_id, 0, None, false)?;
        if let Some(gk) = &verified.ghostkey {
            if is_ghostkey_banned(authority, &gk.fingerprint, member_id, joined_at) {
                return Err("this GhostKey is banned from this board".to_string());
            }
        }
        if let Some(vpk) = &verified.viso_pk {
            if is_viso_pk_banned(authority, vpk, member_id, joined_at) {
                return Err("this Viso identity is banned from this board".to_string());
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_participant_certificate(
    authority: &TopicAuthorityV1,
    view: &ChatBoardStateV1,
    certificate: &ParticipantCertificateV1,
    joined_at: i64,
    params: &TopicParamsV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    let owner_id = params.owner_id();
    let required = view.required_sig_algs()?;
    let owner_key = authority
        .ownership
        .owner_key_at(view, board_params, system_time_from_ms(joined_at))?;
    let member = &certificate.member.member;
    if member.owner_member_id != owner_id {
        return Err("the member record belongs to another board".to_string());
    }
    if member.member_vk.get(AlgId::ED25519).is_none()
        || member.member_vk.get(AlgId::ML_DSA_65).is_none()
    {
        return Err("member verifying key must include Ed25519 and ML-DSA-65".to_string());
    }
    if view
        .ownership
        .is_deactivated_at(&member.id(), system_time_from_ms(joined_at))
    {
        return Err("the participant key was deactivated before joining".to_string());
    }
    let join_cfg = resolve_join_configuration(authority, view, certificate, board_params, owner_id)?;

    if certificate.token.is_some() || certificate.join_proof.is_some() {
        if !certificate.chain.is_empty() {
            return Err("a token join cannot carry an unused invite chain".to_string());
        }
        let token = certificate
            .token
            .as_ref()
            .ok_or("a token join needs its token record")?;
        let proof = certificate
            .join_proof
            .as_ref()
            .ok_or("a token join needs its join proof")?;
        if member.invited_by != member.id() {
            return Err("a token-joined member must be self-signed".to_string());
        }
        certificate
            .member
            .verify_signature_with_algs(&member.member_vk, &required)
            .map_err(|error| format!("invalid token-joined member signature: {error}"))?;
        if token.token.deleted {
            return Err("the invite token is deleted".to_string());
        }
        if token.token.verifying_key.get(AlgId::ED25519).is_none()
            || token.token.verifying_key.get(AlgId::ML_DSA_65).is_none()
        {
            return Err(
                "invite token verifying key must include Ed25519 and ML-DSA-65".to_string(),
            );
        }
        if token.token.id != proof.token_id {
            return Err("the join proof names another token".to_string());
        }
        if let Some(not_after) = token.token.not_after {
            if system_time_ms(not_after) < joined_at {
                return Err("the invite token had expired".to_string());
            }
        }
        if !view
            .roles
            .roles
            .iter()
            .any(|r| r.role.id == token.token.role_id && role_active_at(&r.role, joined_at))
        {
            return Err("the invite token grants a role that did not exist when joined".to_string());
        }
        proof
            .verify(
                &token.token.verifying_key,
                &join_message(&params.board_owner, &member.id()),
            )
            .map_err(|error| format!("invalid join proof: {error}"))?;

        let manager_at = system_time_from_ms(
            token
                .token
                .created_at
                .map(system_time_ms)
                .unwrap_or(joined_at),
        );
        let active_owner = authority.ownership.owner_at(board_params, manager_at);
        let signer = token.signer.unwrap_or(active_owner);
        let key = if signer == active_owner {
            authority
                .ownership
                .owner_key_at(view, board_params, manager_at)?
        } else {
            resolve_signer_key(view, board_params, &signer, token.signer_key.as_ref())?
        };
        token
            .verify_signature_with_algs(&key, &required)
            .map_err(|error| format!("invalid invite token signature: {error}"))?;
        verify_token_manager_for(authority, view, &signer, token, board_params, manager_at)?;
        verify_invite_join_credential(authority, member, joined_at, join_cfg, true)?;
        return Ok(());
    }

    if member.invited_by == member.id() {
        if let Some(open_join) = &member.open_join {
            if !certificate.chain.is_empty() {
                return Err("an open join cannot carry an unused invite chain".to_string());
            }
            certificate
                .member
                .verify_signature_with_algs(&member.member_vk, &required)
                .map_err(|error| format!("invalid open-joined participant signature: {error}"))?;
            let auth_cfg = join_cfg
                .ok_or("an open-joined participant requires an owner-signed board configuration")?;
            let cfg = &auth_cfg.configuration;
            let member_id = member.id();
            let verified = open_join.verify_open_join_admission(
                &params.board_owner,
                &member_id,
                cfg,
                certificate.grandfathered_proof.as_ref(),
            )?;
            if let Some(gk) = &verified.ghostkey {
                if is_ghostkey_banned(authority, &gk.fingerprint, member_id, joined_at) {
                    return Err("this GhostKey is banned from this board".to_string());
                }
            }
            if let Some(vpk) = &verified.viso_pk {
                if is_viso_pk_banned(authority, vpk, member_id, joined_at) {
                    return Err("this Viso identity is banned from this board".to_string());
                }
            }
            return Ok(());
        }
    }

    // Invite chain up to the owner.
    if certificate.chain.len() > MAX_JOIN_DEPTH {
        return Err("the invite chain is too deep".to_string());
    }
    let founding_owner_key = view.founding_owner_keys(board_params)?;
    let mut current = &certificate.member;
    let mut seen = HashSet::new();
    let mut used_chain_ids = HashSet::new();
    let joined_at_time = system_time_from_ms(joined_at);
    let current_owner = authority.ownership.owner_at(board_params, joined_at_time);
    let mut chain_verified = false;
    for _ in 0..MAX_JOIN_DEPTH {
        let current_member = &current.member;
        if current_member.owner_member_id != owner_id {
            return Err("the member record belongs to another board".to_string());
        }
        if current_member.member_vk.get(AlgId::ED25519).is_none()
            || current_member.member_vk.get(AlgId::ML_DSA_65).is_none()
        {
            return Err("member verifying key must include Ed25519 and ML-DSA-65".to_string());
        }
        let inviter = current_member.invited_by;
        if inviter == owner_id {
            current
                .verify_signature_with_algs(&founding_owner_key, &required)
                .map_err(|error| format!("invalid invite chain signature: {error}"))?;
            chain_verified = true;
            break;
        }
        if inviter == current_owner {
            current
                .verify_signature_with_algs(&owner_key, &required)
                .map_err(|error| format!("invalid invite chain signature: {error}"))?;
            chain_verified = true;
            break;
        }
        if let Some(hist_owner_key) = authority.ownership.owner_key_of(&inviter) {
            current
                .verify_signature_with_algs(&hist_owner_key, &required)
                .map_err(|error| format!("invalid invite chain signature: {error}"))?;
            chain_verified = true;
            break;
        }
        if !seen.insert(current_member.id()) {
            return Err("circular invite chain".to_string());
        }
        let parent = certificate
            .chain
            .iter()
            .find(|candidate| candidate.member.id() == inviter)
            .ok_or("the invite chain is incomplete")?;
        let parent_id = parent.member.id();
        if is_member_banned(authority, parent_id, joined_at) {
            return Err("an ancestor in the invite chain was banned".to_string());
        }
        if view.ownership.is_deactivated_at(&parent_id, joined_at_time) {
            return Err("an ancestor in the invite chain was deactivated".to_string());
        }
        if let Some(cred) = &parent.member.open_join {
            let verified = cred.verify_against_policy(&parent_id, 0, None, false)?;
            if let Some(gk) = &verified.ghostkey {
                if is_ghostkey_banned(authority, &gk.fingerprint, parent_id, joined_at) {
                    return Err("an ancestor GhostKey in the invite chain is banned".to_string());
                }
            }
            if let Some(vpk) = &verified.viso_pk {
                if is_viso_pk_banned(authority, vpk, parent_id, joined_at) {
                    return Err("an ancestor Viso identity in the invite chain is banned".to_string());
                }
            }
        }
        used_chain_ids.insert(parent_id);
        current
            .verify_signature_with_algs(&parent.member.member_vk, &required)
            .map_err(|error| format!("invalid invite chain signature: {error}"))?;
        current = parent;
    }
    if !chain_verified {
        return Err("the invite chain is too deep".to_string());
    }
    if certificate.chain.len() != used_chain_ids.len() {
        return Err("the invite chain contains unused or duplicate entries".to_string());
    }
    verify_invite_join_credential(authority, member, joined_at, join_cfg, false)?;
    Ok(())
}

pub(crate) fn verify_token_manager_for(
    authority: &TopicAuthorityV1,
    view: &ChatBoardStateV1,
    signer: &MemberId,
    token: &AuthorizedInviteToken,
    board_params: &ChatBoardParametersV1,
    at: SystemTime,
) -> Result<(), String> {
    let at_ms = system_time_ms(at);
    if view.ownership.is_deactivated_at(signer, at) {
        return Err("the invite token signer key was deactivated".to_string());
    }
    if *signer == authority.ownership.owner_at(board_params, at) {
        return Ok(());
    }
    if verify_owner_or_admin(view, board_params, signer, token.authority.as_deref(), at).is_ok()
        || is_owner_or_admin_at(view, board_params, signer, at_ms)
    {
        return Ok(());
    }
    if active_roles_of_at(&view.roles, signer, at_ms)
        .iter()
        .any(|role| role.can_manage_access)
    {
        return Ok(());
    }
    if let Some(proof) = token.authority.as_deref() {
        if let Some(grant) = proof.grant.as_ref() {
            if grant.role.role.can_manage_access
                && !grant.role.role.deleted
                && grant.assignment.assignment.member_id == *signer
                && grant.assignment.assignment.role_id == grant.role.role.id
                && !grant.assignment.assignment.revoked
            {
                if at != SystemTime::UNIX_EPOCH
                    && grant.role.role.signed_at != SystemTime::UNIX_EPOCH
                    && system_time_ms(grant.role.role.signed_at) > at_ms
                {
                    return Err("role definition is newer than the invite token".to_string());
                }
                if at != SystemTime::UNIX_EPOCH
                    && grant.assignment.assignment.signed_at != SystemTime::UNIX_EPOCH
                    && system_time_ms(grant.assignment.assignment.signed_at) > at_ms
                {
                    return Err("role assignment is newer than the invite token".to_string());
                }
                if view.roles.roles.iter().any(|current| {
                    current.role.id == grant.role.role.id
                        && (current.role.deleted || !current.role.can_manage_access)
                        && current.role.generation >= grant.role.role.generation
                        && (at == SystemTime::UNIX_EPOCH
                            || current.role.signed_at == SystemTime::UNIX_EPOCH
                            || system_time_ms(current.role.signed_at) <= at_ms)
                }) {
                    return Err(
                        "the invite token signer's role was deleted or revoked".to_string(),
                    );
                }
                if view.roles.assignments.iter().any(|current| {
                    current.assignment.role_id == grant.role.role.id
                        && current.assignment.member_id == *signer
                        && current.assignment.revoked
                        && current.assignment.generation >= grant.assignment.assignment.generation
                        && (at == SystemTime::UNIX_EPOCH
                            || current.assignment.signed_at == SystemTime::UNIX_EPOCH
                            || system_time_ms(current.assignment.signed_at) <= at_ms)
                }) {
                    return Err("the invite token signer's role assignment was revoked".to_string());
                }
                let required = view.required_sig_algs()?;
                let role_at = grant.role.role.signed_at;
                let role_owner = authority.ownership.owner_at(board_params, role_at);
                let role_signer = grant.role.signer.unwrap_or(role_owner);
                let role_key = if role_signer == role_owner {
                    authority.ownership.owner_key_at(view, board_params, role_at)?
                } else {
                    resolve_signer_key(
                        view,
                        board_params,
                        &role_signer,
                        grant.role.signer_key.as_ref(),
                    )?
                };
                grant.role.verify_signature_with_algs(&role_key, &required)?;
                verify_owner_or_admin(
                    view,
                    board_params,
                    &role_signer,
                    grant.role.authority.as_deref(),
                    role_at,
                )?;
                let assign_at = grant.assignment.assignment.signed_at;
                let assign_owner = authority.ownership.owner_at(board_params, assign_at);
                let assignment_signer = grant.assignment.signer.unwrap_or(assign_owner);
                let assignment_key = if assignment_signer == assign_owner {
                    authority
                        .ownership
                        .owner_key_at(view, board_params, assign_at)?
                } else {
                    resolve_signer_key(
                        view,
                        board_params,
                        &assignment_signer,
                        grant.assignment.signer_key.as_ref(),
                    )?
                };
                grant
                    .assignment
                    .verify_signature_with_algs(&assignment_key, &required)
                    .map_err(|error| format!("invalid role assignment signature: {error}"))?;
                let assign_at_ms = system_time_ms(assign_at);
                if !view.ownership.is_deactivated_at(&assignment_signer, assign_at)
                    && (verify_owner_or_admin(
                        view,
                        board_params,
                        &assignment_signer,
                        grant.assignment.authority.as_deref(),
                        assign_at,
                    )
                    .is_ok()
                        || is_owner_or_admin_at(view, board_params, &assignment_signer, assign_at_ms)
                        || active_roles_of_at(&view.roles, &assignment_signer, assign_at_ms)
                            .iter()
                            .any(|role| role.can_manage_access))
                {
                    return Ok(());
                }
            }
        }
    }
    Err("the invite token signer cannot manage access".to_string())
}

pub(crate) fn verify_authority_records(
    authority: &TopicAuthorityV1,
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
    params: &TopicParamsV1,
) -> Result<(), String> {
    if authority
        .ownership
        .transfers
        .iter()
        .any(|entry| !entry.succession_approvals.is_empty())
    {
        return Err(
            "emergency succession transfers cannot be verified in topic contracts without the full board admin set"
                .to_string(),
        );
    }
    authority.ownership.verify(view, board_params)?;
    authority.admins.verify(view, board_params)?;
    authority.roles.verify(view, board_params)?;
    authority.bans.verify(view, board_params)?;
    authority.ban_revocations.verify(view, board_params)?;
    authority.suspensions.verify(view, board_params)?;
    let required = view.required_sig_algs()?;
    if let Some(root) = &authority.root {
        if root.root.version != AUTHORITY_ROOT_VERSION {
            return Err("unsupported authority root version".to_string());
        }
        if let Some(last_transfer) = authority.ownership.transfers.last() {
            let last_transfer_ms = system_time_ms(last_transfer.transfer.transferred_at);
            if root.root.epoch < last_transfer_ms {
                return Err(
                    "authority root predates the latest ownership transfer".to_string(),
                );
            }
        }
        let owner_key = authority.ownership.owner_key_at(
            view,
            board_params,
            system_time_from_ms(root.root.epoch),
        )?;
        root.verify_for_board_with_algs(&board_params.owner, &owner_key, &required)?;
        let mut seen_members = HashSet::new();
        let mut proof_roles = RolesV1::default();
        let mut proof_bans = BansV1(Vec::new());
        let mut proof_revocations = BanRevocationsV1 {
            revocations: Vec::new(),
        };
        let mut proof_suspensions = SuspensionsV1 {
            suspensions: Vec::new(),
        };
        for proof in &authority.member_proofs {
            proof.verify(&root.root)?;
            if !seen_members.insert(proof.status.member_id()) {
                return Err("duplicate authority proof".to_string());
            }
            if !proof.status.roles.is_empty() || !proof.status.assignments.is_empty() {
                proof_roles = merge_roles(
                    &proof_roles,
                    &RolesV1 {
                        roles: proof.status.roles.clone(),
                        assignments: proof.status.assignments.clone(),
                    },
                );
            }
            if !proof.status.bans.is_empty() {
                proof_bans = merge_bans(&proof_bans, &BansV1(proof.status.bans.clone()));
            }
            if !proof.status.revocations.is_empty() {
                proof_revocations = merge_revocations(
                    &proof_revocations,
                    &BanRevocationsV1 {
                        revocations: proof.status.revocations.clone(),
                    },
                );
            }
            if !proof.status.suspensions.is_empty() {
                proof_suspensions = merge_suspensions(
                    &proof_suspensions,
                    &SuspensionsV1 {
                        suspensions: proof.status.suspensions.clone(),
                    },
                );
            }
        }
        proof_roles.verify(view, board_params)?;
        proof_bans.verify(view, board_params)?;
        proof_revocations.verify(view, board_params)?;
        proof_suspensions.verify(view, board_params)?;
    } else if !authority.member_proofs.is_empty() {
        return Err("member proofs require an authority root".to_string());
    }
    if authority.source_configuration.is_none() && authority.policy.is_none() {
        return Err("the topic has no policy".to_string());
    }
    if let Some(source) = &authority.source_configuration {
        verify_board_config_snapshot(
            authority,
            view,
            board_params,
            board_params.owner_id(),
            source,
        )?;
    }
    if let Some(witness) = &authority.edit_purge_witness {
        if witness.configuration.edit_history_policy != EditHistoryPolicy::PurgedOnNetwork {
            return Err("edit_purge_witness must carry PurgedOnNetwork policy".to_string());
        }
        verify_board_config_snapshot(
            authority,
            view,
            board_params,
            board_params.owner_id(),
            witness,
        )?;
    }
    if let Some(policy) = &authority.policy {
        if let Some(bound_owner) = policy.policy.board_owner {
            if bound_owner != params.board_owner {
                return Err("topic policy belongs to another board".to_string());
            }
        }
        if let Some(bound_topic) = policy.policy.topic_id {
            if bound_topic != MessageId::from_bytes(params.topic_id) {
                return Err("topic policy belongs to another topic".to_string());
            }
        }
        let at_ms = policy.policy.updated_at;
        let owner_key = authority.ownership.owner_key_at(
            view,
            board_params,
            system_time_from_ms(at_ms),
        )?;
        policy.verify_with_algs(&owner_key, MemberId::from(&owner_key), &required)?;
    }
    Ok(())
}

pub(crate) fn is_member_banned(
    authority: &TopicAuthorityV1,
    member: MemberId,
    at_ms: i64,
) -> bool {
    let proofs = if authority.root.is_some() {
        authority.member_proofs.as_slice()
    } else {
        &[]
    };
    let revoked: HashSet<_> = authority
        .ban_revocations
        .revocations
        .iter()
        .map(|revocation| revocation.revocation.ban_id.clone())
        .chain(
            proofs
                .iter()
                .flat_map(|proof| proof.status.revocations.iter())
                .map(|revocation| revocation.revocation.ban_id.clone()),
        )
        .collect();
    authority
        .bans
        .0
        .iter()
        .chain(proofs.iter().flat_map(|proof| proof.status.bans.iter()))
        .any(|ban| {
            if ban.ban.banned_user != member {
                return false;
            }
            let banned_at = system_time_ms(ban.ban.banned_at);
            let expired = ban
                .ban
                .expires_at
                .map(|expires| system_time_ms(expires) <= at_ms)
                .unwrap_or(false);
            banned_at <= at_ms && !expired && !revoked.contains(&ban.id())
        })
}

pub(crate) fn is_ghostkey_banned(
    authority: &TopicAuthorityV1,
    fingerprint: &[u8; 8],
    member_id: MemberId,
    joined_at: i64,
) -> bool {
    let proofs = if authority.root.is_some() {
        authority.member_proofs.as_slice()
    } else {
        &[]
    };
    let revoked: HashSet<_> = authority
        .ban_revocations
        .revocations
        .iter()
        .map(|revocation| revocation.revocation.ban_id.clone())
        .chain(
            proofs
                .iter()
                .flat_map(|proof| proof.status.revocations.iter())
                .map(|revocation| revocation.revocation.ban_id.clone()),
        )
        .collect();
    authority
        .bans
        .0
        .iter()
        .chain(proofs.iter().flat_map(|proof| proof.status.bans.iter()))
        .any(|ban| {
            if revoked.contains(&ban.id()) {
                return false;
            }
            let matches = ban.ban.banned_ghostkey_fingerprint.as_ref() == Some(fingerprint)
                || ban
                    .ban
                    .target_member
                    .as_ref()
                    .and_then(|m| m.member.open_join.as_ref())
                    .and_then(|oj| oj.ghostkey_fingerprint_if_valid())
                    .as_ref()
                    == Some(fingerprint);
            if !matches {
                return false;
            }
            let expired = ban
                .ban
                .expires_at
                .map(|expires| system_time_ms(expires) <= joined_at)
                .unwrap_or(false);
            if expired {
                return false;
            }
            if ban.ban.banned_user == member_id {
                let banned_at = system_time_ms(ban.ban.banned_at);
                banned_at <= joined_at
            } else {
                true
            }
        })
}

pub(crate) fn is_viso_pk_banned(
    authority: &TopicAuthorityV1,
    viso_pk: &Ed25519VerifyingKey,
    member_id: MemberId,
    joined_at: i64,
) -> bool {
    let proofs = if authority.root.is_some() {
        authority.member_proofs.as_slice()
    } else {
        &[]
    };
    let revoked: HashSet<_> = authority
        .ban_revocations
        .revocations
        .iter()
        .map(|revocation| revocation.revocation.ban_id.clone())
        .chain(
            proofs
                .iter()
                .flat_map(|proof| proof.status.revocations.iter())
                .map(|revocation| revocation.revocation.ban_id.clone()),
        )
        .collect();
    authority
        .bans
        .0
        .iter()
        .chain(proofs.iter().flat_map(|proof| proof.status.bans.iter()))
        .any(|ban| {
            if revoked.contains(&ban.id()) {
                return false;
            }
            let matches = ban.ban.banned_viso_pk.as_ref() == Some(viso_pk)
                || ban
                    .ban
                    .target_member
                    .as_ref()
                    .and_then(|m| m.member.open_join.as_ref())
                    .and_then(|oj| oj.viso_pk())
                    .as_ref()
                    == Some(viso_pk);
            if !matches {
                return false;
            }
            let expired = ban
                .ban
                .expires_at
                .map(|expires| system_time_ms(expires) <= joined_at)
                .unwrap_or(false);
            if expired {
                return false;
            }
            if ban.ban.banned_user == member_id {
                let banned_at = system_time_ms(ban.ban.banned_at);
                banned_at <= joined_at
            } else {
                true
            }
        })
}

pub(crate) fn is_participant_or_ancestor_banned(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    member: MemberId,
    at_ms: i64,
) -> bool {
    if is_member_banned(authority, member, at_ms) {
        return true;
    }
    let Some(participant) = participants.iter().find(|p| p.record.member_id == member) else {
        return false;
    };
    let cert = &participant.record.certificate;
    let check_open_join = |m: &fora_core::board_state::member::Member, id: MemberId| -> bool {
        let Some(oj) = &m.open_join else {
            return false;
        };
        if let Some(fp) = oj.ghostkey_fingerprint_if_valid() {
            if is_ghostkey_banned(authority, &fp, id, at_ms) {
                return true;
            }
        }
        if let Some(vpk) = oj.viso_pk() {
            if is_viso_pk_banned(authority, &vpk, id, at_ms) {
                return true;
            }
        }
        false
    };
    if check_open_join(&cert.member.member, member) {
        return true;
    }
    for anc in &cert.chain {
        let anc_id = anc.member.id();
        if is_member_banned(authority, anc_id, at_ms) || check_open_join(&anc.member, anc_id) {
            return true;
        }
    }
    false
}

/// Verify and cache per `MemberId` whether a participant carries a valid GhostKey
/// meeting the effective minimum USD threshold.
pub(crate) fn participant_has_valid_ghostkey_cached(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    member_id: MemberId,
    cache: &mut HashMap<MemberId, bool>,
) -> bool {
    if let Some(&cached) = cache.get(&member_id) {
        return cached;
    }
    let min_usd = authority.effective_ghostkey_bypass_min_usd();
    let valid = participants
        .iter()
        .find(|p| p.record.member_id == member_id)
        .and_then(|p| {
            p.record
                .certificate
                .member
                .member
                .open_join
                .as_ref()
                .and_then(|oj| oj.ghostkey.as_ref())
        })
        .is_some_and(|gk| gk.verify(&member_id).is_ok_and(|v| v.amount_usd >= min_usd));
    cache.insert(member_id, valid);
    valid
}

type SuspensionRank = (
    u64,
    std::cmp::Reverse<[u8; 32]>,
    std::cmp::Reverse<[u8; 32]>,
    std::cmp::Reverse<[u8; 32]>,
);

fn suspension_rank(entry: &AuthorizedSuspension) -> SuspensionRank {
    (
        entry.suspension.generation,
        std::cmp::Reverse(value_hash(&entry.suspension)),
        std::cmp::Reverse(sig_tie_hash(&entry.signature)),
        std::cmp::Reverse(value_hash(entry)),
    )
}

pub(crate) fn is_member_suspended(
    authority: &TopicAuthorityV1,
    member: MemberId,
    at_ms: i64,
) -> bool {
    let proofs = if authority.root.is_some() {
        authority.member_proofs.as_slice()
    } else {
        &[]
    };
    authority
        .suspensions
        .suspensions
        .iter()
        .chain(
            proofs
                .iter()
                .flat_map(|proof| proof.status.suspensions.iter()),
        )
        .filter(|entry| entry.suspension.target == member && entry.suspension.created_at <= at_ms)
        .max_by_key(|entry| suspension_rank(entry))
        .map(|entry| entry.suspension.until > at_ms)
        .unwrap_or(false)
}

pub(crate) fn post_cycle(
    posts: &BTreeMap<MessageId, AuthorizedTopicPostV1>,
    start: MessageId,
) -> bool {
    let mut seen = HashSet::new();
    let mut current = Some(start);
    for _ in 0..=MAX_POSTS {
        let Some(id) = current else {
            return false;
        };
        if !seen.insert(id) {
            return true;
        }
        current = posts.get(&id).and_then(|post| post.post.parent);
    }
    true
}

pub(crate) fn verify_owner_or_admin(
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    at: SystemTime,
) -> Result<(), String> {
    if view.ownership.is_deactivated_at(signer, at) {
        return Err("signer key was deactivated before this action".to_string());
    }
    if *signer == view.ownership.owner_at(board_params, at) {
        return Ok(());
    }
    let at_ms = system_time_ms(at);
    let revoked_at = |min_epoch: usize, min_gen: u64| {
        view.admin.revoked.iter().any(|revocation| {
            let rev_epoch = view.ownership.epoch_at(revocation.revocation.signed_at);
            revocation.id() == *signer
                && (rev_epoch, revocation.revocation.generation) >= (min_epoch, min_gen)
                && (at == SystemTime::UNIX_EPOCH
                    || revocation.revocation.signed_at == SystemTime::UNIX_EPOCH
                    || system_time_ms(revocation.revocation.signed_at) <= at_ms)
        })
    };
    if view.admin.admins.iter().any(|admin| {
        let grant_epoch = view.ownership.epoch_at(admin.admin.signed_at);
        let appointed = admin.admin.effective_appointed_at();
        admin.admin.id() == *signer
            && (appointed == SystemTime::UNIX_EPOCH || system_time_ms(appointed) <= at_ms)
            && !revoked_at(grant_epoch, admin.admin.generation)
    }) {
        return Ok(());
    }
    if at != SystemTime::UNIX_EPOCH
        && view.admin.revoked.iter().any(|rev| {
            rev.id() == *signer
                && rev.revocation.signed_at != SystemTime::UNIX_EPOCH
                && system_time_ms(rev.revocation.signed_at) > at_ms
                && rev
                    .revocation
                    .appointed_at
                    .is_some_and(|appointed| system_time_ms(appointed) <= at_ms)
        })
    {
        return Ok(());
    }
    if let Some(proof) = proof {
        if let Some(admin) = &proof.admin {
            let owner_key = view
                .ownership
                .owner_key_at(view, board_params, admin.admin.signed_at)?;
            let required = view.required_sig_algs()?;
            admin.verify_signature_with_algs(&owner_key, &required)?;
            let grant_epoch = view.ownership.epoch_at(admin.admin.signed_at);
            let appointed = admin.admin.effective_appointed_at();
            if admin.admin.id() == *signer
                && (appointed == SystemTime::UNIX_EPOCH || system_time_ms(appointed) <= at_ms)
                && !revoked_at(grant_epoch, admin.admin.generation)
            {
                return Ok(());
            }
        }
    }
    Err("signer is not the owner or an admin".to_string())
}

pub(crate) fn merge_edit_purge_witness(
    ownership: &OwnershipV1,
    winning_source: &Option<AuthorizedConfigurationV1>,
    left: &TopicAuthorityV1,
    right: &TopicAuthorityV1,
) -> Option<AuthorizedConfigurationV1> {
    if winning_source.as_ref().is_some_and(|cfg| {
        cfg.configuration.edit_history_policy == EditHistoryPolicy::PurgedOnNetwork
    }) {
        return None;
    }
    let mut best: Option<AuthorizedConfigurationV1> = None;
    for candidate in [
        &left.edit_purge_witness,
        &right.edit_purge_witness,
        &left.source_configuration,
        &right.source_configuration,
    ] {
        if let Some(cfg) = candidate {
            if cfg.configuration.edit_history_policy == EditHistoryPolicy::PurgedOnNetwork {
                best = merge_source_configuration(ownership, &best, &Some(cfg.clone()));
            }
        }
    }
    best
}

pub(crate) fn merge_authority(left: &TopicAuthorityV1, right: &TopicAuthorityV1) -> TopicAuthorityV1 {
    let ownership = merge_ownership(&left.ownership, &right.ownership);
    let policy = merge_policy(&ownership, &left.policy, &right.policy);
    let source_configuration = merge_source_configuration(
        &ownership,
        &left.source_configuration,
        &right.source_configuration,
    );
    let edit_purge_witness =
        merge_edit_purge_witness(&ownership, &source_configuration, left, right);
    let (root, member_proofs) = merge_authority_root(&ownership, left, right);
    let admins = merge_admins(&ownership, &left.admins, &right.admins);
    TopicAuthorityV1 {
        ownership,
        admins,
        roles: merge_roles(&left.roles, &right.roles),
        bans: merge_bans(&left.bans, &right.bans),
        ban_revocations: merge_revocations(
            &left.ban_revocations,
            &right.ban_revocations,
        ),
        suspensions: merge_suspensions(&left.suspensions, &right.suspensions),
        policy,
        source_configuration,
        edit_purge_witness,
        root,
        member_proofs,
    }
}

pub(crate) fn merge_authority_root(
    ownership: &OwnershipV1,
    left: &TopicAuthorityV1,
    right: &TopicAuthorityV1,
) -> (Option<AuthorizedAuthorityRootV1>, Vec<MemberStatusProofV1>) {
    let last_transfer_ms = ownership
        .transfers
        .last()
        .map(|t| system_time_ms(t.transfer.transferred_at));
    let left_root = left
        .root
        .as_ref()
        .filter(|r| last_transfer_ms.is_none_or(|ms| r.root.epoch >= ms));
    let right_root = right
        .root
        .as_ref()
        .filter(|r| last_transfer_ms.is_none_or(|ms| r.root.epoch >= ms));
    let root = match (left_root, right_root) {
        (None, None) => None,
        (Some(root), None) | (None, Some(root)) => Some(root.clone()),
        (Some(left), Some(right)) => {
            let left_rank = (
                left.root.epoch,
                std::cmp::Reverse(left.root.digest),
                std::cmp::Reverse(value_hash(&left.root)),
                std::cmp::Reverse(sig_tie_hash(&left.signature)),
                std::cmp::Reverse(value_hash(left)),
            );
            let right_rank = (
                right.root.epoch,
                std::cmp::Reverse(right.root.digest),
                std::cmp::Reverse(value_hash(&right.root)),
                std::cmp::Reverse(sig_tie_hash(&right.signature)),
                std::cmp::Reverse(value_hash(right)),
            );
            if right_rank > left_rank {
                Some(right.clone())
            } else {
                Some(left.clone())
            }
        }
    };
    let Some(root) = root else {
        return (None, Vec::new());
    };
    let mut proofs: BTreeMap<MemberId, MemberStatusProofV1> = BTreeMap::new();
    for proof in left
        .member_proofs
        .iter()
        .chain(right.member_proofs.iter())
    {
        if proof.verify(&root.root).is_ok() {
            let id = proof.status.member_id();
            match proofs.get(&id) {
                Some(existing) if value_hash(existing) <= value_hash(proof) => {}
                _ => {
                    proofs.insert(id, proof.clone());
                }
            }
        }
    }
    (Some(root), proofs.into_values().collect())
}

pub(crate) fn merge_policy(
    ownership: &OwnershipV1,
    left: &Option<AuthorizedTopicPolicyV1>,
    right: &Option<AuthorizedTopicPolicyV1>,
) -> Option<AuthorizedTopicPolicyV1> {
    match (left, right) {
        (None, other) | (other, None) => other.clone(),
        (Some(left), Some(right)) => {
            let left_rank = (
                ownership.epoch_at(system_time_from_ms(left.policy.updated_at)),
                left.policy.generation,
                left.policy.updated_at,
                std::cmp::Reverse(value_hash(&left.policy)),
                std::cmp::Reverse(sig_tie_hash(&left.signature)),
                std::cmp::Reverse(value_hash(left)),
            );
            let right_rank = (
                ownership.epoch_at(system_time_from_ms(right.policy.updated_at)),
                right.policy.generation,
                right.policy.updated_at,
                std::cmp::Reverse(value_hash(&right.policy)),
                std::cmp::Reverse(sig_tie_hash(&right.signature)),
                std::cmp::Reverse(value_hash(right)),
            );
            if right_rank > left_rank {
                Some(right.clone())
            } else {
                Some(left.clone())
            }
        }
    }
}

pub(crate) fn merge_source_configuration(
    ownership: &OwnershipV1,
    left: &Option<AuthorizedConfigurationV1>,
    right: &Option<AuthorizedConfigurationV1>,
) -> Option<AuthorizedConfigurationV1> {
    match (left, right) {
        (None, other) | (other, None) => other.clone(),
        (Some(left), Some(right)) => {
            let left_rank = (
                ownership.epoch_at(left.configuration.updated_at),
                left.configuration.configuration_version,
                system_time_ms(left.configuration.updated_at),
                std::cmp::Reverse(value_hash(&left.configuration)),
                std::cmp::Reverse(sig_tie_hash(&left.signature)),
                std::cmp::Reverse(value_hash(left)),
            );
            let right_rank = (
                ownership.epoch_at(right.configuration.updated_at),
                right.configuration.configuration_version,
                system_time_ms(right.configuration.updated_at),
                std::cmp::Reverse(value_hash(&right.configuration)),
                std::cmp::Reverse(sig_tie_hash(&right.signature)),
                std::cmp::Reverse(value_hash(right)),
            );
            if right_rank > left_rank {
                Some(right.clone())
            } else {
                Some(left.clone())
            }
        }
    }
}

pub(crate) fn merge_ownership(left: &OwnershipV1, right: &OwnershipV1) -> OwnershipV1 {
    let mut transfers: BTreeMap<u64, fora_core::board_state::ownership::AuthorizedOwnerTransfer> =
        BTreeMap::new();
    for entry in left.transfers.iter().chain(right.transfers.iter()) {
        let generation = entry.transfer.generation;
        match transfers.get(&generation) {
            Some(existing)
                if (
                    value_hash(&existing.transfer),
                    sig_tie_hash(&existing.signature),
                    value_hash(existing),
                ) <= (
                    value_hash(&entry.transfer),
                    sig_tie_hash(&entry.signature),
                    value_hash(entry),
                ) => {}
            _ => {
                transfers.insert(generation, entry.clone());
            }
        }
    }
    let mut deactivations: BTreeMap<
        (MemberId, u64),
        fora_core::board_state::ownership::AuthorizedKeyDeactivation,
    > = BTreeMap::new();
    for entry in left.deactivations.iter().chain(right.deactivations.iter()) {
        let key = (entry.deactivation.member, entry.deactivation.generation);
        match deactivations.get(&key) {
            Some(existing)
                if (
                    value_hash(&existing.deactivation),
                    sig_tie_hash(&existing.signature),
                    value_hash(existing),
                ) <= (
                    value_hash(&entry.deactivation),
                    sig_tie_hash(&entry.signature),
                    value_hash(entry),
                ) => {}
            _ => {
                deactivations.insert(key, entry.clone());
            }
        }
    }
    OwnershipV1 {
        transfers: transfers.into_values().collect(),
        deactivations: deactivations.into_values().collect(),
        succession_votes: Vec::new(),
    }
}

pub(crate) fn merge_admins(
    ownership: &OwnershipV1,
    left: &AdminsV1,
    right: &AdminsV1,
) -> AdminsV1 {
    let mut grants: BTreeMap<MemberId, AuthorizedAdmin> = BTreeMap::new();
    for admin in left.admins.iter().chain(right.admins.iter()) {
        let id = admin.admin.id();
        let incoming_rank = (
            ownership.epoch_at(admin.admin.signed_at),
            admin.admin.generation,
            std::cmp::Reverse(value_hash(&admin.admin)),
            std::cmp::Reverse(sig_tie_hash(&admin.signature)),
            std::cmp::Reverse(value_hash(admin)),
        );
        match grants.get(&id) {
            Some(existing) => {
                let existing_rank = (
                    ownership.epoch_at(existing.admin.signed_at),
                    existing.admin.generation,
                    std::cmp::Reverse(value_hash(&existing.admin)),
                    std::cmp::Reverse(sig_tie_hash(&existing.signature)),
                    std::cmp::Reverse(value_hash(existing)),
                );
                if incoming_rank > existing_rank {
                    grants.insert(id, admin.clone());
                }
            }
            None => {
                grants.insert(id, admin.clone());
            }
        }
    }
    let mut revocations: BTreeMap<
        MemberId,
        fora_core::board_state::admin::AuthorizedAdminRevocation,
    > = BTreeMap::new();
    for revocation in left.revoked.iter().chain(right.revoked.iter()) {
        let id = revocation.id();
        let incoming_rank = (
            ownership.epoch_at(revocation.revocation.signed_at),
            revocation.revocation.generation,
            std::cmp::Reverse(value_hash(&revocation.revocation)),
            std::cmp::Reverse(sig_tie_hash(&revocation.signature)),
            std::cmp::Reverse(value_hash(revocation)),
        );
        match revocations.get(&id) {
            Some(existing) => {
                let existing_rank = (
                    ownership.epoch_at(existing.revocation.signed_at),
                    existing.revocation.generation,
                    std::cmp::Reverse(value_hash(&existing.revocation)),
                    std::cmp::Reverse(sig_tie_hash(&existing.signature)),
                    std::cmp::Reverse(value_hash(existing)),
                );
                if incoming_rank > existing_rank {
                    revocations.insert(id, revocation.clone());
                }
            }
            None => {
                revocations.insert(id, revocation.clone());
            }
        }
    }
    let mut admins = AdminsV1::default();
    let mut seen_ids: HashSet<MemberId> = HashSet::with_capacity(grants.len() + revocations.len());
    for (id, grant) in grants {
        seen_ids.insert(id);
        match revocations.get(&id) {
            Some(revocation)
                if (
                    ownership.epoch_at(revocation.revocation.signed_at),
                    revocation.revocation.generation,
                ) >= (
                    ownership.epoch_at(grant.admin.signed_at),
                    grant.admin.generation,
                ) =>
            {
                admins.revoked.push(revocation.clone());
            }
            _ => admins.admins.push(grant),
        }
    }
    for (id, revocation) in revocations {
        if !seen_ids.contains(&id) {
            admins.revoked.push(revocation);
        }
    }
    admins.admins.compact_sort_by_key(|entry| entry.admin.id());
    admins.revoked.compact_sort_by_key(|entry| entry.id());
    admins
}

pub(crate) fn merge_roles(left: &RolesV1, right: &RolesV1) -> RolesV1 {
    let mut roles: BTreeMap<RoleId, AuthorizedRole> = BTreeMap::new();
    for role in left.roles.iter().chain(right.roles.iter()) {
        let id = role.role.id;
        let incoming_rank = (
            role.role.generation,
            role.role.deleted,
            std::cmp::Reverse(value_hash(&role.role)),
            std::cmp::Reverse(sig_tie_hash(&role.signature)),
            std::cmp::Reverse(value_hash(role)),
        );
        match roles.get(&id) {
            Some(existing) => {
                let existing_rank = (
                    existing.role.generation,
                    existing.role.deleted,
                    std::cmp::Reverse(value_hash(&existing.role)),
                    std::cmp::Reverse(sig_tie_hash(&existing.signature)),
                    std::cmp::Reverse(value_hash(existing)),
                );
                if incoming_rank > existing_rank {
                    roles.insert(id, role.clone());
                }
            }
            None => {
                roles.insert(id, role.clone());
            }
        }
    }
    let mut assignments: BTreeMap<(RoleId, MemberId), AuthorizedRoleAssignment> = BTreeMap::new();
    for assignment in left.assignments.iter().chain(right.assignments.iter()) {
        let key = (
            assignment.assignment.role_id,
            assignment.assignment.member_id,
        );
        let incoming_rank = (
            assignment.assignment.generation,
            assignment.assignment.revoked,
            std::cmp::Reverse(value_hash(&assignment.assignment)),
            std::cmp::Reverse(sig_tie_hash(&assignment.signature)),
            std::cmp::Reverse(value_hash(assignment)),
        );
        match assignments.get(&key) {
            Some(existing) => {
                let existing_rank = (
                    existing.assignment.generation,
                    existing.assignment.revoked,
                    std::cmp::Reverse(value_hash(&existing.assignment)),
                    std::cmp::Reverse(sig_tie_hash(&existing.signature)),
                    std::cmp::Reverse(value_hash(existing)),
                );
                if incoming_rank > existing_rank {
                    assignments.insert(key, assignment.clone());
                }
            }
            None => {
                assignments.insert(key, assignment.clone());
            }
        }
    }
    RolesV1 {
        roles: roles.into_values().collect(),
        assignments: assignments.into_values().collect(),
    }
}

type BanTieKey = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);

fn ban_tie_key(ban: &fora_core::board_state::ban::AuthorizedUserBan) -> BanTieKey {
    (
        value_hash(&ban.ban),
        ban.banned_by.0 .0,
        sig_tie_hash(&ban.signature),
        value_hash(ban),
    )
}

pub(crate) fn merge_bans(left: &BansV1, right: &BansV1) -> BansV1 {
    let mut bans: BTreeMap<_, fora_core::board_state::ban::AuthorizedUserBan> = BTreeMap::new();
    for ban in left.0.iter().chain(right.0.iter()) {
        let id = ban.id();
        match bans.get(&id) {
            Some(existing) if ban_tie_key(existing) <= ban_tie_key(ban) => {}
            _ => {
                bans.insert(id, ban.clone());
            }
        }
    }
    BansV1(bans.into_values().collect())
}

type RevocationTieKey = (i64, [u8; 32], Option<[u8; 32]>, [u8; 32], [u8; 32]);

fn revocation_tie_key(
    entry: &fora_core::board_state::ban::AuthorizedBanRevocation,
) -> RevocationTieKey {
    (
        system_time_ms(entry.revocation.revoked_at),
        entry.revocation.banned_user.0 .0,
        entry.signer.map(|m| m.0 .0),
        sig_tie_hash(&entry.signature),
        value_hash(entry),
    )
}

pub(crate) fn merge_revocations(
    left: &BanRevocationsV1,
    right: &BanRevocationsV1,
) -> BanRevocationsV1 {
    let mut revocations: BTreeMap<_, fora_core::board_state::ban::AuthorizedBanRevocation> =
        BTreeMap::new();
    for entry in left.revocations.iter().chain(right.revocations.iter()) {
        let id = entry.revocation.ban_id.clone();
        match revocations.get(&id) {
            Some(existing) if revocation_tie_key(existing) <= revocation_tie_key(entry) => {}
            _ => {
                revocations.insert(id, entry.clone());
            }
        }
    }
    BanRevocationsV1 {
        revocations: revocations.into_values().collect(),
    }
}

pub(crate) fn merge_suspensions(left: &SuspensionsV1, right: &SuspensionsV1) -> SuspensionsV1 {
    let mut suspensions: BTreeMap<MemberId, AuthorizedSuspension> = BTreeMap::new();
    for entry in left.suspensions.iter().chain(right.suspensions.iter()) {
        let target = entry.suspension.target;
        match suspensions.get(&target) {
            Some(existing) if suspension_rank(existing) >= suspension_rank(entry) => {}
            _ => {
                suspensions.insert(target, entry.clone());
            }
        }
    }
    SuspensionsV1 {
        suspensions: suspensions.into_values().collect(),
    }
}

fn participant_has_ghostkey(p: &AuthorizedParticipantV1) -> bool {
    p.record
        .certificate
        .member
        .member
        .open_join
        .as_ref()
        .and_then(|oj| oj.ghostkey.as_ref())
        .is_some()
}

pub(crate) fn merge_participant(
    participants: &mut Vec<AuthorizedParticipantV1>,
    incoming: &AuthorizedParticipantV1,
) -> bool {
    if let Some(existing) = participants
        .iter_mut()
        .find(|entry| entry.record.member_id == incoming.record.member_id)
    {
        if existing == incoming {
            return false;
        }
        let incoming_key = (
            !participant_has_ghostkey(incoming),
            incoming.record.joined_at,
            incoming.hash(),
            value_hash(incoming),
        );
        let existing_key = (
            !participant_has_ghostkey(existing),
            existing.record.joined_at,
            existing.hash(),
            value_hash(existing),
        );
        if incoming_key < existing_key {
            *existing = incoming.clone();
            return true;
        }
        false
    } else {
        participants.push(incoming.clone());
        false
    }
}

pub(crate) fn merge_action(
    actions: &mut Vec<AuthorizedTopicActionV1>,
    incoming: &AuthorizedTopicActionV1,
) {
    let id = incoming.id();
    if let Some(existing) = actions.iter_mut().find(|entry| entry.id() == id) {
        let incoming_key = (
            incoming.authority.is_some(),
            incoming.signer_key.is_some(),
            sig_tie_hash(&incoming.signature),
            value_hash(incoming),
        );
        let existing_key = (
            existing.authority.is_some(),
            existing.signer_key.is_some(),
            sig_tie_hash(&existing.signature),
            value_hash(existing),
        );
        if incoming_key < existing_key {
            *existing = incoming.clone();
        }
    } else {
        actions.push(incoming.clone());
    }
}

pub(crate) fn trust_tie_hash(entry: &AuthorizedTrustV1) -> [u8; 32] {
    value_hash(&(&entry.trust, sig_tie_hash(&entry.signature)))
}

pub(crate) fn trust_tie_u64(entry: &AuthorizedTrustV1) -> u64 {
    hash_prefix_bytes(trust_tie_hash(entry))
}

pub(crate) fn merge_trust(trust: &mut Vec<AuthorizedTrustV1>, incoming: &AuthorizedTrustV1) {
    if let Some(existing) = trust
        .iter_mut()
        .find(|entry| entry.trust.member_id == incoming.trust.member_id)
    {
        let replace = incoming.trust.generation > existing.trust.generation
            || (incoming.trust.generation == existing.trust.generation
                && !incoming.trust.trusted
                && existing.trust.trusted)
            || (incoming.trust.generation == existing.trust.generation
                && incoming.trust.trusted == existing.trust.trusted
                && trust_tie_hash(incoming) < trust_tie_hash(existing));
        if replace {
            *existing = incoming.clone();
        }
    } else {
        trust.push(incoming.clone());
    }
}

pub(crate) fn approval_tie_hash(entry: &AuthorizedTopicApprovalV1) -> [u8; 32] {
    value_hash(&(&entry.approval, sig_tie_hash(&entry.signature)))
}

pub(crate) fn approval_tie_u64(entry: &AuthorizedTopicApprovalV1) -> u64 {
    hash_prefix_bytes(approval_tie_hash(entry))
}

pub(crate) fn merge_approval(
    approvals: &mut Vec<AuthorizedTopicApprovalV1>,
    incoming: &AuthorizedTopicApprovalV1,
) {
    if let Some(existing) = approvals
        .iter_mut()
        .find(|entry| entry.approval.target == incoming.approval.target)
    {
        let replace = incoming.approval.generation > existing.approval.generation
            || (incoming.approval.generation == existing.approval.generation
                && !incoming.approval.approved
                && existing.approval.approved)
            || (incoming.approval.generation == existing.approval.generation
                && incoming.approval.approved == existing.approval.approved
                && approval_tie_hash(incoming) < approval_tie_hash(existing));
        if replace {
            *existing = incoming.clone();
        }
    } else {
        approvals.push(incoming.clone());
    }
}

pub(crate) fn hash_prefix_bytes(digest: [u8; 32]) -> u64 {
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

pub(crate) fn verify_posts_rate_limit_state(
    authority: &TopicAuthorityV1,
    posts: &BTreeMap<MessageId, AuthorizedTopicPostV1>,
) -> Result<(), String> {
    let policy = authority.policy();
    if policy.max_posts_per_window == 0 || policy.rate_window_ms == 0 {
        return Ok(());
    }
    let window = policy.rate_window_ms.min(i64::MAX as u64) as i64;
    let limit = policy.max_posts_per_window as usize;
    let mut by_author: BTreeMap<MemberId, Vec<i64>> = BTreeMap::new();
    for post in posts.values() {
        if !post.is_erased() && policy_applies_at(&policy, post.post.created_at) {
            by_author
                .entry(post.post.author)
                .or_default()
                .push(post.post.created_at);
        }
    }
    for times in by_author.values() {
        if fora_core::board_state::rate_limit::exceeds_window(times, window, limit) {
            return Err("the author exceeded the topic rate limit".to_string());
        }
    }
    Ok(())
}

pub(crate) fn enforce_posts_rate_limit_and_cap(
    authority: &TopicAuthorityV1,
    posts: &mut BTreeMap<MessageId, AuthorizedTopicPostV1>,
    max_posts: usize,
) {
    let policy = authority.policy();
    let window = policy.rate_window_ms.min(i64::MAX as u64) as i64;
    let limit = policy.max_posts_per_window as usize;

    if limit > 0 && window > 0 {
        let mut by_author: BTreeMap<MemberId, Vec<(MessageId, AuthorizedTopicPostV1)>> =
            BTreeMap::new();
        let mut kept: BTreeMap<MessageId, AuthorizedTopicPostV1> = BTreeMap::new();
        for (id, post) in std::mem::take(posts) {
            if !post.is_erased() && policy_applies_at(&policy, post.post.created_at) {
                by_author.entry(post.post.author).or_default().push((id, post));
            } else {
                kept.insert(id, post);
            }
        }
        for mut list in by_author.into_values() {
            list.compact_sort_by_key(|(id, post)| (post.post.created_at, *id));
            let mut accepted_times: Vec<i64> = Vec::new();
            for (id, post) in list {
                let t = post.post.created_at;
                let in_window = accepted_times
                    .iter()
                    .filter(|&&prev| t.saturating_sub(prev) < window)
                    .count();
                if in_window < limit {
                    accepted_times.push(t);
                    kept.insert(id, post);
                }
            }
        }
        *posts = kept;
    }

    if posts.len() > max_posts {
        let mut ranked: Vec<(i64, MessageId)> = posts
            .iter()
            .map(|(id, post)| (post.post.created_at, *id))
            .collect();
        ranked.compact_sort();
        let keep_ids: HashSet<MessageId> = ranked
            .into_iter()
            .take(max_posts)
            .map(|(_, id)| id)
            .collect();
        posts.retain(|id, _| keep_ids.contains(id));
    }

    // Drop any posts whose parent was trimmed so parent references stay valid.
    loop {
        let before = posts.len();
        let live: HashSet<MessageId> = posts.keys().copied().collect();
        posts.retain(|_, post| post.post.parent.is_none_or(|p| live.contains(&p)));
        if posts.len() == before {
            break;
        }
    }
}

pub(crate) enum MoveSnapshotPayload {
    Authorized(AuthorizedSectionSnapshotV1),
    LegacyRaw(SectionSnapshotV1),
}

impl MoveSnapshotPayload {
    pub(crate) fn snapshot(&self) -> &SectionSnapshotV1 {
        match self {
            Self::Authorized(auth) => &auth.snapshot,
            Self::LegacyRaw(snap) => snap,
        }
    }
}

pub(crate) fn decode_move_snapshot(
    payload: &fora_core::board_state::privacy::SealedBytes,
) -> Result<MoveSnapshotPayload, String> {
    let fora_core::board_state::privacy::SealedBytes::Public { value } = payload else {
        return Err("a section move payload must be public".to_string());
    };
    if let Ok(auth) =
        fora_core::cbor_de::decode_slice::<AuthorizedSectionSnapshotV1>(value.as_slice())
    {
        return Ok(MoveSnapshotPayload::Authorized(auth));
    }
    let raw: SectionSnapshotV1 = fora_core::cbor_de::decode_slice(value.as_slice())
        .map_err(|error| format!("decode section move: {error}"))?;
    Ok(MoveSnapshotPayload::LegacyRaw(raw))
}

pub(crate) fn verify_authorized_section_snapshot(
    snapshot: &AuthorizedSectionSnapshotV1,
    header_id: MessageId,
    authority: &TopicAuthorityV1,
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    if !snapshot.snapshot.chain.contains(&snapshot.snapshot.section) {
        return Err("section snapshot chain does not include the section".to_string());
    }
    if snapshot.snapshot.chain.len() > MAX_JOIN_DEPTH {
        return Err("section snapshot chain is too deep".to_string());
    }
    if snapshot.snapshot.section == header_id {
        return Err("a topic cannot be its own section".to_string());
    }
    let snap_at = system_time_from_ms(snapshot.snapshot.signed_at);
    let active_owner = authority.ownership.owner_at(board_params, snap_at);
    let signer = snapshot.signer.unwrap_or(active_owner);
    let key = if signer == active_owner {
        authority
            .ownership
            .owner_key_at(view, board_params, snap_at)?
    } else {
        resolve_signer_key(view, board_params, &signer, snapshot.signer_key.as_ref())?
    };
    let required = view.required_sig_algs()?;
    verify_topic_struct_with_algs(&snapshot.snapshot, &snapshot.signature, &key, &required)
        .map_err(|error| format!("invalid section snapshot signature: {error}"))?;
    verify_owner_or_admin(
        view,
        board_params,
        &signer,
        snapshot.authority.as_deref(),
        snap_at,
    )?;
    Ok(())
}

pub(crate) fn enforce_participants_cap(
    participants: &mut Vec<AuthorizedParticipantV1>,
    core_protected: &HashSet<MemberId>,
    secondary_protected: &HashSet<MemberId>,
    max_participants: usize,
) {
    if participants.len() <= max_participants {
        return;
    }
    participants.compact_sort_by_key(|p| {
        let tier: u8 = if core_protected.contains(&p.record.member_id) {
            0
        } else if secondary_protected.contains(&p.record.member_id) {
            1
        } else {
            2
        };
        (tier, p.record.joined_at, p.record.member_id)
    });
    participants.truncate(max_participants);
}

const MAX_EDITS_PER_TARGET: usize = 4;
const MAX_POW_UPDATES_PER_TARGET: usize = 16;
const MAX_MOVES_PER_TARGET: usize = 16;
const MAX_REACTIONS_PER_MEMBER_TARGET: usize = 16;

#[derive(Hash, PartialEq, Eq)]
enum ActionBucket {
    SingleKind(MessageId, TopicActionKind),
    Vote(MessageId, MemberId),
    Edits(MessageId, TopicActionKind),
    PowUpdates(MessageId),
    Moves(MessageId),
    Reactions(MessageId, MemberId),
}

fn action_bucket_and_cap(entry: &AuthorizedTopicActionV1) -> (ActionBucket, usize) {
    let target = entry.action.target;
    let kind = entry.action.kind;
    match kind {
        TopicActionKind::Edit | TopicActionKind::EditPoll => {
            (ActionBucket::Edits(target, kind), MAX_EDITS_PER_TARGET)
        }
        TopicActionKind::SetPostPow => (ActionBucket::PowUpdates(target), MAX_POW_UPDATES_PER_TARGET),
        TopicActionKind::Move => (ActionBucket::Moves(target), MAX_MOVES_PER_TARGET),
        TopicActionKind::React | TopicActionKind::Unreact => (
            ActionBucket::Reactions(target, entry.action.signer),
            MAX_REACTIONS_PER_MEMBER_TARGET,
        ),
        TopicActionKind::Vote => (ActionBucket::Vote(target, entry.action.signer), 1),
        _ => (ActionBucket::SingleKind(target, kind), 1),
    }
}

pub(crate) fn actions_would_compact(
    actions: &[AuthorizedTopicActionV1],
    max_actions: usize,
) -> bool {
    if actions.len() > max_actions {
        return true;
    }
    let mut counts: HashMap<ActionBucket, usize> = HashMap::with_capacity(actions.len());
    for entry in actions {
        let (bucket, cap) = action_bucket_and_cap(entry);
        let count = counts.entry(bucket).or_insert(0);
        *count += 1;
        if *count > cap {
            return true;
        }
    }
    false
}

fn action_priority(
    entry: &AuthorizedTopicActionV1,
    target_authors: &HashMap<MessageId, MemberId>,
) -> u8 {
    match entry.action.kind {
        TopicActionKind::Purge => 3,
        TopicActionKind::React | TopicActionKind::Unreact | TopicActionKind::Vote => 0,
        TopicActionKind::Edit
        | TopicActionKind::EditPoll
        | TopicActionKind::Delete
        | TopicActionKind::SetPostPow => {
            if target_authors.get(&entry.action.target) == Some(&entry.action.signer) {
                1
            } else {
                2
            }
        }
        _ => 2,
    }
}

pub(crate) fn enforce_actions_cap(
    actions: &mut Vec<AuthorizedTopicActionV1>,
    target_authors: &HashMap<MessageId, MemberId>,
    max_actions: usize,
) {
    if !actions_would_compact(actions, max_actions) {
        return;
    }
    // Step 1: Deterministic per-bucket compaction so repeated edits, votes,
    // reactions, or superseded flags on one target cannot exhaust the global cap.
    let mut buckets: HashMap<ActionBucket, (usize, Vec<AuthorizedTopicActionV1>)> = HashMap::new();
    for entry in std::mem::take(actions) {
        let (bucket, cap) = action_bucket_and_cap(&entry);
        buckets
            .entry(bucket)
            .or_insert_with(|| (cap, Vec::new()))
            .1
            .push(entry);
    }
    let mut compacted = Vec::new();
    for (bucket, (cap, mut list)) in buckets {
        if list.len() > cap {
            match bucket {
                ActionBucket::PowUpdates(_) => {
                    list.compact_sort_by_cached_key(|a| {
                        let is_mod_override =
                            target_authors.get(&a.action.target) != Some(&a.action.signer);
                        (
                            std::cmp::Reverse(is_mod_override),
                            std::cmp::Reverse(a.action.created_at),
                            std::cmp::Reverse(a.action.generation),
                            a.id(),
                            sig_tie_hash(&a.signature),
                        )
                    });
                }
                ActionBucket::Moves(_) => {
                    list.compact_sort_by_cached_key(|a| {
                        (
                            std::cmp::Reverse(a.action.generation),
                            std::cmp::Reverse(a.action.created_at),
                            a.id(),
                            sig_tie_hash(&a.signature),
                        )
                    });
                }
                _ => {
                    list.compact_sort_by_cached_key(|a| {
                        (
                            std::cmp::Reverse(a.action.generation),
                            a.id(),
                            sig_tie_hash(&a.signature),
                        )
                    });
                }
            }
            list.truncate(cap);
        }
        compacted.extend(list);
    }

    // Step 2: Global priority-tiered cap. Purge (3) > Moderation/Governance (2) >
    // Author self-actions (1) > Engagement (0). Within the same tier, keep
    // earlier timestamps first so future-dated spam (created_at = i64::MAX) is
    // evicted first.
    if compacted.len() > max_actions {
        compacted.compact_sort_by_cached_key(|a| {
            (
                std::cmp::Reverse(action_priority(a, target_authors)),
                a.action.created_at,
                std::cmp::Reverse(a.action.generation),
                a.id(),
                sig_tie_hash(&a.signature),
            )
        });
        compacted.truncate(max_actions);
    }
    *actions = compacted;
}

pub(crate) fn enforce_approvals_cap(
    approvals: &mut Vec<AuthorizedTopicApprovalV1>,
    max_approvals: usize,
) {
    if approvals.len() <= max_approvals {
        return;
    }
    approvals.compact_sort_by(|a, b| {
        let a_key = (
            a.approval.created_at,
            a.approval.generation,
            std::cmp::Reverse(a.approval.target),
        );
        let b_key = (
            b.approval.created_at,
            b.approval.generation,
            std::cmp::Reverse(b.approval.target),
        );
        b_key.cmp(&a_key)
    });
    approvals.truncate(max_approvals);
}

pub(crate) fn verify_close_proof_authority(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
    params: &TopicParamsV1,
    proof: &AuthorizedTopicCloseV1,
    at_ms: i64,
) -> Result<(), String> {
    let required = view.required_sig_algs()?;
    proof.verify_signature_with_algs(&required)?;
    if proof.close.topic_id != params.topic_id || proof.close.part != params.part {
        return Err("topic close proof does not match parameters".to_string());
    }
    if proof.close.next_part != params.part + 1 || proof.close.next_part > crate::MAX_PARTS {
        return Err("topic close proof next_part is invalid".to_string());
    }
    let signer = proof.close.signer;
    if at_ms < 0 || at_ms == i64::MAX {
        return Err("topic close timestamp is out of range".to_string());
    }
    let at = system_time_from_ms(at_ms);
    if view.ownership.is_deactivated_at(&signer, at) {
        return Err("a deactivated key cannot close a topic part".to_string());
    }
    let owner_at = authority.ownership.owner_at(board_params, at);
    if signer == owner_at {
        let owner_key = authority.ownership.owner_key_at(view, board_params, at)?;
        if proof.signer_key != owner_key {
            return Err("topic close signer key does not match board owner".to_string());
        }
        return Ok(());
    }
    if is_owner_or_admin_at(view, board_params, &signer, at_ms) {
        return Ok(());
    }
    let participant = participants
        .iter()
        .find(|p| p.record.member_id == signer)
        .ok_or("topic close signer is not a board member")?;
    if participant.record.member_vk != proof.signer_key {
        return Err("topic close signer key does not match participant".to_string());
    }
    if is_participant_or_ancestor_banned(authority, participants, signer, at_ms)
        || is_member_suspended(authority, signer, at_ms)
    {
        return Err("a banned or suspended member cannot close a topic part".to_string());
    }
    Ok(())
}

pub(crate) fn merge_generation(
    left: &TopicGenerationV1,
    right: &TopicGenerationV1,
) -> TopicGenerationV1 {
    let close_proof = match (&left.close_proof, &right.close_proof) {
        (None, other) | (other, None) => other.clone(),
        (Some(l), Some(r)) => {
            if (value_hash(&r.close), sig_tie_hash(&r.signature))
                < (value_hash(&l.close), sig_tie_hash(&l.signature))
            {
                Some(r.clone())
            } else {
                Some(l.clone())
            }
        }
    };
    let key = |g: &TopicGenerationV1| {
        (
            g.part,
            g.next_part.unwrap_or(0),
            g.closed_at.is_some(),
            g.closed_at.map(std::cmp::Reverse),
            g.previous_hash,
        )
    };
    let mut chosen = if key(right) > key(left) {
        right.clone()
    } else {
        left.clone()
    };
    chosen.close_proof = close_proof;
    chosen
}

pub(crate) fn headers_same_identity(
    left: &AuthorizedTopicHeaderV1,
    right: &AuthorizedTopicHeaderV1,
) -> bool {
    left.header.topic_id == right.header.topic_id
        && left.header.author == right.header.author
        && left.header.author_key == right.header.author_key
        && left.header.section == right.header.section
        && left.header.section_chain == right.header.section_chain
        && left.header.auto_moderated == right.header.auto_moderated
        && left.header.initial_post_pow_bits == right.header.initial_post_pow_bits
        && left.header.post_pow_nonce == right.header.post_pow_nonce
        && left.header.created_at == right.header.created_at
        && left.header.nonce == right.header.nonce
        && left.signature == right.signature
}

pub(crate) fn merge_edit_erased_header(
    existing: &mut AuthorizedTopicHeaderV1,
    incoming: &AuthorizedTopicHeaderV1,
) {
    let erase_images = (existing.edit_history_erased && existing.header.images.is_empty())
        || (incoming.edit_history_erased && incoming.header.images.is_empty());
    let floor = existing
        .purged_edits_below_gen
        .max(incoming.purged_edits_below_gen);
    existing.erase_edit_history(erase_images, floor);
}

pub(crate) fn merge_post_entry(
    posts: &mut BTreeMap<MessageId, AuthorizedTopicPostV1>,
    post: &AuthorizedTopicPostV1,
) {
    let id = post.id();
    match posts.get_mut(&id) {
        Some(existing) => {
            let state_rank = |entry: &AuthorizedTopicPostV1| -> u8 {
                if entry.is_erased() {
                    2
                } else if entry.is_edit_history_erased() {
                    1
                } else {
                    0
                }
            };
            let lr = state_rank(existing);
            let rr = state_rank(post);
            match lr.cmp(&rr) {
                std::cmp::Ordering::Less => {
                    *existing = post.clone();
                }
                std::cmp::Ordering::Greater => {}
                std::cmp::Ordering::Equal => {
                    if lr == 1 {
                        // Both edit-history-erased: merge monotonically (cleared images wins,
                        // highest purged_edits_below_gen wins, deterministic tie-break).
                        let erase_images =
                            existing.post.images.is_empty() || post.post.images.is_empty();
                        let floor = existing
                            .purged_edits_below_gen
                            .max(post.purged_edits_below_gen);
                        if (post.hash(), sig_tie_hash(&post.signature))
                            < (existing.hash(), sig_tie_hash(&existing.signature))
                        {
                            *existing = post.clone();
                        }
                        existing.erase_edit_history(id, erase_images, floor);
                    } else if lr == 2 {
                        if existing.purged_id == post.purged_id
                            && (post.hash(), sig_tie_hash(&post.signature))
                                < (existing.hash(), sig_tie_hash(&existing.signature))
                        {
                            *existing = post.clone();
                        }
                    } else if (post.hash(), sig_tie_hash(&post.signature))
                        < (existing.hash(), sig_tie_hash(&existing.signature))
                    {
                        *existing = post.clone();
                    }
                }
            }
        }
        None => {
            posts.insert(id, post.clone());
        }
    }
}

pub(crate) fn resolve_author_key(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    author: MemberId,
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
    at: i64,
    params: &TopicParamsV1,
) -> Result<VerifyingKeySet, String> {
    let owner_at_key =
        authority
            .ownership
            .owner_key_at(view, board_params, system_time_from_ms(at))?;
    if author == MemberId::from(&owner_at_key) {
        return Ok(owner_at_key);
    }
    if author == params.owner_id() {
        return view.founding_owner_keys(board_params);
    }
    if let Some(participant) = participants
        .iter()
        .find(|p| p.record.member_id == author)
    {
        return Ok(participant.record.member_vk.clone());
    }
    resolve_signer_key(view, board_params, &author, None)
}

pub(crate) fn verify_trust_records(
    trust: &[AuthorizedTrustV1],
    participants: &[AuthorizedParticipantV1],
    section_chain_at: impl Fn(i64) -> Vec<SectionId>,
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    if trust.is_empty() {
        return Ok(());
    }
    let required = view.required_sig_algs()?;
    let participant_ids: HashSet<MemberId> = participants
        .iter()
        .map(|p| p.record.member_id)
        .collect();
    for entry in trust {
        if !participant_ids.contains(&entry.trust.member_id) {
            return Err("trust targets a non-participant".to_string());
        }
        if entry.trust.generation == 0 || entry.trust.generation == u64::MAX {
            return Err("trust generation is out of range".to_string());
        }
        if entry.trust.created_at < 0 || entry.trust.created_at == i64::MAX {
            return Err("trust timestamp is out of range".to_string());
        }
        let signer = entry.trust.signed_by;
        let key = resolve_signer_key(view, board_params, &signer, entry.signer_key.as_ref())?;
        verify_topic_struct_with_algs(&entry.trust, &entry.signature, &key, &required)
            .map_err(|error| format!("invalid trust signature: {error}"))?;
        let chain = section_chain_at(entry.trust.created_at);
        verify_moderation_authority(
            view,
            board_params,
            &signer,
            ModerationPower::Delete,
            &chain,
            entry.authority.as_deref(),
            system_time_from_ms(entry.trust.created_at),
        )?;
    }
    Ok(())
}

pub(crate) fn verify_approval_record_common(
    entry: &AuthorizedTopicApprovalV1,
    target_exists: bool,
    section_chain: &[SectionId],
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    let approval = &entry.approval;
    if !target_exists {
        return Err("approval targets a missing post".to_string());
    }
    if approval.generation == 0 || approval.generation == u64::MAX {
        return Err("approval generation is out of range".to_string());
    }
    if approval.created_at < 0 || approval.created_at == i64::MAX {
        return Err("approval timestamp is out of range".to_string());
    }
    if let Some(scope) = approval.scope {
        if !section_chain.contains(&scope) {
            return Err("approval scope is not the topic section".to_string());
        }
    }
    let signer = approval.signed_by;
    let key = resolve_signer_key(view, board_params, &signer, entry.signer_key.as_ref())?;
    let required = view.required_sig_algs()?;
    verify_topic_struct_with_algs(approval, &entry.signature, &key, &required)
        .map_err(|error| format!("invalid approval signature: {error}"))?;
    verify_moderation_authority(
        view,
        board_params,
        &signer,
        ModerationPower::Delete,
        section_chain,
        entry.authority.as_deref(),
        system_time_from_ms(approval.created_at),
    )?;
    Ok(())
}

pub(crate) fn normalize_participants(participants: &mut Vec<AuthorizedParticipantV1>) {
    let mut dedup = Vec::with_capacity(participants.len());
    for p in std::mem::take(participants) {
        merge_participant(&mut dedup, &p);
    }
    dedup.compact_sort_by_key(|p| p.record.member_id.0 .0);
    *participants = dedup;
}

pub(crate) fn normalize_trust(trust: &mut Vec<AuthorizedTrustV1>) {
    let mut dedup = Vec::with_capacity(trust.len());
    for t in std::mem::take(trust) {
        merge_trust(&mut dedup, &t);
    }
    dedup.compact_sort_by_key(|t| {
        (
            t.trust.member_id.0 .0,
            t.trust.generation,
            t.trust.signed_by.0 .0,
        )
    });
    *trust = dedup;
}

pub(crate) fn normalize_approvals(approvals: &mut Vec<AuthorizedTopicApprovalV1>) {
    let mut dedup = Vec::with_capacity(approvals.len());
    for a in std::mem::take(approvals) {
        merge_approval(&mut dedup, &a);
    }
    dedup.compact_sort_by_key(|a| {
        (
            a.approval.target.0 .0,
            a.approval.generation,
            a.approval.signed_by.0 .0,
        )
    });
    *approvals = dedup;
}

pub(crate) fn summarize_participants(
    participants: &[AuthorizedParticipantV1],
) -> BTreeMap<MemberId, [u8; 32]> {
    let mut map = BTreeMap::new();
    for participant in participants {
        map.insert(participant.record.member_id, participant.hash());
    }
    map
}

pub(crate) fn summarize_trust(
    trust: &[AuthorizedTrustV1],
) -> BTreeMap<MemberId, (u64, bool, u64)> {
    let mut map = BTreeMap::new();
    for entry in trust {
        let candidate = (
            entry.trust.generation,
            entry.trust.trusted,
            trust_tie_u64(entry),
        );
        let replace = match map.get(&entry.trust.member_id).copied() {
            None => true,
            Some((gen, trusted, tie)) => {
                candidate.0 > gen
                    || (candidate.0 == gen && !candidate.1 && trusted)
                    || (candidate.0 == gen && candidate.1 == trusted && candidate.2 < tie)
            }
        };
        if replace {
            map.insert(entry.trust.member_id, candidate);
        }
    }
    map
}

pub(crate) fn summarize_approvals(
    approvals: &[AuthorizedTopicApprovalV1],
) -> BTreeMap<MessageId, (u64, bool, u64)> {
    let mut map = BTreeMap::new();
    for entry in approvals {
        let candidate = (
            entry.approval.generation,
            entry.approval.approved,
            approval_tie_u64(entry),
        );
        let replace = match map.get(&entry.approval.target).copied() {
            None => true,
            Some((gen, approved, tie)) => {
                candidate.0 > gen
                    || (candidate.0 == gen && !candidate.1 && approved)
                    || (candidate.0 == gen && candidate.1 == approved && candidate.2 < tie)
            }
        };
        if replace {
            map.insert(entry.approval.target, candidate);
        }
    }
    map
}
