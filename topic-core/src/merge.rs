//! Verification and deterministic CRDT merge helpers for `plaza-topic`.

use crate::types::*;
use crate::{
    value_hash, AuthorizedAuthorityRootV1, MemberStatusProofV1, AUTHORITY_ROOT_VERSION,
    MAX_JOIN_DEPTH, MAX_POSTS, MAX_POST_BYTES,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use freenet_scaffold::ComposableState;
use fora_core::board_state::admin::{AdminsV1, AuthorizedAdmin};
use fora_core::board_state::ban::{BanRevocationsV1, BansV1};
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::invites::{join_message, AuthorizedInviteToken};
use fora_core::board_state::member::{AuthorizedMember, MemberId, MembersV1};
use fora_core::board_state::member_moderation::{AuthorizedSuspension, SuspensionsV1};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::ownership::OwnershipV1;
use fora_core::board_state::rate_limit::{system_time_from_ms, system_time_ms};
use fora_core::board_state::roles::{
    resolve_signer_key, AuthorityProof, AuthorizedRole, AuthorizedRoleAssignment, RoleId, RolesV1,
};
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::util::verify_struct;
use fora_core::ChatBoardStateV1;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::SystemTime;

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
    view.admin.revoked.iter().any(|rev| {
        rev.id() == *member
            && rev.revocation.signed_at != SystemTime::UNIX_EPOCH
            && system_time_ms(rev.revocation.signed_at) > at_ms
            && rev
                .revocation
                .appointed_at
                .is_none_or(|appointed| system_time_ms(appointed) <= at_ms)
    })
}

pub(crate) fn build_board_view(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    params: &TopicParamsV1,
) -> ChatBoardStateV1 {
    let mut configuration = Configuration::default();
    configuration.max_admins = 1_000_000;
    configuration.max_user_bans = 1_000_000;
    configuration.max_message_size = MAX_POST_BYTES;
    configuration.owner_member_id = params.owner_id();
    let dummy = SigningKey::from_bytes(&[0u8; 32]);
    let mut view = ChatBoardStateV1 {
        configuration: AuthorizedConfigurationV1::new(configuration, &dummy),
        ownership: authority.ownership.clone(),
        admin: authority.admins.clone(),
        roles: authority.roles.clone(),
        bans: authority.bans.clone(),
        ban_revocations: authority.ban_revocations.clone(),
        suspensions: authority.suspensions.clone(),
        ..Default::default()
    };
    let mut members: Vec<AuthorizedMember> = participants
        .iter()
        .map(|p| p.record.certificate.member.clone())
        .collect();
    if authority.root.is_some() {
        for proof in &authority.member_proofs {
            view.roles.roles.extend(proof.status.roles.iter().cloned());
            view.roles
                .assignments
                .extend(proof.status.assignments.iter().cloned());
            view.bans.0.extend(proof.status.bans.iter().cloned());
            view.ban_revocations
                .revocations
                .extend(proof.status.revocations.iter().cloned());
            view.suspensions
                .suspensions
                .extend(proof.status.suspensions.iter().cloned());
            members.push(proof.status.member.clone());
        }
    }
    let mut seen_members = HashSet::new();
    members.retain(|member| seen_members.insert(member.member.id()));
    view.members = MembersV1 { members };
    let mut seen_roles = HashSet::new();
    view.roles.roles.retain(|role| seen_roles.insert(role.role.id));
    let mut seen_assignments = HashSet::new();
    view.roles.assignments.retain(|assignment| {
        seen_assignments.insert((
            assignment.assignment.role_id,
            assignment.assignment.member_id,
            assignment.assignment.generation,
        ))
    });
    let mut seen_bans = HashSet::new();
    view.bans.0.retain(|ban| seen_bans.insert(ban.id()));
    let mut seen_revocations = HashSet::new();
    view.ban_revocations
        .revocations
        .retain(|revocation| seen_revocations.insert(revocation.revocation.ban_id.clone()));
    let mut seen_suspensions = HashSet::new();
    view.suspensions.suspensions.retain(|suspension| {
        seen_suspensions.insert((
            suspension.suspension.target,
            suspension.suspension.generation,
        ))
    });
    view
}

pub(crate) fn verify_participants_list(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    params: &TopicParamsV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    let mut ids = HashSet::new();
    let mut keys = HashSet::new();
    let mut cached_view: Option<ChatBoardStateV1> = None;
    for participant in participants {
        let record = &participant.record;
        if record.member_id != MemberId::from(&record.member_vk) {
            return Err("participant id does not match its key".to_string());
        }
        if record.certificate.member.member.id() != record.member_id {
            return Err("participant certificate is for another member".to_string());
        }
        if record.certificate.member.member.member_vk != record.member_vk {
            return Err("participant key does not match its certificate".to_string());
        }
        verify_struct(&record, &participant.signature, &record.member_vk)
            .map_err(|error| format!("invalid participant signature: {error}"))?;
        if !ids.insert(record.member_id) || !keys.insert(record.member_vk) {
            return Err("duplicate participant".to_string());
        }
        verify_participant_certificate(
            authority,
            participants,
            &mut cached_view,
            &record.certificate,
            record.joined_at,
            params,
            board_params,
        )?;
    }
    Ok(())
}

fn verify_board_config_snapshot(
    authority: &TopicAuthorityV1,
    board_params: &ChatBoardParametersV1,
    owner_id: MemberId,
    auth_cfg: &AuthorizedConfigurationV1,
) -> Result<(), String> {
    let cfg = &auth_cfg.configuration;
    if cfg.owner_member_id != owner_id {
        return Err("open-join configuration belongs to another board".to_string());
    }
    let cfg_owner_key = authority
        .ownership
        .owner_key_at(board_params, cfg.updated_at);
    auth_cfg
        .verify_signature(&cfg_owner_key)
        .map_err(|error| format!("invalid open-join configuration signature: {error}"))?;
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
    certificate: &'a ParticipantCertificateV1,
    board_params: &ChatBoardParametersV1,
    owner_id: MemberId,
) -> Result<Option<&'a AuthorizedConfigurationV1>, String> {
    let auth_cfg = authority.source_configuration.as_ref();
    let cert_cfg = certificate.board_config.as_ref();
    if let Some(c) = cert_cfg {
        verify_board_config_snapshot(authority, board_params, owner_id, c)?;
    }
    if let Some(a) = auth_cfg {
        verify_board_config_snapshot(authority, board_params, owner_id, a)?;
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
                &member.member_vk,
                min_bits,
                cfg.ghostkey_bypass_min_usd,
                require_gk_on_invite,
            )?;
            if let Some(gk) = &verified.ghostkey {
                if is_ghostkey_banned(authority, &gk.fingerprint, member.id(), joined_at) {
                    return Err("this GhostKey is banned from this board".to_string());
                }
            }
            if let Some(vpk) = &verified.viso_pk {
                if is_viso_pk_banned(authority, vpk, member.id(), joined_at) {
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
        let verified = cred.verify_against_policy(&member.member_vk, 0, None, false)?;
        if let Some(gk) = &verified.ghostkey {
            if is_ghostkey_banned(authority, &gk.fingerprint, member.id(), joined_at) {
                return Err("this GhostKey is banned from this board".to_string());
            }
        }
        if let Some(vpk) = &verified.viso_pk {
            if is_viso_pk_banned(authority, vpk, member.id(), joined_at) {
                return Err("this Viso identity is banned from this board".to_string());
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_participant_certificate(
    authority: &TopicAuthorityV1,
    participants: &[AuthorizedParticipantV1],
    cached_view: &mut Option<ChatBoardStateV1>,
    certificate: &ParticipantCertificateV1,
    joined_at: i64,
    params: &TopicParamsV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    let owner_id = params.owner_id();
    let owner_key = authority
        .ownership
        .owner_key_at(board_params, system_time_from_ms(joined_at));
    let member = &certificate.member.member;
    if member.owner_member_id != owner_id {
        return Err("the member record belongs to another board".to_string());
    }
    let join_cfg = resolve_join_configuration(authority, certificate, board_params, owner_id)?;

    if certificate.token.is_some() || certificate.join_proof.is_some() {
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
            .verify_signature(&member.member_vk)
            .map_err(|error| format!("invalid token-joined member signature: {error}"))?;
        if token.token.deleted {
            return Err("the invite token is deleted".to_string());
        }
        if token.token.id != proof.token_id {
            return Err("the join proof names another token".to_string());
        }
        if let Some(not_after) = token.token.not_after {
            if system_time_ms(not_after) < joined_at {
                return Err("the invite token had expired".to_string());
            }
        }
        authority
            .roles
            .role(&token.token.role_id)
            .ok_or("the invite token grants a role that no longer exists")?;
        proof
            .verify(
                &token.token.verifying_key,
                &join_message(&params.board_owner, &member.member_vk),
            )
            .map_err(|error| format!("invalid join proof: {error}"))?;

        let signer = token.signer.unwrap_or(owner_id);
        let manager_at = system_time_from_ms(
            token
                .token
                .created_at
                .map(system_time_ms)
                .unwrap_or(joined_at),
        );
        let view = cached_view.get_or_insert_with(|| build_board_view(authority, participants, params));
        if signer == owner_id {
            let token_owner_key = authority.ownership.owner_key_at(board_params, manager_at);
            token
                .verify_signature(&token_owner_key)
                .map_err(|error| format!("invalid invite token signature: {error}"))?;
        } else {
            let key = resolve_signer_key(view, board_params, &signer, token.signer_key.as_ref())?;
            verify_struct(&token.token, &token.signature, &key)
                .map_err(|error| format!("invalid invite token signature: {error}"))?;
        }
        verify_token_manager_for(authority, view, &signer, token, board_params, manager_at)?;
        verify_invite_join_credential(authority, member, joined_at, join_cfg, true)?;
        return Ok(());
    }

    if member.invited_by == member.id() {
        if let Some(open_join) = &member.open_join {
            certificate
                .member
                .verify_signature(&member.member_vk)
                .map_err(|error| format!("invalid open-joined participant signature: {error}"))?;
            let auth_cfg = join_cfg
                .ok_or("an open-joined participant requires an owner-signed board configuration")?;
            let cfg = &auth_cfg.configuration;
            if cfg.privacy_mode != fora_core::board_state::privacy::PrivacyMode::Public {
                return Err("open join is only allowed on public boards".to_string());
            }
            if !cfg.open_join_enabled {
                return Err("open join is not enabled on this board".to_string());
            }
            let verified = open_join.verify_against_policy(
                &member.member_vk,
                cfg.min_identity_pow_bits,
                cfg.ghostkey_bypass_min_usd,
                cfg.ghostkey_only_join,
            )?;
            if let Some(gk) = &verified.ghostkey {
                if is_ghostkey_banned(authority, &gk.fingerprint, member.id(), joined_at) {
                    return Err("this GhostKey is banned from this board".to_string());
                }
            }
            if let Some(vpk) = &verified.viso_pk {
                if is_viso_pk_banned(authority, vpk, member.id(), joined_at) {
                    return Err("this Viso identity is banned from this board".to_string());
                }
            }
            return Ok(());
        }
    }

    // Invite chain up to the owner.
    let mut current = &certificate.member;
    let mut seen = HashSet::new();
    let current_owner = authority
        .ownership
        .owner_at(board_params, system_time_from_ms(joined_at));
    let mut chain_verified = false;
    for _ in 0..MAX_JOIN_DEPTH {
        let current_member = &current.member;
        let inviter = current_member.invited_by;
        if inviter == owner_id {
            current
                .verify_signature(&params.board_owner)
                .map_err(|error| format!("invalid invite chain signature: {error}"))?;
            chain_verified = true;
            break;
        }
        if inviter == current_owner {
            current
                .verify_signature(&owner_key)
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
        current
            .verify_signature(&parent.member.member_vk)
            .map_err(|error| format!("invalid invite chain signature: {error}"))?;
        current = parent;
    }
    if !chain_verified {
        return Err("the invite chain is too deep".to_string());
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
    if *signer == authority.ownership.owner_at(board_params, at) {
        return Ok(());
    }
    if verify_owner_or_admin(view, board_params, signer, token.authority.as_deref(), at).is_ok() {
        return Ok(());
    }
    if view.roles.can_manage_access(signer) {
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
                let role_signer = grant.role.signer_id(board_params);
                let role_key = resolve_signer_key(
                    view,
                    board_params,
                    &role_signer,
                    grant.role.signer_key.as_ref(),
                )?;
                grant.role.verify_signature_with(&role_key)?;
                verify_owner_or_admin(
                    view,
                    board_params,
                    &role_signer,
                    grant.role.authority.as_deref(),
                    grant.role.role.signed_at,
                )?;
                let assignment_signer = grant.assignment.signer_id(board_params);
                let assignment_key = resolve_signer_key(
                    view,
                    board_params,
                    &assignment_signer,
                    grant.assignment.signer_key.as_ref(),
                )?;
                verify_struct(
                    &grant.assignment.assignment,
                    &grant.assignment.signature,
                    &assignment_key,
                )
                .map_err(|error| format!("invalid role assignment signature: {error}"))?;
                if verify_owner_or_admin(
                    view,
                    board_params,
                    &assignment_signer,
                    grant.assignment.authority.as_deref(),
                    grant.assignment.assignment.signed_at,
                )
                .is_ok()
                    || view.roles.can_manage_access(&assignment_signer)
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
) -> Result<(), String> {
    authority.ownership.verify(view, board_params)?;
    authority.admins.verify(view, board_params)?;
    authority.roles.verify(view, board_params)?;
    authority.bans.verify(view, board_params)?;
    authority.ban_revocations.verify(view, board_params)?;
    authority.suspensions.verify(view, board_params)?;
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
        let owner_key = authority
            .ownership
            .owner_key_at(board_params, system_time_from_ms(root.root.epoch));
        root.verify(&owner_key)?;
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
            proof_roles.roles.extend(proof.status.roles.iter().cloned());
            proof_roles
                .assignments
                .extend(proof.status.assignments.iter().cloned());
            proof_bans.0.extend(proof.status.bans.iter().cloned());
            proof_revocations
                .revocations
                .extend(proof.status.revocations.iter().cloned());
            proof_suspensions
                .suspensions
                .extend(proof.status.suspensions.iter().cloned());
        }
        let mut seen_roles = HashSet::new();
        proof_roles
            .roles
            .retain(|role| seen_roles.insert(role.role.id));
        let mut seen_assignments = HashSet::new();
        proof_roles.assignments.retain(|assignment| {
            seen_assignments.insert((
                assignment.assignment.role_id,
                assignment.assignment.member_id,
                assignment.assignment.generation,
            ))
        });
        let mut seen_bans = HashSet::new();
        proof_bans.0.retain(|ban| seen_bans.insert(ban.id()));
        let mut seen_revocations = HashSet::new();
        proof_revocations
            .revocations
            .retain(|revocation| seen_revocations.insert(revocation.revocation.ban_id.clone()));
        let mut seen_suspensions = HashSet::new();
        proof_suspensions.suspensions.retain(|suspension| {
            seen_suspensions.insert((
                suspension.suspension.target,
                suspension.suspension.generation,
            ))
        });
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
        let at_ms = system_time_ms(source.configuration.updated_at);
        let owner_key = authority
            .ownership
            .owner_key_at(board_params, system_time_from_ms(at_ms));
        source
            .verify_signature(&owner_key)
            .map_err(|error| format!("invalid source configuration signature: {error}"))?;
    }
    if let Some(policy) = &authority.policy {
        let at_ms = policy.policy.updated_at;
        let owner_key = authority
            .ownership
            .owner_key_at(board_params, system_time_from_ms(at_ms));
        policy.verify(&owner_key, MemberId::from(&owner_key))?;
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
            if ban.ban.banned_user == member_id {
                let banned_at = system_time_ms(ban.ban.banned_at);
                let expired = ban
                    .ban
                    .expires_at
                    .map(|expires| system_time_ms(expires) <= joined_at)
                    .unwrap_or(false);
                banned_at <= joined_at && !expired
            } else {
                true
            }
        })
}

pub(crate) fn is_viso_pk_banned(
    authority: &TopicAuthorityV1,
    viso_pk: &VerifyingKey,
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
            if ban.ban.banned_user == member_id {
                let banned_at = system_time_ms(ban.ban.banned_at);
                let expired = ban
                    .ban
                    .expires_at
                    .map(|expires| system_time_ms(expires) <= joined_at)
                    .unwrap_or(false);
                banned_at <= joined_at && !expired
            } else {
                true
            }
        })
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
                .map(|gk| (gk, &p.record.member_vk))
        })
        .is_some_and(|(gk, vk)| gk.verify(vk).is_ok_and(|v| v.amount_usd >= min_usd));
    cache.insert(member_id, valid);
    valid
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
        .max_by_key(|entry| entry.suspension.generation)
        .map(|entry| entry.suspension.until > at_ms)
        .unwrap_or(false)
}

pub(crate) fn post_cycle(posts: &BTreeMap<MessageId, AuthorizedTopicPostV1>, start: MessageId) -> bool {
    let mut seen = HashSet::new();
    let mut current = Some(start);
    for _ in 0..MAX_POSTS {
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
    let revoked_at = |min_gen: u64| {
        view.admin.revoked.iter().any(|revocation| {
            revocation.id() == *signer
                && revocation.revocation.generation >= min_gen
                && (revocation.revocation.signed_at == SystemTime::UNIX_EPOCH
                    || system_time_ms(revocation.revocation.signed_at) <= at_ms)
        })
    };
    if view.admin.admins.iter().any(|admin| {
        admin.admin.id() == *signer
            && system_time_ms(admin.admin.signed_at) <= at_ms
            && !revoked_at(admin.admin.generation)
    }) {
        return Ok(());
    }
    if let Some(proof) = proof {
        if let Some(admin) = &proof.admin {
            let owner_key = view
                .ownership
                .owner_key_at(board_params, admin.admin.signed_at);
            admin.verify_signature(&owner_key)?;
            if admin.admin.id() == *signer
                && (admin.admin.signed_at == SystemTime::UNIX_EPOCH
                    || system_time_ms(admin.admin.signed_at) <= at_ms)
                && !revoked_at(admin.admin.generation)
            {
                return Ok(());
            }
        }
    }
    Err("signer is not the owner or an admin".to_string())
}

pub(crate) fn merge_authority(left: &TopicAuthorityV1, right: &TopicAuthorityV1) -> TopicAuthorityV1 {
    let ownership = merge_ownership(&left.ownership, &right.ownership);
    let policy = merge_policy(&ownership, &left.policy, &right.policy);
    let source_configuration = merge_source_configuration(
        &ownership,
        &left.source_configuration,
        &right.source_configuration,
    );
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
            if right.root.epoch > left.root.epoch
                || (right.root.epoch == left.root.epoch
                    && right.root.digest < left.root.digest)
            {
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
            proofs.insert(proof.status.member_id(), proof.clone());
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
                std::cmp::Reverse(value_hash(&left.signature)),
            );
            let right_rank = (
                ownership.epoch_at(system_time_from_ms(right.policy.updated_at)),
                right.policy.generation,
                std::cmp::Reverse(value_hash(&right.signature)),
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
                std::cmp::Reverse(value_hash(&left.signature)),
            );
            let right_rank = (
                ownership.epoch_at(right.configuration.updated_at),
                right.configuration.configuration_version,
                std::cmp::Reverse(value_hash(&right.signature)),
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
    let mut transfers: BTreeMap<u64, _> = BTreeMap::new();
    for entry in left.transfers.iter().chain(right.transfers.iter()) {
        let generation = entry.transfer.generation;
        match transfers.get(&generation) {
            Some(existing) if value_hash(existing) <= value_hash(entry) => {}
            _ => {
                transfers.insert(generation, entry.clone());
            }
        }
    }
    let mut deactivations: BTreeMap<(MemberId, u64), _> = BTreeMap::new();
    for entry in left.deactivations.iter().chain(right.deactivations.iter()) {
        let key = (entry.deactivation.member, entry.deactivation.generation);
        match deactivations.get(&key) {
            Some(existing) if value_hash(existing) <= value_hash(entry) => {}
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
            std::cmp::Reverse(value_hash(&admin.signature)),
        );
        match grants.get(&id) {
            Some(existing) => {
                let existing_rank = (
                    ownership.epoch_at(existing.admin.signed_at),
                    existing.admin.generation,
                    std::cmp::Reverse(value_hash(&existing.signature)),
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
            std::cmp::Reverse(value_hash(&revocation.signature)),
        );
        match revocations.get(&id) {
            Some(existing) => {
                let existing_rank = (
                    ownership.epoch_at(existing.revocation.signed_at),
                    existing.revocation.generation,
                    std::cmp::Reverse(value_hash(&existing.signature)),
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
    for (id, grant) in grants {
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
        if !admins.revoked.iter().any(|entry| entry.id() == id)
            && !admins.admins.iter().any(|entry| entry.admin.id() == id)
        {
            admins.revoked.push(revocation);
        }
    }
    admins.admins.sort_by_key(|entry| entry.admin.id());
    admins.revoked.sort_by_key(|entry| entry.id());
    admins
}

pub(crate) fn merge_roles(left: &RolesV1, right: &RolesV1) -> RolesV1 {
    let mut roles: BTreeMap<RoleId, AuthorizedRole> = BTreeMap::new();
    for role in left.roles.iter().chain(right.roles.iter()) {
        let id = role.role.id;
        match roles.get(&id) {
            Some(existing) if existing.role.generation > role.role.generation => {}
            Some(existing)
                if existing.role.generation == role.role.generation
                    && existing.role.deleted == role.role.deleted
                    && value_hash(&existing.signature) <= value_hash(&role.signature) => {}
            Some(existing)
                if existing.role.generation == role.role.generation
                    && existing.role.deleted
                    && !role.role.deleted => {}
            _ => {
                roles.insert(id, role.clone());
            }
        }
    }
    let mut assignments: BTreeMap<(RoleId, MemberId), AuthorizedRoleAssignment> =
        BTreeMap::new();
    for assignment in left.assignments.iter().chain(right.assignments.iter()) {
        let key = (
            assignment.assignment.role_id,
            assignment.assignment.member_id,
        );
        match assignments.get(&key) {
            Some(existing)
                if existing.assignment.generation > assignment.assignment.generation => {}
            Some(existing)
                if existing.assignment.generation == assignment.assignment.generation
                    && existing.assignment.revoked
                    && !assignment.assignment.revoked => {}
            Some(existing)
                if existing.assignment.generation == assignment.assignment.generation
                    && existing.assignment.revoked == assignment.assignment.revoked
                    && value_hash(&existing.signature) <= value_hash(&assignment.signature) => {}
            _ => {
                assignments.insert(key, assignment.clone());
            }
        }
    }
    RolesV1 {
        roles: roles.into_values().collect(),
        assignments: assignments.into_values().collect(),
    }
}

pub(crate) fn merge_bans(left: &BansV1, right: &BansV1) -> BansV1 {
    let mut bans: BTreeMap<_, _> = left
        .0
        .iter()
        .map(|ban| (ban.id(), ban.clone()))
        .collect();
    for ban in &right.0 {
        bans.entry(ban.id()).or_insert_with(|| ban.clone());
    }
    BansV1(bans.into_values().collect())
}

pub(crate) fn merge_revocations(
    left: &BanRevocationsV1,
    right: &BanRevocationsV1,
) -> BanRevocationsV1 {
    let mut revocations: BTreeMap<_, _> = left
        .revocations
        .iter()
        .map(|entry| (entry.revocation.ban_id.clone(), entry.clone()))
        .collect();
    for entry in &right.revocations {
        revocations
            .entry(entry.revocation.ban_id.clone())
            .or_insert_with(|| entry.clone());
    }
    BanRevocationsV1 {
        revocations: revocations.into_values().collect(),
    }
}

pub(crate) fn merge_suspensions(
    left: &SuspensionsV1,
    right: &SuspensionsV1,
) -> SuspensionsV1 {
    let mut suspensions: BTreeMap<MemberId, AuthorizedSuspension> = BTreeMap::new();
    for entry in left.suspensions.iter().chain(right.suspensions.iter()) {
        let target = entry.suspension.target;
        match suspensions.get(&target) {
            Some(existing)
                if existing.suspension.generation > entry.suspension.generation => {}
            Some(existing)
                if existing.suspension.generation == entry.suspension.generation
                    && value_hash(&existing.signature) <= value_hash(&entry.signature) => {}
            _ => {
                suspensions.insert(target, entry.clone());
            }
        }
    }
    SuspensionsV1 {
        suspensions: suspensions.into_values().collect(),
    }
}

pub(crate) fn merge_participant(
    participants: &mut Vec<AuthorizedParticipantV1>,
    incoming: &AuthorizedParticipantV1,
) {
    if let Some(existing) = participants
        .iter_mut()
        .find(|entry| entry.record.member_id == incoming.record.member_id)
    {
        if incoming.record.joined_at < existing.record.joined_at
            || (incoming.record.joined_at == existing.record.joined_at
                && value_hash(incoming) < value_hash(existing))
        {
            *existing = incoming.clone();
        }
    } else {
        participants.push(incoming.clone());
    }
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
                && value_hash(incoming) < value_hash(existing));
        if replace {
            *existing = incoming.clone();
        }
    } else {
        trust.push(incoming.clone());
    }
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
                && value_hash(incoming) < value_hash(existing));
        if replace {
            *existing = incoming.clone();
        }
    } else {
        approvals.push(incoming.clone());
    }
}

pub(crate) fn hash_prefix<T: serde::Serialize>(value: &T) -> u64 {
    let digest = value_hash(value);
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
        if policy_applies_at(&policy, post.post.created_at) {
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
            if policy_applies_at(&policy, post.post.created_at) {
                by_author.entry(post.post.author).or_default().push((id, post));
            } else {
                kept.insert(id, post);
            }
        }
        for mut list in by_author.into_values() {
            list.sort_by_key(|(id, post)| (post.post.created_at, *id));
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
        ranked.sort();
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

pub(crate) fn enforce_participants_cap(
    participants: &mut Vec<AuthorizedParticipantV1>,
    protected: &HashSet<MemberId>,
    max_participants: usize,
) {
    if participants.len() <= max_participants {
        return;
    }
    participants.sort_by_key(|p| {
        (
            !protected.contains(&p.record.member_id),
            p.record.joined_at,
            p.record.member_id,
        )
    });
    participants.truncate(max_participants);
}

fn action_priority(kind: TopicActionKind) -> u8 {
    match kind {
        TopicActionKind::Purge => 2,
        TopicActionKind::React | TopicActionKind::Unreact | TopicActionKind::Vote => 0,
        _ => 1,
    }
}

pub(crate) fn enforce_actions_cap(
    actions: &mut Vec<AuthorizedTopicActionV1>,
    max_actions: usize,
) {
    if actions.len() <= max_actions {
        return;
    }
    actions.sort_by(|a, b| {
        let a_key = (
            action_priority(a.action.kind),
            a.action.created_at,
            a.action.generation,
            std::cmp::Reverse(a.id()),
        );
        let b_key = (
            action_priority(b.action.kind),
            b.action.created_at,
            b.action.generation,
            std::cmp::Reverse(b.id()),
        );
        b_key.cmp(&a_key)
    });
    actions.truncate(max_actions);
}

pub(crate) fn enforce_approvals_cap(
    approvals: &mut Vec<AuthorizedTopicApprovalV1>,
    max_approvals: usize,
) {
    if approvals.len() <= max_approvals {
        return;
    }
    approvals.sort_by(|a, b| {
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
    proof.verify_signature()?;
    if proof.close.topic_id != params.topic_id || proof.close.part != params.part {
        return Err("topic close proof does not match parameters".to_string());
    }
    if proof.close.next_part != params.part + 1 || proof.close.next_part > crate::MAX_PARTS {
        return Err("topic close proof next_part is invalid".to_string());
    }
    let signer = proof.close.signer;
    let at = system_time_from_ms(at_ms);
    let owner_at = authority.ownership.owner_at(board_params, at);
    if signer == owner_at {
        let owner_key = authority.ownership.owner_key_at(board_params, at);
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
    if is_member_banned(authority, signer, at_ms) || is_member_suspended(authority, signer, at_ms) {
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
            if r.signature.to_bytes() < l.signature.to_bytes() {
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
