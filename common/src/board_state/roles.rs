//! Named roles and their members.
//!
//! Records are owner-signed and carry a generation, like admins: the highest
//! generation wins and a tombstone wins ties, so merging is order independent.

use crate::sort::CompactSort;
use crate::board_state::admin::AuthorizedAdmin;
use crate::board_state::member::MemberId;
use crate::board_state::message::MessageId;
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    sig_tie_u64, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::time::SystemTime;

pub type RoleId = [u8; 16];

/// Hard caps on role definitions and assignments in the root board contract.
pub const MAX_ROLES: usize = 128;
pub const MAX_ROLE_ASSIGNMENTS: usize = 2_048;
pub const MAX_ROLE_NAME_BYTES: usize = 100;
pub const MAX_ROLE_SCOPE_SECTIONS: usize = 64;

/// Resolve the key that signed a management record: the owner, or a member of
/// the board.
/// Owner or a current board admin.
pub fn is_board_admin(state: &ChatBoardStateV1, member: &MemberId) -> bool {
    state
        .admin
        .admins
        .iter()
        .any(|admin| admin.admin.id() == *member)
}

pub(crate) fn signer_key(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
) -> Result<VerifyingKeySet, String> {
    if *signer == parameters.owner_id() {
        return state.founding_owner_keys(parameters);
    }
    if let Some(owner_key) = state.ownership.owner_key_of(signer) {
        return Ok(owner_key);
    }
    state
        .members
        .members
        .iter()
        .find(|m| m.member.id() == *signer)
        .map(|m| m.member.member_vk.clone())
        .ok_or_else(|| "Signer is not a member of this board".to_string())
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub generation: u64,
    /// Members holding this role may create invite links and grant access.
    pub can_manage_access: bool,
    /// Members holding this role may sign per-category key distributions.
    /// Omitted at false so role records signed before the flag existed keep
    /// verifying byte for byte.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_distribute_keys: bool,
    /// Moderation powers. Each one can be enabled or disabled independently.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_edit_posts: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_delete_posts: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_close_posts: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_pin_posts: bool,
    /// Move, merge and split posts between sections.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_move_posts: bool,
    /// See the trash and restore items. Permanent purge stays with owner/admins.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_manage_trash: bool,
    /// May attach images to posts and replies. Owner and admins always may;
    /// sections can still forbid images.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_attach_images: bool,
    /// May retire an image for the whole board, including images uploaded by
    /// others. The record goes to the image denylist.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_retire_images: bool,
    /// Sections where the moderation powers apply, including their
    /// subsections. Empty means the whole board.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<MessageId>,
    /// A deleted role grants nothing; the tombstone keeps the id reserved.
    pub deleted: bool,
    /// Signed time, used to resolve the owner who authorized this definition.
    #[serde(
        default = "crate::board_state::admin::epoch_system_time",
        skip_serializing_if = "crate::board_state::admin::is_epoch"
    )]
    pub signed_at: SystemTime,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Proof that a member was allowed to sign a management record when they did.
///
/// Authority is checked against the current state first. When the signer has
/// since lost their admin seat or role, this proof keeps the record verifiable:
/// the admin record is owner-signed, and the role grant carries the role
/// definition plus the signer's assignment, which recursively carry their own
/// proofs.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorityProof {
    /// Owner-signed record that appointed the signer as an admin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AuthorizedAdmin>,
    /// Role definition and assignment that granted access management.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<Box<RoleGrantProof>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct RoleGrantProof {
    pub role: AuthorizedRole,
    pub assignment: AuthorizedRoleAssignment,
}

/// Cap on nested authority proofs; each level is a signed grant.
const MAX_AUTHORITY_DEPTH: u8 = 8;

/// Resolve the key that signed a record: the board owner, the embedded key when
/// the record carries one, or the current member record.
pub fn resolve_signer_key(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    embedded: Option<&VerifyingKeySet>,
) -> Result<VerifyingKeySet, String> {
    if *signer == parameters.owner_id() {
        return state.founding_owner_keys(parameters);
    }
    if let Some(key) = embedded {
        return if MemberId::from(key) == *signer {
            Ok(key.clone())
        } else {
            Err("Embedded signer key does not match the signer".to_string())
        };
    }
    signer_key(state, parameters, signer)
}

/// Proof for a signer who is currently a board admin.
pub fn admin_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
) -> Option<AuthorityProof> {
    state
        .admin
        .admins
        .iter()
        .find(|admin| admin.admin.id() == *signer)
        .map(|admin| AuthorityProof {
            admin: Some(admin.clone()),
            grant: None,
        })
}

/// Shared builder for role-backed authority proofs matching `predicate`.
fn role_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
    predicate: impl Fn(&Role) -> bool,
) -> Option<AuthorityProof> {
    let assignment = state.roles.assignments.iter().find(|entry| {
        entry.assignment.member_id == *signer
            && !entry.assignment.revoked
            && state.roles.roles.iter().any(|role| {
                role.role.id == entry.assignment.role_id
                    && !role.role.deleted
                    && predicate(&role.role)
            })
    })?;
    let role = state
        .roles
        .roles
        .iter()
        .find(|role| role.role.id == assignment.assignment.role_id)?;
    Some(AuthorityProof {
        admin: None,
        grant: Some(Box::new(RoleGrantProof {
            role: role.clone(),
            assignment: assignment.clone(),
        })),
    })
}

/// Proof for a signer who currently manages access through a role.
pub fn manager_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
) -> Option<AuthorityProof> {
    role_authority_proof(state, signer, |role| role.can_manage_access)
}

pub(crate) fn is_active_admin_signer(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
) -> bool {
    if state.ownership.is_deactivated_now(signer) {
        return false;
    }
    *signer == state.ownership.current_owner(parameters) || is_board_admin(state, signer)
}

pub(crate) fn is_active_manager_signer(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
) -> bool {
    if state.ownership.is_deactivated_now(signer) {
        return false;
    }
    *signer == state.ownership.current_owner(parameters)
        || is_board_admin(state, signer)
        || state.roles.can_manage_access(signer)
}

pub(crate) fn verify_admin_authority(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    depth: u8,
    at: SystemTime,
) -> Result<(), String> {
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer's key was deactivated".to_string());
    }
    if *signer == state.ownership.owner_at(parameters, at) {
        return Ok(());
    }
    if let Some(admin) = state.admin.admins.iter().find(|a| a.admin.id() == *signer) {
        let appointed = admin.admin.effective_appointed_at();
        if at == SystemTime::UNIX_EPOCH
            || appointed == SystemTime::UNIX_EPOCH
            || appointed <= at
        {
            return Ok(());
        }
        // Current appointment is newer than `at` (for example, the admin was
        // revoked and later re-appointed). Fall through to verify the
        // historical `proof.admin` from their earlier term.
    }
    if depth == 0 {
        return Err("Authority proof is nested too deeply".to_string());
    }
    let proof = proof.ok_or("Signer is not an admin and carries no proof")?;
    if let Some(admin) = &proof.admin {
        let owner_key = state
            .ownership
            .owner_key_at(state, parameters, admin.admin.signed_at)?;
        let required = state.required_sig_algs()?;
        admin.verify_signature_with_algs(&owner_key, &required)?;
        if admin.admin.id() == *signer {
            let appointed = admin.admin.effective_appointed_at();
            if at != SystemTime::UNIX_EPOCH
                && appointed != SystemTime::UNIX_EPOCH
                && appointed > at
            {
                return Err("Admin appointment is newer than the record being verified".to_string());
            }
            // The proof shows the appointment, not that it still stands. Once
            // the owner revokes it, the signer cannot vouch for records signed
            // at or after the revocation (or before appointment, or epoch-dated).
            if state.admin.revoked.iter().any(|entry| {
                entry.id() == *signer
                    && (at == SystemTime::UNIX_EPOCH
                        || entry.revocation.signed_at == SystemTime::UNIX_EPOCH
                        || entry.revocation.signed_at <= at
                        || entry.revocation.appointed_at.is_some_and(|app| {
                            app != SystemTime::UNIX_EPOCH && at < app
                        }))
            }) {
                return Err("Signer's adminship was revoked".to_string());
            }
            return Ok(());
        }
    }
    Err("Signer was not an admin when the record was signed".to_string())
}

fn role_grants_power(role: &Role, power: ModerationPower, scope_chain: &[MessageId]) -> bool {
    let enabled = match power {
        ModerationPower::Edit => role.can_edit_posts,
        ModerationPower::Delete => role.can_delete_posts,
        ModerationPower::Close => role.can_close_posts,
        ModerationPower::Pin => role.can_pin_posts,
        ModerationPower::Move => role.can_move_posts,
    };
    enabled
        && (role.scope.is_empty()
            || role
                .scope
                .iter()
                .any(|scope_id| scope_chain.contains(scope_id)))
}

/// Verify a role grant proof: the role definition, its signer's authority, the
/// assignment and its signer's authority, then the caller's predicate.
fn verify_role_grant(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    depth: u8,
    at: SystemTime,
    qualifies: &dyn Fn(&Role) -> bool,
) -> Result<(), String> {
    if depth == 0 {
        return Err("Authority proof is nested too deeply".to_string());
    }
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer key was deactivated before this action".to_string());
    }
    let proof = proof.ok_or("Signer carries no role authority proof")?;
    let grant = proof
        .grant
        .as_ref()
        .ok_or("Authority proof has no role grant")?;
    if grant.role.role.deleted || !qualifies(&grant.role.role) {
        return Err("The proof role does not grant this action".to_string());
    }
    if grant.assignment.assignment.role_id != grant.role.role.id
        || grant.assignment.assignment.member_id != *signer
        || grant.assignment.assignment.revoked
    {
        return Err("The proof assignment does not grant this role".to_string());
    }

    if at != SystemTime::UNIX_EPOCH
        && grant.role.role.signed_at != SystemTime::UNIX_EPOCH
        && grant.role.role.signed_at > at
    {
        return Err("Role definition is newer than the record being verified".to_string());
    }
    if at != SystemTime::UNIX_EPOCH
        && grant.assignment.assignment.signed_at != SystemTime::UNIX_EPOCH
        && grant.assignment.assignment.signed_at > at
    {
        return Err("Role assignment is newer than the record being verified".to_string());
    }

    // Reject proofs for roles deleted, modified to remove the required permission/scope,
    // or assignments revoked at or before `at` (or when either the action or the
    // deletion/edit/revocation is epoch-dated).
    let at_ms = crate::board_state::rate_limit::system_time_ms(at);
    if let Some(current) = state.roles.roles.iter().find(|current| {
        current.role.id == grant.role.role.id
            && (current.role.deleted || !qualifies(&current.role))
            && current.role.generation >= grant.role.role.generation
            && (at == SystemTime::UNIX_EPOCH
                || current.role.signed_at == SystemTime::UNIX_EPOCH
                || crate::board_state::rate_limit::system_time_ms(current.role.signed_at) <= at_ms)
    }) {
        if current.role.deleted {
            return Err("Role was deleted before this action".to_string());
        }
        return Err(
            "Role was modified before this action and no longer grants the required permission or scope"
                .to_string(),
        );
    }
    if state.roles.assignments.iter().any(|current| {
        current.assignment.role_id == grant.role.role.id
            && current.assignment.member_id == *signer
            && current.assignment.revoked
            && current.assignment.generation >= grant.assignment.assignment.generation
            && (at == SystemTime::UNIX_EPOCH
                || current.assignment.signed_at == SystemTime::UNIX_EPOCH
                || crate::board_state::rate_limit::system_time_ms(current.assignment.signed_at)
                    <= at_ms)
    }) {
        return Err("Role assignment was revoked before this action".to_string());
    }

    let required = state.required_sig_algs()?;
    let role_signer = grant.role.signer_id(parameters);
    let role_key = resolve_signer_key(
        state,
        parameters,
        &role_signer,
        grant.role.signer_key.as_ref(),
    )?;
    grant.role.verify_signature_with_algs(&role_key, &required)?;
    verify_admin_authority(
        state,
        parameters,
        &role_signer,
        grant.role.authority.as_deref(),
        depth - 1,
        grant.role.role.signed_at,
    )?;

    let assign_signer = grant.assignment.signer_id(parameters);
    if assign_signer == *signer {
        return Err("The proof assignment is self-granted".to_string());
    }
    let assign_key = resolve_signer_key(
        state,
        parameters,
        &assign_signer,
        grant.assignment.signer_key.as_ref(),
    )?;
    grant
        .assignment
        .verify_signature_with_algs(&assign_key, &required)?;
    verify_manager_authority(
        state,
        parameters,
        &assign_signer,
        grant.assignment.authority.as_deref(),
        depth - 1,
        grant.assignment.assignment.signed_at,
    )
}

pub(crate) fn verify_manager_authority(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    depth: u8,
    at: SystemTime,
) -> Result<(), String> {
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer key was deactivated before this action".to_string());
    }
    if *signer == state.ownership.owner_at(parameters, at)
        || state.roles.can_manage_access(signer)
    {
        return Ok(());
    }
    // Admins define roles, so they may assign and revoke them; a proof keeps
    // records signed before a demotion verifiable.
    if is_board_admin(state, signer)
        || verify_admin_authority(state, parameters, signer, proof, depth, at).is_ok()
    {
        return Ok(());
    }
    verify_role_grant(state, parameters, signer, proof, depth, at, &|role| {
        role.can_manage_access
    })
}

/// Verify that the signer held a moderation power over `scope_chain` when the
/// record was signed: currently, or through a proof from before a demotion.
pub fn verify_moderation_authority(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    power: ModerationPower,
    scope_chain: &[MessageId],
    proof: Option<&AuthorityProof>,
    at: SystemTime,
) -> Result<(), String> {
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer key was deactivated before this action".to_string());
    }
    if *signer == state.ownership.owner_at(parameters, at) {
        return Ok(());
    }
    if verify_admin_authority(state, parameters, signer, proof, MAX_AUTHORITY_DEPTH, at).is_ok() {
        return Ok(());
    }
    if state.roles.has_moderation_power(signer, power, scope_chain) {
        return Ok(());
    }
    verify_role_grant(
        state,
        parameters,
        signer,
        proof,
        MAX_AUTHORITY_DEPTH,
        at,
        &|role| role_grants_power(role, power, scope_chain),
    )
}

/// Verify that the signer may retire an image for the board: the owner, an
/// admin, a current holder of `can_retire_images`, or a signer whose stored
/// proof shows the role at the time.
pub fn verify_image_retire_authority(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    at: SystemTime,
) -> Result<(), String> {
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer key was deactivated before this action".to_string());
    }
    if state.roles.can_retire_images(signer) {
        return Ok(());
    }
    verify_admin_authority(state, parameters, signer, proof, MAX_AUTHORITY_DEPTH, at).or_else(|_| {
        verify_role_grant(
            state,
            parameters,
            signer,
            proof,
            MAX_AUTHORITY_DEPTH,
            at,
            &|role| role.can_retire_images,
        )
    })
}

/// Proof for a signer who may attach images through a role.
pub fn image_attach_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
) -> Option<AuthorityProof> {
    role_authority_proof(state, signer, |role| role.can_attach_images)
}

/// Proof for a signer who may retire images through a role.
pub fn image_retire_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
) -> Option<AuthorityProof> {
    role_authority_proof(state, signer, |role| role.can_retire_images)
}

/// Verify that the signer held the category key-distribution permission.
pub fn verify_distributor_authority(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    at: SystemTime,
) -> Result<(), String> {
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer key was deactivated before this action".to_string());
    }
    if *signer == state.ownership.owner_at(parameters, at)
        || *signer == state.ownership.current_owner(parameters)
        || state.roles.can_distribute_keys(signer)
    {
        return Ok(());
    }
    verify_role_grant(
        state,
        parameters,
        signer,
        proof,
        MAX_AUTHORITY_DEPTH,
        at,
        &|role| role.can_distribute_keys,
    )
}

/// Verify that the signer may publish a Trash key set: the owner, an admin, a
/// current trash manager, or a signer whose stored proof shows the role at
/// signing time. The proof keeps the set verifiable after the role is revoked
/// or deleted; without it, cleanup would drop the trash key for the whole board.
pub fn verify_trash_authority(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    at: SystemTime,
) -> Result<(), String> {
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer key was deactivated before this action".to_string());
    }
    if state.roles.can_manage_trash(signer) {
        return Ok(());
    }
    verify_admin_authority(state, parameters, signer, proof, MAX_AUTHORITY_DEPTH, at).or_else(|_| {
        verify_role_grant(
            state,
            parameters,
            signer,
            proof,
            MAX_AUTHORITY_DEPTH,
            at,
            &|role| role.can_manage_trash,
        )
    })
}

/// Proof for a signer who currently holds a moderation power over the chain.
pub fn moderation_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
    power: ModerationPower,
    scope_chain: &[MessageId],
) -> Option<AuthorityProof> {
    role_authority_proof(state, signer, |role| {
        role_grants_power(role, power, scope_chain)
    })
}

/// Proof for a signer who may distribute category keys.
pub fn distributor_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
) -> Option<AuthorityProof> {
    role_authority_proof(state, signer, |role| role.can_distribute_keys)
}

/// Proof for a signer who may publish Trash key sets through a role.
pub fn trash_authority_proof(
    state: &ChatBoardStateV1,
    signer: &MemberId,
) -> Option<AuthorityProof> {
    role_authority_proof(state, signer, |role| role.can_manage_trash)
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedRole {
    pub role: Role,
    pub signature: SignatureSet,
    /// Who signed it. `None` means the owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    /// Signer's public key set, kept so the record still verifies after the member
    /// is pruned from the board. It must hash to `signer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    /// Authority the signer held when the record was signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedRole {
    pub fn new(role: Role, owner_sk: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&role, owner_sk),
            role,
            signer: None,
            signer_key: None,
            authority: None,
        }
    }

    /// A role definition signed by a board admin.
    pub fn signed_by(role: Role, signer: MemberId, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&role, signing_key),
            role,
            signer: Some(signer),
            signer_key: Some(signing_key.verifying_key()),
            authority: None,
        }
    }

    pub fn with_authority(mut self, proof: AuthorityProof) -> Self {
        self.authority = Some(Box::new(proof));
        self
    }

    pub fn with_optional_authority(mut self, proof: Option<AuthorityProof>) -> Self {
        if self.signer.is_some() {
            self.authority = proof.map(Box::new);
        }
        self
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn verify_signature(&self, owner_vk: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.role, &self.signature, owner_vk)
            .map_err(|e| format!("Invalid role signature: {}", e))
    }

    pub fn verify_signature_with(&self, signing_key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.role, &self.signature, signing_key)
            .map_err(|e| format!("Invalid role signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        signing_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.role,
            &self.signature,
            signing_key,
            required,
        )
        .map_err(|e| format!("Invalid role signature: {}", e))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModerationPower {
    Edit,
    Delete,
    Close,
    Pin,
    Move,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct RoleAssignment {
    pub role_id: RoleId,
    pub member_id: MemberId,
    pub generation: u64,
    pub revoked: bool,
    /// Signed time, used to resolve the owner or manager at signing time.
    #[serde(
        default = "crate::board_state::admin::epoch_system_time",
        skip_serializing_if = "crate::board_state::admin::is_epoch"
    )]
    pub signed_at: SystemTime,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedRoleAssignment {
    pub assignment: RoleAssignment,
    pub signature: SignatureSet,
    /// Who signed it. `None` means the owner. Kept outside the signed payload so
    /// adding it does not invalidate records written before delegation existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    /// Signer's public key set, kept so the record still verifies after the member
    /// is pruned from the board. It must hash to `signer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    /// Authority the signer held when the record was signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedRoleAssignment {
    pub fn new(assignment: RoleAssignment, owner_sk: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&assignment, owner_sk),
            assignment,
            signer: None,
            signer_key: None,
            authority: None,
        }
    }

    /// A record signed by a member who manages access.
    pub fn signed_by(
        assignment: RoleAssignment,
        signer: MemberId,
        signing_key: &ForaSigningKey,
    ) -> Self {
        Self {
            signature: sign_struct(&assignment, signing_key),
            assignment,
            signer: Some(signer),
            signer_key: Some(signing_key.verifying_key()),
            authority: None,
        }
    }

    pub fn with_authority(mut self, proof: AuthorityProof) -> Self {
        self.authority = Some(Box::new(proof));
        self
    }

    pub fn with_optional_authority(mut self, proof: Option<AuthorityProof>) -> Self {
        if self.signer.is_some() {
            self.authority = proof.map(Box::new);
        }
        self
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn verify_signature(&self, owner_vk: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.assignment, &self.signature, owner_vk)
            .map_err(|e| format!("Invalid role assignment signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        signing_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.assignment,
            &self.signature,
            signing_key,
            required,
        )
        .map_err(|e| format!("Invalid role assignment signature: {}", e))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct RolesV1 {
    pub roles: Vec<AuthorizedRole>,
    pub assignments: Vec<AuthorizedRoleAssignment>,
}

fn role_retention_rank(r: &AuthorizedRole) -> (bool, Reverse<RoleId>) {
    (!r.role.deleted, Reverse(r.role.id))
}

fn assignment_retention_rank(a: &AuthorizedRoleAssignment) -> (bool, Reverse<(RoleId, MemberId)>) {
    (
        !a.assignment.revoked,
        Reverse((a.assignment.role_id, a.assignment.member_id)),
    )
}

fn role_epoch_u32(state: &ChatBoardStateV1, r: &AuthorizedRole) -> u32 {
    u32::try_from(state.ownership.epoch_at(r.role.signed_at)).unwrap_or(u32::MAX)
}

fn assignment_epoch_u32(state: &ChatBoardStateV1, a: &AuthorizedRoleAssignment) -> u32 {
    u32::try_from(state.ownership.epoch_at(a.assignment.signed_at)).unwrap_or(u32::MAX)
}

fn role_rank(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    r: &AuthorizedRole,
) -> (bool, u32, u64, bool, Reverse<i64>, Reverse<u64>) {
    let signer = r.signer_id(parameters);
    let active = is_active_admin_signer(state, parameters, &signer);
    (
        active,
        role_epoch_u32(state, r),
        r.role.generation,
        r.role.deleted,
        Reverse(record_digest(&r.role)),
        Reverse(sig_tie_u64(&r.signature)),
    )
}

fn assignment_rank(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    a: &AuthorizedRoleAssignment,
) -> (bool, u32, u64, bool, Reverse<i64>, Reverse<u64>) {
    let signer = a.signer_id(parameters);
    let active = is_active_manager_signer(state, parameters, &signer);
    (
        active,
        assignment_epoch_u32(state, a),
        a.assignment.generation,
        a.assignment.revoked,
        Reverse(record_digest(&a.assignment)),
        Reverse(sig_tie_u64(&a.signature)),
    )
}

impl RolesV1 {
    fn enforce_caps_and_sort(&mut self) {
        if self.roles.len() > MAX_ROLES {
            self.roles.compact_sort_by_key(|r| Reverse(role_retention_rank(r)));
            self.roles.truncate(MAX_ROLES);
        }
        self.roles.compact_sort_by_key(|role| role.role.id);

        if self.assignments.len() > MAX_ROLE_ASSIGNMENTS {
            self.assignments
                .compact_sort_by_key(|a| Reverse(assignment_retention_rank(a)));
            self.assignments.truncate(MAX_ROLE_ASSIGNMENTS);
        }
        self.assignments
            .compact_sort_by_key(|a| (a.assignment.role_id, a.assignment.member_id));
    }

    /// Drop records that a revoked admin/manager proof or key deactivation no
    /// longer supports, and enforce deterministic caps. The state cleanup takes
    /// this field out before calling, so verify against a snapshot that still
    /// has the roles in place.
    pub fn cleanup(&mut self, state: &ChatBoardStateV1, parameters: &ChatBoardParametersV1) {
        let mut snapshot = state.clone();
        snapshot.roles = self.clone();
        self.roles
            .retain(|role| verify_role_record(&snapshot, parameters, role).is_ok());
        snapshot.roles = self.clone();
        self.assignments
            .retain(|assignment| verify_assignment_record(&snapshot, parameters, assignment).is_ok());
        self.enforce_caps_and_sort();
    }
}

fn verify_role_record(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    role: &AuthorizedRole,
) -> Result<(), String> {
    if role.role.generation == u64::MAX {
        return Err("Role generation cannot be u64::MAX".to_string());
    }
    if role.role.name.len() > MAX_ROLE_NAME_BYTES {
        return Err(format!(
            "Role name exceeds {} bytes",
            MAX_ROLE_NAME_BYTES
        ));
    }
    if role.role.scope.len() > MAX_ROLE_SCOPE_SECTIONS {
        return Err(format!(
            "Role scope exceeds {} sections",
            MAX_ROLE_SCOPE_SECTIONS
        ));
    }
    let required = state.required_sig_algs()?;
    let signer = role.signer_id(parameters);
    let signing_key =
        resolve_signer_key(state, parameters, &signer, role.signer_key.as_ref())?;
    role.verify_signature_with_algs(&signing_key, &required)?;
    verify_admin_authority(
        state,
        parameters,
        &signer,
        role.authority.as_deref(),
        MAX_AUTHORITY_DEPTH,
        role.role.signed_at,
    )
}

fn verify_assignment_record(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    assignment: &AuthorizedRoleAssignment,
) -> Result<(), String> {
    if assignment.assignment.generation == u64::MAX {
        return Err("Role assignment generation cannot be u64::MAX".to_string());
    }
    let required = state.required_sig_algs()?;
    let signer = assignment.signer_id(parameters);
    let owner = state
        .ownership
        .owner_at(parameters, assignment.assignment.signed_at);
    if signer != owner
        && assignment.assignment.member_id == signer
        && !is_board_admin(state, &signer)
    {
        return Err("A manager cannot assign a role to themselves".to_string());
    }
    let signing_key =
        resolve_signer_key(state, parameters, &signer, assignment.signer_key.as_ref())?;
    assignment.verify_signature_with_algs(&signing_key, &required)?;
    verify_manager_authority(
        state,
        parameters,
        &signer,
        assignment.authority.as_deref(),
        MAX_AUTHORITY_DEPTH,
        assignment.assignment.signed_at,
    )
}

impl ComposableState for RolesV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = RolesSummary;
    type Delta = RolesDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if self.roles.len() > MAX_ROLES {
            return Err(format!(
                "Role count {} exceeds limit {}",
                self.roles.len(),
                MAX_ROLES
            ));
        }
        if self.assignments.len() > MAX_ROLE_ASSIGNMENTS {
            return Err(format!(
                "Role assignment count {} exceeds limit {}",
                self.assignments.len(),
                MAX_ROLE_ASSIGNMENTS
            ));
        }
        let mut role_ids = std::collections::HashSet::new();
        for role in &self.roles {
            // Owner and board admins may define roles. Managers cannot, so a
            // delegated access manager cannot grant itself moderation powers.
            // A proof keeps records signed by an admin who has since lost the
            // seat verifiable, unless the owner revoked that admin.
            verify_role_record(parent_state, parameters, role)?;
            if !role_ids.insert(role.role.id) {
                return Err("Duplicate role record".to_string());
            }
        }

        let mut assignment_keys = std::collections::HashSet::new();
        for assignment in &self.assignments {
            // Evaluating authority against the list that contains this record
            // would let a manager grant a role to themselves. Delegation to
            // another member is allowed; self-promotion is not.
            verify_assignment_record(parent_state, parameters, assignment)?;

            let key = (
                assignment.assignment.role_id,
                assignment.assignment.member_id,
            );
            if !assignment_keys.insert(key) {
                return Err("Duplicate role assignment".to_string());
            }
        }

        Ok(())
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Self::Summary {
        let mut roles = BTreeMap::new();
        for role in &self.roles {
            let signer = role.signer_id(parameters);
            roles.insert(
                role.role.id,
                RoleState {
                    generation: role.role.generation,
                    deleted: role.role.deleted,
                    digest: record_digest(&role.role),
                    sig_tie: sig_tie_u64(&role.signature),
                    signer_active: is_active_admin_signer(parent_state, parameters, &signer),
                    owner_epoch: role_epoch_u32(parent_state, role),
                },
            );
        }
        let mut assignments = BTreeMap::new();
        for assignment in &self.assignments {
            let signer = assignment.signer_id(parameters);
            assignments.insert(
                (
                    assignment.assignment.role_id,
                    assignment.assignment.member_id,
                ),
                AssignmentState {
                    generation: assignment.assignment.generation,
                    revoked: assignment.assignment.revoked,
                    digest: record_digest(&assignment.assignment),
                    sig_tie: sig_tie_u64(&assignment.signature),
                    signer_active: is_active_manager_signer(parent_state, parameters, &signer),
                    owner_epoch: assignment_epoch_u32(parent_state, assignment),
                },
            );
        }
        let roles_retention_floor = if self.roles.len() >= MAX_ROLES {
            self.roles
                .iter()
                .min_by_key(|r| role_retention_rank(r))
                .map(|r| (!r.role.deleted, r.role.id))
        } else {
            None
        };
        let assignments_retention_floor = if self.assignments.len() >= MAX_ROLE_ASSIGNMENTS {
            self.assignments
                .iter()
                .min_by_key(|a| assignment_retention_rank(a))
                .map(|a| {
                    (
                        !a.assignment.revoked,
                        a.assignment.role_id,
                        a.assignment.member_id,
                    )
                })
        } else {
            None
        };
        RolesSummary {
            roles,
            assignments,
            roles_retention_floor,
            assignments_retention_floor,
        }
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let roles = self
            .roles
            .iter()
            .filter(|r| match old_state_summary.roles.get(&r.role.id) {
                Some(s) => {
                    let my_rank = role_rank(parent_state, parameters, r);
                    let peer_rank = (
                        s.signer_active,
                        s.owner_epoch,
                        s.generation,
                        s.deleted,
                        Reverse(s.digest),
                        Reverse(s.sig_tie),
                    );
                    my_rank > peer_rank
                }
                None => {
                    if let Some((floor_active, floor_id)) = old_state_summary.roles_retention_floor
                    {
                        if role_retention_rank(r) < (floor_active, Reverse(floor_id)) {
                            return false;
                        }
                    }
                    true
                }
            })
            .cloned()
            .collect::<Vec<_>>();
        let assignments = self
            .assignments
            .iter()
            .filter(|a| {
                match old_state_summary
                    .assignments
                    .get(&(a.assignment.role_id, a.assignment.member_id))
                {
                    Some(s) => {
                        let my_rank = assignment_rank(parent_state, parameters, a);
                        let peer_rank = (
                            s.signer_active,
                            s.owner_epoch,
                            s.generation,
                            s.revoked,
                            Reverse(s.digest),
                            Reverse(s.sig_tie),
                        );
                        my_rank > peer_rank
                    }
                    None => {
                        if let Some((floor_active, floor_role, floor_member)) =
                            old_state_summary.assignments_retention_floor
                        {
                            if assignment_retention_rank(a)
                                < (floor_active, Reverse((floor_role, floor_member)))
                            {
                                return false;
                            }
                        }
                        true
                    }
                }
            })
            .cloned()
            .collect::<Vec<_>>();

        if roles.is_empty() && assignments.is_empty() {
            None
        } else {
            Some(RolesDelta { roles, assignments })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            // Definitions: verify with the same owner/admin/proof rules as `verify`,
            // and reject brand-new roles signed by a currently revoked admin or
            // deposed former owner (preventing post-revocation backdating).
            for role in &delta.roles {
                verify_role_record(parent_state, parameters, role)?;
                let signer = role.signer_id(parameters);
                if !is_active_admin_signer(parent_state, parameters, &signer)
                    && !self.roles.iter().any(|r| r.role.id == role.role.id)
                {
                    return Err(
                        "A revoked admin or former owner cannot create new roles".to_string(),
                    );
                }
            }

            let mut combined = self.clone();
            for role in &delta.roles {
                let incoming_rank = role_rank(parent_state, parameters, role);
                match combined.roles.iter().find(|r| r.role.id == role.role.id) {
                    Some(existing)
                        if role_rank(parent_state, parameters, existing) >= incoming_rank => {}
                    _ => {
                        combined.roles.retain(|r| r.role.id != role.role.id);
                        combined.roles.push(role.clone());
                    }
                }
            }
            combined.roles.compact_sort_by_key(|r| r.role.id);

            // Evaluate assignment authority with merged role definitions visible,
            // while keeping `assignments` at the pre-delta set so a manager cannot
            // grant a role to themselves and use that same grant to pass the check.
            let mut parent_with_roles = parent_state.clone();
            parent_with_roles.roles.roles = combined.roles.clone();
            parent_with_roles.roles.assignments = self.assignments.clone();

            for assignment in &delta.assignments {
                verify_assignment_record(&parent_with_roles, parameters, assignment)?;
                if !assignment.assignment.revoked {
                    let signer = assignment.signer_id(parameters);
                    let key = (
                        assignment.assignment.role_id,
                        assignment.assignment.member_id,
                    );
                    if !is_active_manager_signer(&parent_with_roles, parameters, &signer)
                        && !self
                            .assignments
                            .iter()
                            .any(|a| (a.assignment.role_id, a.assignment.member_id) == key)
                    {
                        return Err(
                            "A revoked admin or manager cannot grant new role assignments"
                                .to_string(),
                        );
                    }
                }
            }

            // Incorporate verified revocations into a ranking view so a manager
            // revoked in this delta immediately drops to inactive tier when
            // resolving conflicts in the same delta.
            let mut ranking_view = parent_with_roles.clone();
            for assignment in &delta.assignments {
                if !assignment.assignment.revoked {
                    continue;
                }
                let key = (
                    assignment.assignment.role_id,
                    assignment.assignment.member_id,
                );
                let incoming_rank = assignment_rank(&parent_with_roles, parameters, assignment);
                let beats = ranking_view
                    .roles
                    .assignments
                    .iter()
                    .find(|a| (a.assignment.role_id, a.assignment.member_id) == key)
                    .is_none_or(|existing| {
                        incoming_rank > assignment_rank(&parent_with_roles, parameters, existing)
                    });
                if beats {
                    ranking_view
                        .roles
                        .assignments
                        .retain(|a| (a.assignment.role_id, a.assignment.member_id) != key);
                    ranking_view.roles.assignments.push(assignment.clone());
                }
            }

            for assignment in &delta.assignments {
                let key = (
                    assignment.assignment.role_id,
                    assignment.assignment.member_id,
                );
                let incoming_rank = assignment_rank(&ranking_view, parameters, assignment);
                match combined
                    .assignments
                    .iter()
                    .find(|a| (a.assignment.role_id, a.assignment.member_id) == key)
                {
                    Some(existing)
                        if assignment_rank(&ranking_view, parameters, existing)
                            >= incoming_rank => {}
                    _ => {
                        combined
                            .assignments
                            .retain(|a| (a.assignment.role_id, a.assignment.member_id) != key);
                        combined.assignments.push(assignment.clone());
                    }
                }
            }

            combined.enforce_caps_and_sort();
            *self = combined;
        }

        Ok(())
    }
}

impl RolesV1 {
    /// Roles currently granted to a member, ignoring tombstones and revocations.
    pub fn active_roles_of(&self, member_id: &MemberId) -> Vec<&Role> {
        let mut result = Vec::new();
        for assignment in &self.assignments {
            if assignment.assignment.member_id != *member_id || assignment.assignment.revoked {
                continue;
            }
            if let Some(role) = self
                .roles
                .iter()
                .find(|r| r.role.id == assignment.assignment.role_id)
            {
                if !role.role.deleted {
                    result.push(&role.role);
                }
            }
        }
        result
    }

    pub fn role(&self, id: &RoleId) -> Option<&Role> {
        self.roles
            .iter()
            .find(|r| r.role.id == *id && !r.role.deleted)
            .map(|r| &r.role)
    }

    pub fn role_exists(&self, id: &RoleId) -> bool {
        self.role(id).is_some()
    }

    pub fn next_role_generation(&self, id: &RoleId) -> u64 {
        self.roles
            .iter()
            .find(|r| r.role.id == *id)
            .map(|r| r.role.generation.checked_add(1).unwrap_or(u64::MAX - 1))
            .unwrap_or(1)
    }

    pub fn next_assignment_generation(&self, role_id: &RoleId, member_id: &MemberId) -> u64 {
        self.assignments
            .iter()
            .find(|a| a.assignment.role_id == *role_id && a.assignment.member_id == *member_id)
            .map(|a| {
                a.assignment
                    .generation
                    .checked_add(1)
                    .unwrap_or(u64::MAX - 1)
            })
            .unwrap_or(1)
    }

    /// Whether the member may manage access (roles, invite links).
    pub fn can_manage_access(&self, member_id: &MemberId) -> bool {
        self.active_roles_of(member_id)
            .iter()
            .any(|role| role.can_manage_access)
    }

    /// Whether the member may sign category key distributions.
    pub fn can_distribute_keys(&self, member_id: &MemberId) -> bool {
        self.active_roles_of(member_id)
            .iter()
            .any(|role| role.can_distribute_keys)
    }

    /// Whether the member may see and restore trash items.
    pub fn can_manage_trash(&self, member_id: &MemberId) -> bool {
        self.active_roles_of(member_id)
            .iter()
            .any(|role| role.can_manage_trash)
    }

    /// Whether the member's roles allow attaching images in `section`. A role
    /// with no scope applies to the whole board; a scoped role only to the
    /// listed sections and their subsections. The section rule is checked
    /// separately and always wins over this.
    pub fn can_attach_images(
        &self,
        member_id: &MemberId,
        section: Option<&MessageId>,
    ) -> bool {
        self.active_roles_of(member_id).iter().any(|role| {
            role.can_attach_images
                && (role.scope.is_empty()
                    || section
                        .map(|section| role.scope.contains(section))
                        .unwrap_or(false))
        })
    }

    /// Whether the member may retire images for the board.
    pub fn can_retire_images(&self, member_id: &MemberId) -> bool {
        self.active_roles_of(member_id)
            .iter()
            .any(|role| role.can_retire_images)
    }

    /// Whether a moderation power applies to a target whose category chain is
    /// `scope_chain` (the target section and its ancestors). An empty role
    /// scope means the whole board.
    pub fn has_moderation_power(
        &self,
        member_id: &MemberId,
        power: ModerationPower,
        scope_chain: &[MessageId],
    ) -> bool {
        self.active_roles_of(member_id).iter().any(|role| {
            let enabled = match power {
                ModerationPower::Edit => role.can_edit_posts,
                ModerationPower::Delete => role.can_delete_posts,
                ModerationPower::Close => role.can_close_posts,
                ModerationPower::Pin => role.can_pin_posts,
                ModerationPower::Move => role.can_move_posts,
            };
            enabled
                && (role.scope.is_empty()
                    || role
                        .scope
                        .iter()
                        .any(|scope_id| scope_chain.contains(scope_id)))
        })
    }

    /// Member ids per role, for role-based permissions and key distribution.
    pub fn members_of_role(&self, role_id: &RoleId) -> Vec<MemberId> {
        self.assignments
            .iter()
            .filter(|a| {
                a.assignment.role_id == *role_id
                    && !a.assignment.revoked
                    && self.role_exists(role_id)
            })
            .map(|a| a.assignment.member_id)
            .collect()
    }

    pub fn assignments_by_member(&self) -> HashMap<MemberId, Vec<&AuthorizedRoleAssignment>> {
        let mut map: HashMap<MemberId, Vec<&AuthorizedRoleAssignment>> = HashMap::new();
        for assignment in &self.assignments {
            map.entry(assignment.assignment.member_id)
                .or_default()
                .push(assignment);
        }
        map
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct RolesSummary {
    pub roles: BTreeMap<RoleId, RoleState>,
    pub assignments: BTreeMap<(RoleId, MemberId), AssignmentState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles_retention_floor: Option<(bool, RoleId)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignments_retention_floor: Option<(bool, RoleId, MemberId)>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct RoleState {
    pub generation: u64,
    pub deleted: bool,
    #[serde(default)]
    pub digest: i64,
    #[serde(default)]
    pub sig_tie: u64,
    #[serde(default)]
    pub signer_active: bool,
    #[serde(default)]
    pub owner_epoch: u32,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct AssignmentState {
    pub generation: u64,
    pub revoked: bool,
    #[serde(default)]
    pub digest: i64,
    #[serde(default)]
    pub sig_tie: u64,
    #[serde(default)]
    pub signer_active: bool,
    #[serde(default)]
    pub owner_epoch: u32,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct RolesDelta {
    pub roles: Vec<AuthorizedRole>,
    pub assignments: Vec<AuthorizedRoleAssignment>,
}

fn record_digest<T: serde::Serialize>(value: &T) -> i64 {
    let mut bytes = Vec::new();
    let _ = ciborium::ser::into_writer(value, &mut bytes);
    freenet_scaffold::util::fast_hash(&bytes).0
}

#[cfg(test)]
mod delegation_tests {
    use super::*;
    use crate::board_state::admin::{Admin, AuthorizedAdmin, AuthorizedAdminRevocation};
    use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use crate::board_state::member::{AuthorizedMember, Member};
    use crate::board_state::OwnerKeysV1;
    use freenet_scaffold::ComposableState;
    use std::time::SystemTime;

    fn params(owner: &ForaSigningKey) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        }
    }

    /// Owner plus one member holding a role that may manage access.
    fn state_with_manager(owner: &ForaSigningKey, manager_sk: &ForaSigningKey) -> ChatBoardStateV1 {
        let owner_id = owner.member_id();
        let manager_id = manager_sk.member_id();

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), owner),
            ..Default::default()
        };
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: manager_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            owner,
        ));
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: [5u8; 16],
                name: "staff".to_string(),
                generation: 1,
                can_manage_access: true,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            owner,
        ));
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id: [5u8; 16],
                member_id: manager_id,
                generation: 1,
                revoked: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            owner,
        ));
        state
    }

    #[test]
    fn a_manager_can_assign_a_role() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let other = ForaSigningKey::from_bytes(&[8u8; 32]);
        let params = params(&owner);
        let mut state = state_with_manager(&owner, &manager);

        let assignment = RoleAssignment {
            role_id: [5u8; 16],
            member_id: other.member_id(),
            generation: 1,
            revoked: false,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        };
        let delta = RolesDelta {
            roles: vec![],
            assignments: vec![AuthorizedRoleAssignment::signed_by(
                assignment,
                manager.member_id(),
                &manager,
            )],
        };

        state
            .roles
            .apply_delta(&state.clone(), &params, &Some(delta))
            .expect("manager may assign roles");
        state.verify(&state.clone(), &params).unwrap();
    }

    #[test]
    fn a_member_without_the_permission_cannot_assign() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let outsider = ForaSigningKey::from_bytes(&[9u8; 32]);
        let target = ForaSigningKey::from_bytes(&[8u8; 32]);
        let params = params(&owner);
        let mut state = state_with_manager(&owner, &manager);

        // Add the outsider as a plain member first.
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner.member_id(),
                invited_by: owner.member_id(),
                member_vk: outsider.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        ));

        let assignment = RoleAssignment {
            role_id: [5u8; 16],
            member_id: target.member_id(),
            generation: 1,
            revoked: false,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        };
        let delta = RolesDelta {
            roles: vec![],
            assignments: vec![AuthorizedRoleAssignment::signed_by(
                assignment,
                outsider.member_id(),
                &outsider,
            )],
        };

        assert!(state
            .roles
            .apply_delta(&state.clone(), &params, &Some(delta))
            .is_err());
    }

    #[test]
    fn a_manager_cannot_assign_a_role_to_themselves() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let params = params(&owner);
        let mut state = state_with_manager(&owner, &manager);

        let role = Role {
            id: [6u8; 16],
            name: "moderator".to_string(),
            generation: 1,
            can_manage_access: false,
            can_distribute_keys: false,
            can_edit_posts: false,
            can_delete_posts: true,
            can_close_posts: false,
            can_pin_posts: false,
            can_move_posts: false,
            can_manage_trash: false,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted: false,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        };
        state
            .roles
            .apply_delta(
                &state.clone(),
                &params,
                &Some(RolesDelta {
                    roles: vec![AuthorizedRole::new(role, &owner)],
                    assignments: vec![],
                }),
            )
            .expect("the owner defines the moderator role");

        let manager_id = manager.member_id();
        let assignment = RoleAssignment {
            role_id: [6u8; 16],
            member_id: manager_id,
            generation: 1,
            revoked: false,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        };
        let delta = RolesDelta {
            roles: vec![],
            assignments: vec![AuthorizedRoleAssignment::signed_by(
                assignment, manager_id, &manager,
            )],
        };
        assert!(
            state
                .roles
                .apply_delta(&state.clone(), &params, &Some(delta))
                .is_err(),
            "a manager must not promote themselves"
        );
    }

    #[test]
    fn only_the_owner_can_define_roles() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let params = params(&owner);
        let mut state = state_with_manager(&owner, &manager);

        let role = Role {
            id: [6u8; 16],
            name: "sneaky".to_string(),
            generation: 1,
            can_manage_access: true,
            can_distribute_keys: false,
            can_edit_posts: false,
            can_delete_posts: false,
            can_close_posts: false,
            can_pin_posts: false,
            can_move_posts: false,
            can_manage_trash: false,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted: false,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        };
        let delta = RolesDelta {
            roles: vec![AuthorizedRole::new(role, &manager)],
            assignments: vec![],
        };
        assert!(state
            .roles
            .apply_delta(&state.clone(), &params, &Some(delta))
            .is_err());
    }

    fn member_record(
        sk: &ForaSigningKey,
        owner_id: MemberId,
        owner: &ForaSigningKey,
    ) -> AuthorizedMember {
        AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            owner,
        )
    }

    fn role_record(id: RoleId, name: &str, can_manage_access: bool) -> Role {
        Role {
            id,
            name: name.to_string(),
            generation: 1,
            can_manage_access,
            can_distribute_keys: false,
            can_edit_posts: false,
            can_delete_posts: false,
            can_close_posts: false,
            can_pin_posts: false,
            can_move_posts: false,
            can_manage_trash: false,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted: false,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn admin_signed_role_is_dropped_after_the_admin_is_revoked() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let admin_sk = ForaSigningKey::from_bytes(&[6u8; 32]);
        let params = params(&owner);
        let owner_id = params.owner_id();
        let admin_id = admin_sk.member_id();

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        state
            .members
            .members
            .push(member_record(&admin_sk, owner_id, &owner));
        state.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        ));

        let proof = admin_authority_proof(&state, &admin_id).expect("admin proof");
        state.roles.roles.push(
            AuthorizedRole::signed_by(role_record([9u8; 16], "staff", true), admin_id, &admin_sk)
                .with_authority(proof),
        );
        state.verify(&state.clone(), &params).unwrap();

        // The owner demotes the admin and the member record is pruned.
        state.admin.admins.clear();
        state
            .admin
            .revoked
            .push(AuthorizedAdminRevocation::new(admin_id, 2, &owner));
        state.members.members.clear();

        // The proof cannot vouch for the role any more, so cleanup drops it
        // and leaves a state that still verifies.
        let mut roles = std::mem::take(&mut state.roles);
        roles.cleanup(&state, &params);
        assert!(roles.roles.is_empty(), "the revoked admin's role is gone");
        state.roles = roles;
        state
            .verify(&state.clone(), &params)
            .expect("cleanup leaves a verifiable state");
    }

    #[test]
    fn admin_signed_role_without_proof_fails_after_demotion() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let admin_sk = ForaSigningKey::from_bytes(&[6u8; 32]);
        let params = params(&owner);
        let owner_id = params.owner_id();
        let admin_id = admin_sk.member_id();

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        state
            .members
            .members
            .push(member_record(&admin_sk, owner_id, &owner));
        state.roles.roles.push(AuthorizedRole::signed_by(
            role_record([9u8; 16], "staff", true),
            admin_id,
            &admin_sk,
        ));
        state.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        ));
        state.verify(&state.clone(), &params).unwrap();

        state.admin.admins.clear();
        assert!(state.verify(&state.clone(), &params).is_err());
    }

    #[test]
    fn manager_assignment_verifies_after_the_manager_loses_the_role() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let other = ForaSigningKey::from_bytes(&[8u8; 32]);
        let params = params(&owner);
        let owner_id = params.owner_id();
        let manager_id = manager.member_id();
        let other_id = other.member_id();

        let mut state = state_with_manager(&owner, &manager);
        state
            .members
            .members
            .push(member_record(&other, owner_id, &owner));

        let t_assign = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let t_revoke = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200);
        let proof = manager_authority_proof(&state, &manager_id).expect("manager proof");
        state.roles.assignments.push(
            AuthorizedRoleAssignment::signed_by(
                RoleAssignment {
                    role_id: [5u8; 16],
                    member_id: other_id,
                    generation: 1,
                    revoked: false,
                    signed_at: t_assign,
                },
                manager_id,
                &manager,
            )
            .with_authority(proof),
        );
        state.verify(&state.clone(), &params).unwrap();

        // Revoke the manager's own assignment after t_assign, then prune the member.
        state
            .roles
            .assignments
            .retain(|a| a.assignment.member_id != manager_id);
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id: [5u8; 16],
                member_id: manager_id,
                generation: 2,
                revoked: true,
                signed_at: t_revoke,
            },
            &owner,
        ));
        state
            .members
            .members
            .retain(|m| m.member.id() != manager_id);

        state
            .verify(&state.clone(), &params)
            .expect("historical manager proof keeps the assignment verifiable");
    }

    /// The new permission must stay out of the signed bytes when it is off,
    /// so roles signed before it existed keep verifying.
    #[test]
    fn role_without_key_permission_roundtrips_unchanged() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let role = Role {
            id: [8u8; 16],
            name: "reader".to_string(),
            generation: 1,
            can_manage_access: false,
            can_distribute_keys: false,
            can_edit_posts: false,
            can_delete_posts: false,
            can_close_posts: false,
            can_pin_posts: false,
            can_move_posts: false,
            can_manage_trash: false,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted: false,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        };

        let mut original = Vec::new();
        ciborium::into_writer(&role, &mut original).unwrap();
        assert!(!String::from_utf8_lossy(&original).contains("can_distribute_keys"));

        let decoded: Role = ciborium::from_reader(&original[..]).unwrap();
        let mut again = Vec::new();
        ciborium::into_writer(&decoded, &mut again).unwrap();
        assert_eq!(original, again);

        let signature = sign_struct(&role, &owner);
        assert!(verify_struct(&decoded, &signature, &owner.verifying_key()).is_ok());
    }

    /// An admin can assign a role; the verifier must accept the same signer
    /// set as `apply_delta`.
    #[test]
    fn an_admin_can_assign_a_role() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let admin_sk = ForaSigningKey::from_bytes(&[6u8; 32]);
        let member_sk = ForaSigningKey::from_bytes(&[7u8; 32]);
        let params = params(&owner);
        let owner_id = params.owner_id();
        let admin_id = admin_sk.member_id();
        let member_id = member_sk.member_id();

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        for sk in [&admin_sk, &member_sk] {
            state
                .members
                .members
                .push(member_record(sk, owner_id, &owner));
        }
        state.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        ));
        state
            .roles
            .roles
            .push(AuthorizedRole::new(role_record([9u8; 16], "staff", false), &owner));
        let proof = admin_authority_proof(&state, &admin_id).expect("admin proof");
        state
            .roles
            .assignments
            .push(
                AuthorizedRoleAssignment::signed_by(
                    RoleAssignment {
                        role_id: [9u8; 16],
                        member_id,
                        generation: 1,
                        revoked: false,
                        signed_at: std::time::SystemTime::UNIX_EPOCH,
                    },
                    admin_id,
                    &admin_sk,
                )
                .with_optional_authority(Some(proof)),
            );

        state
            .roles
            .verify(&state, &params)
            .expect("an admin may assign a role");
    }

    /// An owner-signed admin record is not a lifetime pass: once the owner
    /// revokes it, the signer cannot vouch for new records with the proof.
    #[test]
    fn a_revoked_admin_cannot_vouch_for_new_records() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let admin_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let admin_id = admin_sk.member_id();
        let params = params(&owner);
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        };
        let record = AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        );
        state.admin.admins.push(record.clone());
        let proof = AuthorityProof {
            admin: Some(record),
            grant: None,
        };
        verify_admin_authority(&state, &params, &admin_id, Some(&proof), 8, SystemTime::UNIX_EPOCH)
            .expect("a current admin passes");

        state.admin.admins.clear();
        state
            .admin
            .revoked
            .push(AuthorizedAdminRevocation::new(admin_id, 2, &owner));
        let error = verify_admin_authority(&state, &params, &admin_id, Some(&proof), 8, SystemTime::UNIX_EPOCH)
            .expect_err("the revoked adminship cannot vouch");
        assert!(error.contains("revoked"), "{error}");

        // Re-appointment with a higher generation restores the power.
        state.admin.revoked.clear();
        state.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 3,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        ));
        verify_admin_authority(&state, &params, &admin_id, None, 8, SystemTime::UNIX_EPOCH)
            .expect("the new appointment grants the power");
    }

    #[test]
    fn role_permission_removal_and_scope_narrowing_revoke_historical_proof() {
        let owner = ForaSigningKey::from_bytes(&[10u8; 32]);
        let mod_sk = ForaSigningKey::from_bytes(&[11u8; 32]);
        let mod_id = mod_sk.member_id();
        let params = params(&owner);
        let section_a = MessageId::from_bytes([0xAAu8; 32]);
        let section_b = MessageId::from_bytes([0xBBu8; 32]);
        let t_create = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let t_before_edit = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(150);
        let t_edit = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200);
        let t_after_edit = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(250);

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        };
        state
            .members
            .members
            .push(member_record(&mod_sk, owner.member_id(), &owner));

        // Gen 1: global moderator with `can_delete_posts` and empty (board-wide) scope.
        let mut role_v1 = role_record([0x55u8; 16], "mod", false);
        role_v1.can_delete_posts = true;
        role_v1.scope = Vec::new();
        role_v1.signed_at = t_create;
        state.roles.roles.push(AuthorizedRole::new(role_v1.clone(), &owner));
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id: role_v1.id,
                member_id: mod_id,
                generation: 1,
                revoked: false,
                signed_at: t_create,
            },
            &owner,
        ));

        // Capture historical proof at gen 1.
        let proof = moderation_authority_proof(&state, &mod_id, ModerationPower::Delete, &[section_b])
            .expect("gen 1 role grants delete over section_b");

        // Gen 2: narrow scope to `[section_a]` without deleting the role.
        let mut role_v2 = role_v1.clone();
        role_v2.generation = 2;
        role_v2.scope = vec![section_a];
        role_v2.signed_at = t_edit;
        state.roles.roles = vec![AuthorizedRole::new(role_v2.clone(), &owner)];

        // Action strictly before the edit still verifies via historical proof.
        verify_moderation_authority(
            &state,
            &params,
            &mod_id,
            ModerationPower::Delete,
            &[section_b],
            Some(&proof),
            t_before_edit,
        )
        .expect("action before scope narrowing remains valid");

        // Action at/after the edit over narrowed-out `section_b` MUST be rejected.
        assert!(
            verify_moderation_authority(
                &state,
                &params,
                &mod_id,
                ModerationPower::Delete,
                &[section_b],
                Some(&proof),
                t_after_edit,
            )
            .is_err(),
            "historical proof must not bypass scope narrowing"
        );
        // Action over still-allowed `section_a` still passes.
        verify_moderation_authority(
            &state,
            &params,
            &mod_id,
            ModerationPower::Delete,
            &[section_a],
            Some(&proof),
            t_after_edit,
        )
        .expect("section_a remains in scope");

        // Gen 3: remove `can_delete_posts` completely without deleting the role.
        let mut role_v3 = role_v2;
        role_v3.generation = 3;
        role_v3.can_delete_posts = false;
        role_v3.signed_at = t_edit;
        state.roles.roles = vec![AuthorizedRole::new(role_v3, &owner)];

        assert!(
            verify_moderation_authority(
                &state,
                &params,
                &mod_id,
                ModerationPower::Delete,
                &[section_a],
                Some(&proof),
                t_after_edit,
            )
            .is_err(),
            "historical proof must not bypass permission removal"
        );
    }

    #[test]
    fn revoked_and_reappointed_admin_preserves_earlier_records() {
        let owner = ForaSigningKey::from_bytes(&[10u8; 32]);
        let admin_sk = ForaSigningKey::from_bytes(&[11u8; 32]);
        let params = params(&owner);
        let admin_id = admin_sk.member_id();
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        };
        state
            .members
            .members
            .push(member_record(&admin_sk, owner.member_id(), &owner));

        let t_first_appoint = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let t_record = t_first_appoint + std::time::Duration::from_secs(60);
        let t_revoke = t_first_appoint + std::time::Duration::from_secs(120);
        let t_reappoint = t_first_appoint + std::time::Duration::from_secs(180);

        // Term 1: Owner appoints admin at gen 1, admin captures proof and signs a record at t_record.
        let term1_admin = AuthorizedAdmin::new(
            crate::board_state::admin::Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: t_first_appoint,
                appointed_at: Some(t_first_appoint),
                can_edit_news: false,
            },
            &owner,
        );
        state.admin.admins = vec![term1_admin.clone()];
        let proof = AuthorityProof {
            admin: Some(term1_admin),
            grant: None,
        };
        verify_admin_authority(&state, &params, &admin_id, Some(&proof), 4, t_record)
            .expect("term 1 record verifies while active");

        // Owner revokes admin at gen 2.
        state.admin.admins.clear();
        state.admin.revoked = vec![
            crate::board_state::admin::AuthorizedAdminRevocation::new_at_with_appointment(
                admin_id,
                2,
                t_revoke,
                Some(t_first_appoint),
                &owner,
            ),
        ];
        verify_admin_authority(&state, &params, &admin_id, Some(&proof), 4, t_record)
            .expect("term 1 record survives revocation via historical proof");

        // Owner re-appoints the same admin at gen 3 with a newer appointed_at (t_reappoint > t_record).
        state.admin.revoked.clear();
        state.admin.admins = vec![AuthorizedAdmin::new(
            crate::board_state::admin::Admin {
                member_id: admin_id,
                generation: 3,
                signed_at: t_reappoint,
                appointed_at: Some(t_reappoint),
                can_edit_news: true,
            },
            &owner,
        )];
        verify_admin_authority(&state, &params, &admin_id, Some(&proof), 4, t_record)
            .expect("term 1 record MUST survive re-appointment by falling through to proof.admin");

        // Backdated record from before Term 1 must still be rejected.
        let t_too_early = t_first_appoint - std::time::Duration::from_secs(10);
        assert!(
            verify_admin_authority(&state, &params, &admin_id, Some(&proof), 4, t_too_early)
                .is_err(),
            "record predating term 1 appointment must still fail"
        );
    }
}
