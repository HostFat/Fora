//! Sharded per-board member directory, kept outside the parent board state.
//!
//! A board with 10,000 members carried ~3.35 MiB of `AuthorizedMember` records
//! inline, and every join rewrote and re-broadcast the parent board. Members
//! now live in deterministic buckets (`MEMBER_SHARD_COUNT` fixed shards
//! addressed by `{ owner, bucket }`):
//! - no owner is needed online to open new pages,
//! - each join is a ~0.4 KiB delta to one shard with zero writes to the parent
//!   board,
//! - each shard entry is self-verifying (carrying its invite chain or invite
//!   token) so the contract validates deltas without fetching the other shards.

use crate::sort::CompactSort;
use crate::board_state::configuration::AuthorizedConfigurationV1;
use crate::board_state::invites::{join_message, AuthorizedInviteToken};
use crate::board_state::member::{AuthorizedMember, MemberId, MembersV1};
use crate::board_state::ownership::{AuthorizedOwnerTransfer, MAX_OWNER_TRANSFERS};
use crate::board_state::rate_limit::system_time_ms;
use crate::board_state::roles::AuthorityProof;
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    identity_key_set_id, sig_tie_hash, AlgId, KeySetId, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Fixed number of deterministic member buckets per board.
pub const MEMBER_SHARD_COUNT: u16 = 64;
/// Hard cap on entries in one shard, enforced by the contract.
pub const MAX_MEMBERS_PER_SHARD: usize = 400;
/// Maximum invite-chain depth accepted inside one shard entry.
pub const MAX_MEMBER_INVITE_CHAIN: usize = 16;
/// Maximum nested authority proof depth when verifying delegated invite tokens
/// inside a standalone shard contract.
const MAX_SHARD_AUTHORITY_DEPTH: u8 = 8;

/// Verify that `keys` is a valid hybrid verifying key set bound to the
/// 32-byte `expected_owner: KeySetId` from contract parameters.
pub fn verify_owner_keys_binding(
    keys: &VerifyingKeySet,
    expected_owner: &KeySetId,
) -> Result<(), String> {
    if identity_key_set_id(keys) != *expected_owner {
        return Err("owner_keys does not match contract parameter owner".to_string());
    }
    if keys.get(AlgId::ED25519).is_none() || keys.get(AlgId::ML_DSA_65).is_none() {
        return Err("owner_keys must include Ed25519 and ML-DSA-65 verifying keys".to_string());
    }
    Ok(())
}

/// Merge an optional incoming `owner_keys` into `target`, verifying binding to
/// `expected_owner` and enforcing immutability once set.
pub fn merge_owner_keys(
    target: &mut Option<VerifyingKeySet>,
    incoming: &Option<VerifyingKeySet>,
    expected_owner: &KeySetId,
) -> Result<bool, String> {
    if let Some(keys) = incoming {
        verify_owner_keys_binding(keys, expected_owner)?;
        match target {
            None => {
                *target = Some(keys.clone());
                return Ok(true);
            }
            Some(existing) if existing == keys => {}
            Some(_) => {
                return Err("founding owner_keys are immutable once set".to_string());
            }
        }
    }
    Ok(false)
}

/// Deterministic bucket index for a member id.
pub fn member_shard_bucket(member_id: &MemberId) -> u16 {
    let digest = blake3::hash(member_id.as_bytes());
    let prefix = u16::from_le_bytes([digest.as_bytes()[0], digest.as_bytes()[1]]);
    prefix % MEMBER_SHARD_COUNT
}

/// Contract parameters for one member shard of a board.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct MemberShardParametersV1 {
    pub owner: KeySetId,
    pub bucket: u16,
}

impl MemberShardParametersV1 {
    pub fn owner_id(&self) -> MemberId {
        self.owner.to_member_id()
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.bucket >= MEMBER_SHARD_COUNT {
            return Err(format!(
                "member shard bucket {} out of range (max {})",
                self.bucket,
                MEMBER_SHARD_COUNT - 1
            ));
        }
        Ok(())
    }
}

/// One member record plus the proof material needed to verify it independently
/// of the other shards.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct MemberShardEntryV1 {
    pub member: AuthorizedMember,
    /// Ancestor member records from `member.invited_by` up to a board owner
    /// (or to a token-joined ancestor). Empty when invited directly by an
    /// owner or joined via token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invite_chain: Vec<AuthorizedMember>,
    /// Invite token used when `member` (or the root of `invite_chain`) joined
    /// through an invite link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_token: Option<AuthorizedInviteToken>,
    /// Founding-to-current ownership transfer chain when the inviter or token
    /// signer is a post-transfer owner (or an admin appointed by one). Empty
    /// on boards that never transferred ownership.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    /// Owner-signed board configuration snapshot needed to verify an Open Join
    /// entry independently inside a standalone shard or topic contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_config: Option<AuthorizedConfigurationV1>,
}

/// Self-contained cryptographic proof that a member belongs to `board_owner`,
/// reusable across standalone per-board contracts (`profile`, `activity`,
/// `moderation`) without fetching the parent board or member shards.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct MemberProofV1 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    /// Membership entry proving the member's invite chain or invite token.
    /// `None` only when the subject is itself a verified owner in
    /// `ownership_transfers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<Box<MemberShardEntryV1>>,
}

/// One verified ownership epoch along a board's ownership transfer chain.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OwnerEpoch {
    pub key: VerifyingKeySet,
    pub valid_from: i64,
    pub valid_until: Option<i64>,
}

/// Resolve the owner verifying key set valid at `at_ms` along a verified epoch list.
/// Returns `None` if `epochs` is empty.
pub fn owner_key_at_epochs(epochs: &[OwnerEpoch], at_ms: i64) -> Option<&VerifyingKeySet> {
    epochs
        .iter()
        .rev()
        .find(|epoch| epoch.valid_from <= at_ms)
        .or_else(|| epochs.first())
        .map(|epoch| &epoch.key)
}

/// Verify an owner-signed ownership transfer chain starting at `founding_owner`
/// and return the `(key, valid_from, valid_until)` epochs.
///
/// Standalone proofs do not carry a full board admin roster or authority root
/// commitment, so emergency admin-quorum succession transfers cannot be safely
/// verified standalone and are rejected here.
pub fn verify_ownership_epochs(
    founding_owner: &VerifyingKeySet,
    transfers: &[AuthorizedOwnerTransfer],
) -> Result<Vec<OwnerEpoch>, String> {
    if transfers.len() > MAX_OWNER_TRANSFERS {
        return Err("ownership transfer chain exceeds maximum length".to_string());
    }
    let mut epochs: Vec<OwnerEpoch> = vec![OwnerEpoch {
        key: founding_owner.clone(),
        valid_from: i64::MIN,
        valid_until: None,
    }];
    let mut from_key = founding_owner.clone();
    let mut from_id = MemberId::from(&from_key);
    let mut generation = 1u64;
    let mut last_time = 0i64;

    for entry in transfers {
        let transfer = &entry.transfer;
        if transfer.from != from_id {
            return Err("standalone ownership transfer chain is broken".to_string());
        }
        if transfer.generation != generation {
            return Err("standalone ownership transfer generation is not sequential".to_string());
        }
        let at = system_time_ms(transfer.transferred_at);
        if at < last_time {
            return Err("standalone ownership transfer time goes backwards".to_string());
        }
        if transfer.to == transfer.from {
            return Err("owner cannot transfer board to itself".to_string());
        }
        if MemberId::from(&transfer.to_key) != transfer.to {
            return Err("ownership transfer target key does not match id".to_string());
        }

        if !entry.succession_approvals.is_empty() {
            return Err(
                "emergency succession transfers cannot be verified in standalone proofs without a full board authority commitment"
                    .to_string(),
            );
        }
        entry.verify_signature(&from_key)?;

        if let Some(prev) = epochs.last_mut() {
            prev.valid_until = Some(at);
        }
        from_key = transfer.to_key.clone();
        from_id = transfer.to;
        epochs.push(OwnerEpoch {
            key: from_key.clone(),
            valid_from: at,
            valid_until: None,
        });
        generation += 1;
        last_time = at;
    }

    Ok(epochs)
}

/// Deterministically merge incoming ownership transfer snapshots into `target`
/// using canonical `OwnershipV1::cleanup` ordering (`(generation, digest, sig_tie_hash)`),
/// truncating broken suffixes on gen-1 forks while rejecting forged incoming transfers.
pub fn merge_ownership_transfers(
    founding_owner: &VerifyingKeySet,
    target: &mut Vec<AuthorizedOwnerTransfer>,
    incoming: &[AuthorizedOwnerTransfer],
) -> Result<(), String> {
    if incoming.is_empty() {
        return Ok(());
    }
    for entry in incoming {
        if !entry.succession_approvals.is_empty() {
            return Err(
                "emergency succession transfers cannot be verified in standalone proofs without a full board authority commitment"
                    .to_string(),
            );
        }
        if entry.transfer.generation == 0
            || entry.transfer.generation > MAX_OWNER_TRANSFERS as u64
        {
            return Err("standalone ownership transfer generation is out of range".to_string());
        }
        if entry.transfer.to == entry.transfer.from {
            return Err("owner cannot transfer board to itself".to_string());
        }
        if MemberId::from(&entry.transfer.to_key) != entry.transfer.to {
            return Err("ownership transfer target key does not match id".to_string());
        }
    }

    let mut candidates: Vec<AuthorizedOwnerTransfer> = target
        .iter()
        .chain(incoming.iter())
        .cloned()
        .collect();
    candidates.compact_sort_by_cached_key(|entry| {
        (
            entry.transfer.generation,
            entry.transfer.digest(),
            sig_tie_hash(&entry.signature),
        )
    });
    candidates.dedup();

    // Verify that every incoming transfer belongs to at least one cryptographically
    // valid chain rooted at `founding_owner` in `target ∪ incoming` so forged
    // transfers are rejected while valid concurrent forks merge cleanly.
    let mut valid_keys_by_gen: HashMap<u64, Vec<(MemberId, VerifyingKeySet, i64)>> = HashMap::new();
    valid_keys_by_gen.insert(
        0,
        vec![(MemberId::from(founding_owner), founding_owner.clone(), 0)],
    );
    let mut verified_candidates: Vec<AuthorizedOwnerTransfer> = Vec::new();
    for entry in &candidates {
        let gen = entry.transfer.generation;
        let at = system_time_ms(entry.transfer.transferred_at);
        let extends_valid_parent = valid_keys_by_gen
            .get(&(gen - 1))
            .is_some_and(|parents| {
                parents.iter().any(|(from_id, from_key, prev_at)| {
                    *from_id == entry.transfer.from
                        && at >= *prev_at
                        && entry.verify_signature(from_key).is_ok()
                })
            });
        if extends_valid_parent {
            valid_keys_by_gen.entry(gen).or_default().push((
                entry.transfer.to,
                entry.transfer.to_key.clone(),
                at,
            ));
            verified_candidates.push(entry.clone());
        }
    }
    for entry in incoming {
        if !verified_candidates.contains(entry) {
            return Err("invalid or unchained ownership transfer in delta".to_string());
        }
    }

    // Canonical `OwnershipV1::cleanup` chain selection: lowest `(digest, sig_tie_hash)`
    // at each sequential generation wins, truncating broken suffixes on forks.
    let mut canonical: Vec<AuthorizedOwnerTransfer> = Vec::new();
    for generation in 1..=(MAX_OWNER_TRANSFERS as u64) {
        let mut accepted = false;
        for entry in verified_candidates
            .iter()
            .filter(|entry| entry.transfer.generation == generation)
        {
            canonical.push(entry.clone());
            if verify_ownership_epochs(founding_owner, &canonical).is_ok() {
                accepted = true;
                break;
            }
            canonical.pop();
        }
        if !accepted {
            break;
        }
    }
    *target = canonical;
    Ok(())
}

/// Verify an ownership transfer chain starting at `founding_owner` and return
/// every valid owner key set along the chain (including `founding_owner`).
pub fn verify_ownership_chain(
    founding_owner: &VerifyingKeySet,
    transfers: &[AuthorizedOwnerTransfer],
) -> Result<Vec<VerifyingKeySet>, String> {
    let epochs = verify_ownership_epochs(founding_owner, transfers)?;
    let mut keys = Vec::with_capacity(epochs.len());
    for epoch in epochs {
        if !keys.contains(&epoch.key) {
            keys.push(epoch.key);
        }
    }
    Ok(keys)
}

/// Verify that `member_id` / `member_vk` is a valid member (or owner) of the
/// board anchored at `board_owner`.
pub fn verify_member_proof(
    board_owner: &VerifyingKeySet,
    member_id: &MemberId,
    member_vk: &VerifyingKeySet,
    proof: Option<&MemberProofV1>,
) -> Result<(), String> {
    if MemberId::from(member_vk) != *member_id {
        return Err("member key does not match member id".to_string());
    }
    if member_vk == board_owner {
        return Ok(());
    }
    let proof = proof.ok_or_else(|| "non-owner record requires a membership proof".to_string())?;
    let owner_epochs = verify_ownership_epochs(board_owner, &proof.ownership_transfers)?;
    if owner_epochs.iter().any(|epoch| epoch.key == *member_vk) {
        return Ok(());
    }
    let entry = proof
        .membership
        .as_deref()
        .ok_or_else(|| "membership proof is missing its member record".to_string())?;
    if entry.member.member.member_vk != *member_vk || entry.member.member.id() != *member_id {
        return Err("membership proof does not match the signer".to_string());
    }
    entry.verify_against_epochs(board_owner, &owner_epochs)
}

/// Verify that `signer` / `signer_key` holds moderation/resolution authority
/// (owner, admin, or role with `can_delete_posts` / `can_manage_trash`) on the
/// board anchored at `board_owner`, without needing the parent board state.
pub fn verify_moderation_proof_standalone(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
) -> Result<(), String> {
    verify_moderation_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        None,
    )
}

/// Epoch-aware variant of [`verify_moderation_proof_standalone`] that checks
/// owner/admin authority at `at_ms` so deposed owners cannot verify
/// post-transfer moderation actions.
pub fn verify_moderation_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
) -> Result<(), String> {
    verify_role_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        at_ms,
        |role| role.can_delete_posts || role.can_manage_trash,
        "report resolution",
    )
}

/// Standalone verification that `signer` / `signer_key` can retire images
/// (owner, admin, or role with `can_retire_images`).
pub fn verify_image_retire_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
) -> Result<(), String> {
    verify_role_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        at_ms,
        |role| role.can_retire_images,
        "image retirement",
    )
}

/// Standalone verification that `signer` / `signer_key` can issue member warnings
/// or temporary suspensions (owner, admin, or role with `can_delete_posts` or `can_manage_trash`).
pub fn verify_member_moderation_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
) -> Result<(), String> {
    verify_role_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        at_ms,
        |role| role.can_delete_posts || role.can_manage_trash,
        "member moderation",
    )
}

/// Standalone verification that `signer` / `signer_key` is the board owner or
/// an admin (used for board-level secret distribution).
pub fn verify_admin_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
) -> Result<(), String> {
    verify_role_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        at_ms,
        |_| false,
        "board secret distribution",
    )
}

/// Standalone verification that `signer` / `signer_key` can distribute Trash
/// secrets (owner, admin, or role with `can_manage_trash`).
pub fn verify_trash_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
) -> Result<(), String> {
    verify_role_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        at_ms,
        |role| role.can_manage_trash,
        "trash secret distribution",
    )
}

/// Standalone verification that `signer` / `signer_key` can distribute
/// category secrets (owner, admin, or role with `can_distribute_keys`).
pub fn verify_category_distributor_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
) -> Result<(), String> {
    verify_role_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        at_ms,
        |role| role.can_distribute_keys,
        "category secret distribution",
    )
}

/// Standalone verification that `signer` / `signer_key` can distribute private
/// board/category/trash secrets (owner, admin, or role with `can_distribute_keys`
/// or `can_manage_trash`).
pub fn verify_distributor_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
) -> Result<(), String> {
    verify_role_proof_standalone_at(
        board_owner,
        signer,
        signer_key,
        proof,
        ownership_transfers,
        at_ms,
        |role| role.can_distribute_keys || role.can_manage_trash,
        "secret distribution",
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_role_proof_standalone_at(
    board_owner: &VerifyingKeySet,
    signer: &MemberId,
    signer_key: &VerifyingKeySet,
    proof: Option<&AuthorityProof>,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    at_ms: Option<i64>,
    role_allows: impl Fn(&crate::board_state::roles::Role) -> bool,
    action_label: &str,
) -> Result<(), String> {
    if MemberId::from(signer_key) != *signer {
        return Err(format!("{action_label} signer key does not match signer id"));
    }
    let owner_epochs = verify_ownership_epochs(board_owner, ownership_transfers)?;
    let valid_owner_key = match at_ms {
        Some(ms) => owner_key_at_epochs(&owner_epochs, ms)
            .ok_or_else(|| "ownership epochs are empty".to_string())?
            .clone(),
        None => owner_epochs
            .last()
            .map(|e| e.key.clone())
            .unwrap_or_else(|| board_owner.clone()),
    };
    if *signer_key == valid_owner_key {
        return Ok(());
    }
    if MemberShardEntryV1::verify_standalone_admin_authority(
        &owner_epochs,
        signer,
        proof,
        MAX_SHARD_AUTHORITY_DEPTH,
        at_ms,
    )
    .is_ok()
    {
        return Ok(());
    }
    let proof = proof.ok_or_else(|| {
        format!("non-owner {action_label} requires an authority proof")
    })?;
    let grant = proof.grant.as_ref().ok_or_else(|| {
        format!("{action_label} authority proof has neither admin nor role grant")
    })?;
    if grant.role.role.generation == 0 || grant.role.role.generation == u64::MAX {
        return Err(format!("{action_label} proof role generation is out of range"));
    }
    if grant.assignment.assignment.generation == 0
        || grant.assignment.assignment.generation == u64::MAX
    {
        return Err(format!(
            "{action_label} proof role assignment generation is out of range"
        ));
    }
    if grant.role.role.deleted || !role_allows(&grant.role.role) {
        return Err(format!("{action_label} proof role does not grant {action_label}"));
    }
    if grant.assignment.assignment.role_id != grant.role.role.id
        || grant.assignment.assignment.member_id != *signer
        || grant.assignment.assignment.revoked
    {
        return Err("resolution proof assignment does not match signer or role".to_string());
    }

    let role_ms = system_time_ms(grant.role.role.signed_at);
    let assign_ms = system_time_ms(grant.assignment.assignment.signed_at);
    if let Some(ms) = at_ms {
        if grant.role.role.signed_at != std::time::SystemTime::UNIX_EPOCH && role_ms > ms {
            return Err(format!("{action_label} proof role was signed after the action"));
        }
        if grant.assignment.assignment.signed_at != std::time::SystemTime::UNIX_EPOCH
            && assign_ms > ms
        {
            return Err(format!(
                "{action_label} proof role assignment was signed after the action"
            ));
        }
    }
    let role_owner_key = owner_key_at_epochs(&owner_epochs, role_ms)
        .ok_or_else(|| "ownership epochs are empty".to_string())?
        .clone();
    let role_owner_id = MemberId::from(&role_owner_key);
    let role_signer = grant.role.signer.unwrap_or(role_owner_id);
    let role_key = if role_signer == role_owner_id {
        role_owner_key
    } else {
        let key = grant
            .role
            .signer_key
            .as_ref()
            .ok_or_else(|| "resolution role proof is missing signer key".to_string())?
            .clone();
        if MemberId::from(&key) != role_signer {
            return Err("resolution role proof signer key mismatch".to_string());
        }
        key
    };
    verify_struct(&grant.role.role, &grant.role.signature, &role_key)
        .map_err(|error| format!("invalid role signature in resolution proof: {error}"))?;
    MemberShardEntryV1::verify_standalone_admin_authority(
        &owner_epochs,
        &role_signer,
        grant.role.authority.as_deref(),
        MAX_SHARD_AUTHORITY_DEPTH - 1,
        Some(role_ms),
    )?;

    let assign_owner_key = owner_key_at_epochs(&owner_epochs, assign_ms)
        .ok_or_else(|| "ownership epochs are empty".to_string())?
        .clone();
    let assign_owner_id = MemberId::from(&assign_owner_key);
    let assign_signer = grant.assignment.signer.unwrap_or(assign_owner_id);
    if assign_signer == *signer {
        return Err("resolution role assignment proof cannot be self-granted".to_string());
    }
    let assign_key = if assign_signer == assign_owner_id {
        assign_owner_key
    } else {
        let key = grant
            .assignment
            .signer_key
            .as_ref()
            .ok_or_else(|| "resolution assignment proof is missing signer key".to_string())?
            .clone();
        if MemberId::from(&key) != assign_signer {
            return Err("resolution assignment proof signer key mismatch".to_string());
        }
        key
    };
    verify_struct(
        &grant.assignment.assignment,
        &grant.assignment.signature,
        &assign_key,
    )
    .map_err(|error| format!("invalid assignment signature in resolution proof: {error}"))?;
    MemberShardEntryV1::verify_standalone_manager_authority(
        &owner_epochs,
        &assign_signer,
        grant.assignment.authority.as_deref(),
        MAX_SHARD_AUTHORITY_DEPTH - 1,
        Some(assign_ms),
    )
}

impl MemberShardEntryV1 {
    pub fn member_id(&self) -> MemberId {
        self.member.member.id()
    }

    pub fn verify(
        &self,
        params: &MemberShardParametersV1,
        owner_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        params.verify()?;
        verify_owner_keys_binding(owner_keys, &params.owner)?;
        let member_id = self.member.member.id();

        if member_shard_bucket(&member_id) != params.bucket {
            return Err(format!(
                "member {:?} belongs to bucket {}, not {}",
                member_id,
                member_shard_bucket(&member_id),
                params.bucket
            ));
        }
        let owner_epochs = verify_ownership_epochs(owner_keys, &self.ownership_transfers)?;
        self.verify_against_epochs(owner_keys, &owner_epochs)
    }

    pub(crate) fn verify_against_epochs(
        &self,
        founding_owner: &VerifyingKeySet,
        owner_epochs: &[OwnerEpoch],
    ) -> Result<(), String> {
        let founding_owner_id = MemberId::from(founding_owner);
        let member_id = self.member.member.id();
        let owner_by_id: HashMap<MemberId, VerifyingKeySet> = owner_epochs
            .iter()
            .map(|epoch| (MemberId::from(&epoch.key), epoch.key.clone()))
            .collect();

        if self.member.member.owner_member_id != founding_owner_id {
            return Err("member shard entry belongs to another board".to_string());
        }
        if self.invite_chain.len() > MAX_MEMBER_INVITE_CHAIN {
            return Err("member shard invite chain is too long".to_string());
        }
        for ancestor in &self.invite_chain {
            if ancestor.member.owner_member_id != founding_owner_id {
                return Err("invite chain member belongs to another board".to_string());
            }
        }

        if let Some(proof) = &self.member.member.join_proof {
            return Self::verify_token_member(
                &self.member,
                proof,
                self.invite_token.as_ref(),
                founding_owner,
                owner_epochs,
            );
        }

        if self.member.member.invited_by == member_id {
            if let Some(open_join) = &self.member.member.open_join {
                return Self::verify_open_join_member(
                    &self.member,
                    open_join,
                    self.board_config.as_ref(),
                    founding_owner,
                    owner_epochs,
                );
            }
            // Self-signed non-token entries cannot be verified without the parent
            // board's ownership history (former owners remain on the parent board),
            // so accepting them in a standalone shard would allow unauthenticated
            // shard filling.
            return Err("self-signed non-token members are not accepted in member shards".to_string());
        }

        if let Some(cred) = &self.member.member.open_join {
            cred.verify_against_policy(&self.member.member.id(), 0, None, false)?;
        }

        if let Some(inviter_owner_key) = owner_by_id.get(&self.member.member.invited_by) {
            return self
                .member
                .verify_signature(inviter_owner_key)
                .map_err(|error| format!("invalid owner-invited member signature: {error}"));
        }

        // Multi-hop invite chain verified cryptographically up to any verified
        // owner in the chain or a verified invite token.
        let chain_by_id: HashMap<MemberId, &AuthorizedMember> = self
            .invite_chain
            .iter()
            .map(|entry| (entry.member.id(), entry))
            .collect();
        let mut current = &self.member;
        let mut visited = HashSet::new();

        for _ in 0..=MAX_MEMBER_INVITE_CHAIN {
            let current_id = current.member.id();
            if !visited.insert(current_id) {
                return Err("circular invite chain in member shard entry".to_string());
            }
            if let Some(proof) = &current.member.join_proof {
                return Self::verify_token_member(
                    current,
                    proof,
                    self.invite_token.as_ref(),
                    founding_owner,
                    owner_epochs,
                );
            }
            if current.member.invited_by == current_id {
                if let Some(open_join) = &current.member.open_join {
                    return Self::verify_open_join_member(
                        current,
                        open_join,
                        self.board_config.as_ref(),
                        founding_owner,
                        owner_epochs,
                    );
                }
                return Err(
                    "self-signed non-token ancestor is not accepted in member shards".to_string(),
                );
            }
            if let Some(cred) = &current.member.open_join {
                cred.verify_against_policy(&current.member.id(), 0, None, false)?;
            }
            if let Some(inviter_owner_key) = owner_by_id.get(&current.member.invited_by) {
                return current
                    .verify_signature(inviter_owner_key)
                    .map_err(|error| format!("invalid invite chain owner signature: {error}"));
            }
            let inviter = chain_by_id
                .get(&current.member.invited_by)
                .ok_or_else(|| {
                    format!(
                        "missing inviter {:?} in member shard invite chain",
                        current.member.invited_by
                    )
                })?;
            current
                .verify_signature(&inviter.member.member_vk)
                .map_err(|error| format!("invalid invite chain signature: {error}"))?;
            current = inviter;
        }

        Err("member shard invite chain exceeds maximum depth".to_string())
    }

    pub(crate) fn verify_standalone_admin_authority(
        owner_epochs: &[OwnerEpoch],
        signer: &MemberId,
        proof: Option<&AuthorityProof>,
        depth: u8,
        at_ms: Option<i64>,
    ) -> Result<(), String> {
        let valid_owner = match at_ms {
            Some(ms) => owner_key_at_epochs(owner_epochs, ms)
                .ok_or_else(|| "ownership epochs are empty".to_string())?,
            None => owner_epochs
                .last()
                .map(|e| &e.key)
                .ok_or_else(|| "ownership epochs are empty".to_string())?,
        };
        if MemberId::from(valid_owner) == *signer {
            return Ok(());
        }
        if depth == 0 {
            return Err("member shard authority proof is nested too deeply".to_string());
        }
        let proof = proof
            .ok_or_else(|| "non-owner invite token in member shard requires an authority proof".to_string())?;
        if let Some(admin) = &proof.admin {
            let admin_ms = system_time_ms(admin.admin.signed_at);
            let owner_at_appointment = owner_key_at_epochs(owner_epochs, admin_ms)
                .ok_or_else(|| "ownership epochs are empty".to_string())?;
            let time_ok = match at_ms {
                Some(ms) => {
                    admin.admin.signed_at == std::time::SystemTime::UNIX_EPOCH || admin_ms <= ms
                }
                None => true,
            };
            if admin.admin.id() == *signer
                && time_ok
                && admin.verify_signature(owner_at_appointment).is_ok()
            {
                return Ok(());
            }
        }
        Err("member shard signer lacks a valid owner-signed admin proof".to_string())
    }

    pub(crate) fn verify_standalone_manager_authority(
        owner_epochs: &[OwnerEpoch],
        signer: &MemberId,
        proof: Option<&AuthorityProof>,
        depth: u8,
        at_ms: Option<i64>,
    ) -> Result<(), String> {
        let valid_owner = match at_ms {
            Some(ms) => owner_key_at_epochs(owner_epochs, ms)
                .ok_or_else(|| "ownership epochs are empty".to_string())?,
            None => owner_epochs
                .last()
                .map(|e| &e.key)
                .ok_or_else(|| "ownership epochs are empty".to_string())?,
        };
        if MemberId::from(valid_owner) == *signer {
            return Ok(());
        }
        if Self::verify_standalone_admin_authority(owner_epochs, signer, proof, depth, at_ms)
            .is_ok()
        {
            return Ok(());
        }
        if depth == 0 {
            return Err("member shard authority proof is nested too deeply".to_string());
        }
        let proof = proof
            .ok_or_else(|| "non-owner invite token in member shard requires an authority proof".to_string())?;
        let grant = proof
            .grant
            .as_ref()
            .ok_or_else(|| "member shard authority proof has neither valid admin nor role grant".to_string())?;
        if grant.role.role.generation == 0 || grant.role.role.generation == u64::MAX {
            return Err("member shard proof role generation is out of range".to_string());
        }
        if grant.assignment.assignment.generation == 0
            || grant.assignment.assignment.generation == u64::MAX
        {
            return Err("member shard proof role assignment generation is out of range".to_string());
        }
        if grant.role.role.deleted || !grant.role.role.can_manage_access {
            return Err("member shard proof role does not grant access management".to_string());
        }
        if grant.assignment.assignment.role_id != grant.role.role.id
            || grant.assignment.assignment.member_id != *signer
            || grant.assignment.assignment.revoked
        {
            return Err("member shard proof assignment does not match signer or role".to_string());
        }

        let role_ms = system_time_ms(grant.role.role.signed_at);
        let assign_ms = system_time_ms(grant.assignment.assignment.signed_at);
        if let Some(ms) = at_ms {
            if grant.role.role.signed_at != std::time::SystemTime::UNIX_EPOCH && role_ms > ms {
                return Err("member shard proof role was signed after the action".to_string());
            }
            if grant.assignment.assignment.signed_at != std::time::SystemTime::UNIX_EPOCH
                && assign_ms > ms
            {
                return Err(
                    "member shard proof role assignment was signed after the action".to_string(),
                );
            }
        }
        let role_owner_key = owner_key_at_epochs(owner_epochs, role_ms)
            .ok_or_else(|| "ownership epochs are empty".to_string())?
            .clone();
        let role_owner_id = MemberId::from(&role_owner_key);
        let role_signer = grant.role.signer.unwrap_or(role_owner_id);
        let role_key = if role_signer == role_owner_id {
            role_owner_key
        } else {
            let key = grant
                .role
                .signer_key
                .as_ref()
                .ok_or_else(|| "member shard role proof is missing signer key".to_string())?
                .clone();
            if MemberId::from(&key) != role_signer {
                return Err("member shard role proof signer key mismatch".to_string());
            }
            key
        };
        verify_struct(&grant.role.role, &grant.role.signature, &role_key)
            .map_err(|error| format!("invalid role signature in member shard proof: {error}"))?;
        Self::verify_standalone_admin_authority(
            owner_epochs,
            &role_signer,
            grant.role.authority.as_deref(),
            depth - 1,
            Some(role_ms),
        )?;

        let assign_owner_key = owner_key_at_epochs(owner_epochs, assign_ms)
            .ok_or_else(|| "ownership epochs are empty".to_string())?
            .clone();
        let assign_owner_id = MemberId::from(&assign_owner_key);
        let assign_signer = grant.assignment.signer.unwrap_or(assign_owner_id);
        if assign_signer == *signer {
            return Err("member shard role assignment proof cannot be self-granted".to_string());
        }
        let assign_key = if assign_signer == assign_owner_id {
            assign_owner_key
        } else {
            let key = grant
                .assignment
                .signer_key
                .as_ref()
                .ok_or_else(|| "member shard assignment proof is missing signer key".to_string())?
                .clone();
            if MemberId::from(&key) != assign_signer {
                return Err("member shard assignment proof signer key mismatch".to_string());
            }
            key
        };
        verify_struct(
            &grant.assignment.assignment,
            &grant.assignment.signature,
            &assign_key,
        )
        .map_err(|error| format!("invalid role assignment signature in member shard proof: {error}"))?;
        Self::verify_standalone_manager_authority(
            owner_epochs,
            &assign_signer,
            grant.assignment.authority.as_deref(),
            depth - 1,
            Some(assign_ms),
        )
    }

    fn verify_token_member(
        member: &AuthorizedMember,
        proof: &crate::board_state::invites::JoinProof,
        invite_token: Option<&AuthorizedInviteToken>,
        founding_owner: &VerifyingKeySet,
        owner_epochs: &[OwnerEpoch],
    ) -> Result<(), String> {
        if member.member.invited_by != member.member.id() {
            return Err("a token-joined member must be self-signed".to_string());
        }
        member
            .verify_signature(&member.member.member_vk)
            .map_err(|error| format!("invalid token-joined member signature: {error}"))?;
        if let Some(cred) = &member.member.open_join {
            cred.verify_against_policy(&member.member.id(), 0, None, false)?;
        }

        let token = invite_token
            .ok_or_else(|| "token-joined member shard entry requires its invite token".to_string())?;
        if token.token.id != proof.token_id {
            return Err("invite token id does not match join proof".to_string());
        }
        if token.token.deleted {
            return Err("invite token is deleted".to_string());
        }
        let token_ms = token.token.created_at.map(system_time_ms);
        let owner_at_token = owner_key_at_epochs(owner_epochs, token_ms.unwrap_or(0))
            .ok_or_else(|| "ownership epochs are empty".to_string())?
            .clone();
        let owner_at_token_id = MemberId::from(&owner_at_token);
        let (signer_id, signer_key) = match (token.signer, token.signer_key.as_ref()) {
            (None, _) => (owner_at_token_id, owner_at_token),
            (Some(signer), _) if signer == owner_at_token_id => (signer, owner_at_token),
            (Some(signer), Some(key)) if MemberId::from(key) == signer => (signer, key.clone()),
            _ => {
                return Err("invite token signer key is missing or mismatched".to_string());
            }
        };
        verify_struct(&token.token, &token.signature, &signer_key)
            .map_err(|error| format!("invalid invite token signature: {error}"))?;
        if signer_id != owner_at_token_id {
            Self::verify_standalone_manager_authority(
                owner_epochs,
                &signer_id,
                token.authority.as_deref(),
                MAX_SHARD_AUTHORITY_DEPTH,
                token_ms,
            )?;
        }

        let founding_owner_id = identity_key_set_id(founding_owner);
        proof.verify(
            &token.token.verifying_key,
            &join_message(&founding_owner_id, &member.member.id()),
        )
    }

    fn verify_open_join_member(
        member: &AuthorizedMember,
        cred: &crate::board_state::identity_proof::OpenJoinCredentialV1,
        board_config: Option<&AuthorizedConfigurationV1>,
        founding_owner: &VerifyingKeySet,
        owner_epochs: &[OwnerEpoch],
    ) -> Result<(), String> {
        if member.member.invited_by != member.member.id() {
            return Err("an open-joined member must be self-signed".to_string());
        }
        if member.member.member_vk.get(AlgId::ED25519).is_none()
            || member.member.member_vk.get(AlgId::ML_DSA_65).is_none()
        {
            return Err(
                "open-joined member key must include Ed25519 and ML-DSA-65 verifying keys"
                    .to_string(),
            );
        }

        let auth_cfg = board_config.ok_or_else(|| {
            "open-joined member shard entry requires an owner-signed board configuration"
                .to_string()
        })?;
        let cfg = &auth_cfg.configuration;
        if cfg.owner_member_id != MemberId::from(founding_owner) {
            return Err("open-join board configuration belongs to another board".to_string());
        }
        cfg.validate()?;
        let required_algs = cfg.required_sig_algs()?;
        let cfg_ms = system_time_ms(cfg.updated_at);
        let owner_at_cfg = owner_key_at_epochs(owner_epochs, cfg_ms)
            .ok_or_else(|| "ownership epochs are empty".to_string())?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &auth_cfg.configuration,
            &auth_cfg.signature,
            owner_at_cfg,
            &required_algs,
        )
        .map_err(|error| format!("invalid open-join board configuration signature: {error}"))?;

        member
            .verify_signature_with_algs(&member.member.member_vk, &required_algs)
            .map_err(|error| format!("invalid open-joined member signature: {error}"))?;

        if cfg.privacy_mode != crate::board_state::privacy::PrivacyMode::Public {
            return Err("open join is only allowed on public boards".to_string());
        }
        if !cfg.open_join_enabled {
            return Err("open join is not enabled in the signed board configuration".to_string());
        }

        cred.verify_against_policy(
            &member.member.id(),
            cfg.min_identity_pow_bits,
            cfg.ghostkey_bypass_min_usd,
            cfg.ghostkey_only_join,
        )?;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct MemberShardStateV1 {
    /// Founding board owner's full hybrid [`VerifyingKeySet`], bound to `params.owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<MemberShardEntryV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct MemberShardDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<MemberShardEntryV1>,
}

fn entry_tie(e: &MemberShardEntryV1) -> ([u8; 32], [u8; 32]) {
    let sig = sig_tie_hash(&e.member.signature);
    let mut bytes = Vec::new();
    let _ = ciborium::ser::into_writer(e, &mut bytes);
    (sig, *blake3::hash(&bytes).as_bytes())
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct MemberShardSummaryV1 {
    #[serde(default)]
    pub has_owner_keys: bool,
    /// Map from `MemberId` to canonical `entry_tie` `(sig_tie_hash, cbor_blake3)`
    /// so concurrent entries for the same member converge directionally over delta sync.
    #[serde(default)]
    pub member_ties: BTreeMap<MemberId, ([u8; 32], [u8; 32])>,
    /// Maximum retained `MemberId` when the shard is at `MAX_MEMBERS_PER_SHARD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<MemberId>,
}

impl MemberShardStateV1 {
    pub fn verify(&self, params: &MemberShardParametersV1) -> Result<(), String> {
        params.verify()?;
        if let Some(keys) = &self.owner_keys {
            verify_owner_keys_binding(keys, &params.owner)?;
        }
        if self.entries.len() > MAX_MEMBERS_PER_SHARD {
            return Err(format!(
                "member shard exceeds cap: {} > {}",
                self.entries.len(),
                MAX_MEMBERS_PER_SHARD
            ));
        }
        if self.entries.is_empty() {
            return Ok(());
        }
        let owner_keys = self
            .owner_keys
            .as_ref()
            .ok_or_else(|| "member shard state is missing founding owner_keys".to_string())?;
        let mut seen = HashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            if !seen.insert(entry.member_id()) {
                return Err("duplicate member in member shard".to_string());
            }
            entry.verify(params, owner_keys)?;
        }
        MembersV1::verify_unique_external_credentials(self.entries.iter().map(|e| &e.member))?;
        if self
            .entries
            .windows(2)
            .any(|pair| pair[0].member_id().as_bytes() >= pair[1].member_id().as_bytes())
        {
            return Err("member shard entries are not in canonical normalized order".to_string());
        }
        Ok(())
    }

    /// Apply a delta verifying only the incoming entries. Existing entries are
    /// already verified; duplicate member ids and duplicate external credentials
    /// (GhostKey / Viso) are resolved deterministically and union exceeding
    /// `MAX_MEMBERS_PER_SHARD` is capped deterministically (lowest `MemberId`
    /// bytes) for total, convergent merges.
    pub fn apply_delta(
        &mut self,
        params: &MemberShardParametersV1,
        delta: &MemberShardDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        let mut next_owner_keys = self.owner_keys.clone();
        merge_owner_keys(&mut next_owner_keys, &delta.owner_keys, &params.owner)?;

        let mut by_id: std::collections::BTreeMap<[u8; 32], MemberShardEntryV1> = self
            .entries
            .iter()
            .cloned()
            .map(|entry| (*entry.member_id().as_bytes(), entry))
            .collect();

        if !delta.entries.is_empty() {
            let owner_keys = next_owner_keys
                .as_ref()
                .ok_or_else(|| "member shard delta requires founding owner_keys".to_string())?;
            for entry in &delta.entries {
                let key = *entry.member_id().as_bytes();
                if let Some(existing) = by_id.get(&key) {
                    if existing == entry {
                        continue;
                    }
                    entry.verify(params, owner_keys)?;
                    if entry_tie(entry) < entry_tie(existing) {
                        by_id.insert(key, entry.clone());
                    }
                    continue;
                }
                entry.verify(params, owner_keys)?;
                by_id.insert(key, entry.clone());
            }
        }

        // Enforce GhostKey & Viso uniqueness deterministically across the shard
        // in canonical MemberId order (lowest MemberId wins on concurrent collision).
        let mut seen_ghostkeys: HashSet<[u8; 8]> = HashSet::new();
        let mut seen_visos: HashSet<[u8; 32]> = HashSet::new();
        let mut deduped = Vec::with_capacity(by_id.len().min(MAX_MEMBERS_PER_SHARD));
        for entry in by_id.into_values() {
            if let Some(oj) = &entry.member.member.open_join {
                let gk = oj.ghostkey_fingerprint_if_valid();
                let vp = oj.viso_pk().map(|k| k.to_bytes());
                if gk.is_some_and(|fp| seen_ghostkeys.contains(&fp))
                    || vp.is_some_and(|pk| seen_visos.contains(&pk))
                {
                    continue;
                }
                if let Some(fp) = gk {
                    seen_ghostkeys.insert(fp);
                }
                if let Some(pk) = vp {
                    seen_visos.insert(pk);
                }
            }
            deduped.push(entry);
            if deduped.len() >= MAX_MEMBERS_PER_SHARD {
                break;
            }
        }

        self.owner_keys = next_owner_keys;
        self.entries = deduped;
        Ok(())
    }

    pub fn summarize(&self) -> MemberShardSummaryV1 {
        let retention_floor = if self.entries.len() >= MAX_MEMBERS_PER_SHARD {
            self.entries
                .iter()
                .map(MemberShardEntryV1::member_id)
                .max_by_key(|id| *id.as_bytes())
        } else {
            None
        };
        MemberShardSummaryV1 {
            has_owner_keys: self.owner_keys.is_some(),
            member_ties: self
                .entries
                .iter()
                .map(|entry| (entry.member_id(), entry_tie(entry)))
                .collect(),
            retention_floor,
        }
    }

    pub fn delta(&self, summary: &MemberShardSummaryV1) -> Option<MemberShardDeltaV1> {
        let owner_keys = (!summary.has_owner_keys)
            .then(|| self.owner_keys.clone())
            .flatten();
        let missing: Vec<MemberShardEntryV1> = self
            .entries
            .iter()
            .filter(|entry| {
                let id = entry.member_id();
                if let Some(peer_tie) = summary.member_ties.get(&id) {
                    return entry_tie(entry) < *peer_tie;
                }
                if let Some(max_id) = summary.retention_floor {
                    if id.as_bytes() > max_id.as_bytes() {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        if owner_keys.is_none() && missing.is_empty() {
            None
        } else {
            Some(MemberShardDeltaV1 {
                owner_keys,
                entries: missing,
            })
        }
    }
}

/// Overlay verified member shard entries onto a board's `MembersV1` for display
/// and client-side operations. Filters out banned members (and descendants of
/// banned members), validates token-joined entries against active board invite
/// tokens, enforces cross-shard GhostKey/Viso uniqueness, and verifies
/// former-owner self-registrations against `ownership`.
pub fn merge_into_members<'a>(
    entries: impl IntoIterator<Item = &'a MemberShardEntryV1>,
    board: &ChatBoardStateV1,
    params: &ChatBoardParametersV1,
    target: &mut MembersV1,
) {
    let owner_id = params.owner_id();
    let current_owner = board.ownership.current_owner(params);
    let banned_ids: HashSet<MemberId> = board
        .bans
        .0
        .iter()
        .map(|ban| ban.ban.banned_user)
        .collect();
    let mut known: HashSet<MemberId> = target
        .members
        .iter()
        .map(|member| member.member.id())
        .collect();
    let mut seen_ghostkeys: HashSet<[u8; 8]> = HashSet::new();
    let mut seen_visos: HashSet<[u8; 32]> = HashSet::new();
    for existing in &target.members {
        if let Some(oj) = &existing.member.open_join {
            if let Some(fp) = oj.ghostkey_fingerprint_if_valid() {
                seen_ghostkeys.insert(fp);
            }
            if let Some(vpk) = oj.viso_pk() {
                seen_visos.insert(vpk.to_bytes());
            }
        }
    }

    // Sort incoming entries deterministically by MemberId so cross-shard
    // external credential deduplication is independent of shard iteration order.
    let mut sorted_entries: Vec<&'a MemberShardEntryV1> = entries.into_iter().collect();
    sorted_entries.compact_sort_by_key(|entry| entry.member_id());

    for entry in sorted_entries {
        let id = entry.member_id();
        if id == current_owner || known.contains(&id) || banned_ids.contains(&id) {
            continue;
        }
        if entry.member.member.owner_member_id != owner_id {
            continue;
        }
        if entry
            .invite_chain
            .iter()
            .any(|ancestor| {
                banned_ids.contains(&ancestor.member.id())
                    || ancestor.member.open_join.as_ref().is_some_and(|oj| {
                        oj.ghostkey_fingerprint_if_valid()
                            .is_some_and(|fp| board.bans.is_ghostkey_banned(&fp))
                            || oj
                                .viso_pk()
                                .is_some_and(|vpk| board.bans.is_viso_pk_banned(&vpk))
                    })
            })
        {
            continue;
        }
        let mut entry_gk: Option<[u8; 8]> = None;
        let mut entry_viso: Option<[u8; 32]> = None;
        if let Some(oj) = &entry.member.member.open_join {
            entry_gk = oj.ghostkey_fingerprint_if_valid();
            entry_viso = oj.viso_pk().map(|k| k.to_bytes());
            if entry_gk
                .is_some_and(|fp| board.bans.is_ghostkey_banned(&fp) || seen_ghostkeys.contains(&fp))
                || oj
                    .viso_pk()
                    .is_some_and(|vpk| {
                        board.bans.is_viso_pk_banned(&vpk) || seen_visos.contains(&vpk.to_bytes())
                    })
            {
                continue;
            }
        }

        // Token-joined entries must match an active token and existing role on
        // the parent board, so revoked tokens cannot admit members in overlay.
        if let Some(proof) = &entry.member.member.join_proof {
            let Some(token) = board.invites.token(&proof.token_id) else {
                continue;
            };
            if board.roles.role(&token.role_id).is_none() {
                continue;
            }
            if proof
                .verify(
                    &token.verifying_key,
                    &join_message(&params.owner, &entry.member.member.id()),
                )
                .is_err()
            {
                continue;
            }
            if let Some(cred) = &entry.member.member.open_join {
                if cred
                    .verify_against_policy(&entry.member.member.id(), 0, None, false)
                    .is_err()
                {
                    continue;
                }
            }
        } else if entry.member.member.invited_by == id {
            if let Some(open_join) = &entry.member.member.open_join {
                // Valid open-join member: verify self-signature and credential
                // cryptographic integrity (ban checks already ran above).
                if entry
                    .member
                    .verify_signature(&entry.member.member.member_vk)
                    .is_err()
                    || open_join
                        .verify_against_policy(&entry.member.member.id(), 0, None, false)
                        .is_err()
                {
                    continue;
                }
            } else if !board.ownership.was_owner(&id) {
                // Self-registered former owner: only valid if this key actually
                // owned the board before a transfer.
                continue;
            }
        } else if let Some(cred) = &entry.member.member.open_join {
            if cred
                .verify_against_policy(&entry.member.member.id(), 0, None, false)
                .is_err()
            {
                continue;
            }
        }

        if let Some(fp) = entry_gk {
            seen_ghostkeys.insert(fp);
        }
        if let Some(pk) = entry_viso {
            seen_visos.insert(pk);
        }
        known.insert(id);
        target.members.push(entry.member.clone());
    }

    target.members.compact_sort_by_key(|member| member.member.id());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::ban::{AuthorizedUserBan, UserBan};
    use crate::board_state::invites::{
        AuthorizedInviteToken, InviteToken, JoinProof,
    };
    use crate::board_state::member::Member;
    use crate::board_state::roles::{AuthorizedRole, Role};
    use crate::board_state::OwnerKeysV1;
    use crate::crypto::ForaSigningKey;
    use std::time::SystemTime;

    fn key(seed: u8) -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[seed; 32])
    }

    fn owner_invited(owner: &ForaSigningKey, member_sk: &ForaSigningKey) -> AuthorizedMember {
        let owner_id = owner.member_id();
        AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            owner,
        )
    }

    fn two_keys_same_bucket(start_seed: u64) -> (u16, ForaSigningKey, ForaSigningKey) {
        let mut seen: HashMap<u16, ForaSigningKey> = HashMap::new();
        let mut seed = start_seed;
        loop {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&seed.to_le_bytes());
            seed += 1;
            let sk = ForaSigningKey::from_bytes(&bytes);
            let b = member_shard_bucket(&sk.member_id());
            if let Some(first) = seen.remove(&b) {
                return (b, first, sk);
            }
            seen.insert(b, sk);
        }
    }

    #[test]
    fn owner_invited_member_verifies_in_its_bucket() {
        let owner = key(1);
        let alice = key(2);
        let member = owner_invited(&owner, &alice);
        let bucket = member_shard_bucket(&member.member.id());
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket,
        };
        let entry = MemberShardEntryV1 {
            member,
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        };

        let mut state = MemberShardStateV1::default();
        state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![entry.clone()],
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), 1);
        state.verify(&params).unwrap();

        // Idempotent duplicate delta does not grow the shard.
        state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: None,
                    entries: vec![entry],
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), 1);
    }

    #[test]
    fn wrong_bucket_is_rejected() {
        let owner = key(1);
        let alice = key(2);
        let member = owner_invited(&owner, &alice);
        let wrong_bucket = (member_shard_bucket(&member.member.id()) + 1) % MEMBER_SHARD_COUNT;
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: wrong_bucket,
        };
        let entry = MemberShardEntryV1 {
            member,
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let mut state = MemberShardStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![entry],
                },
            )
            .is_err());
    }

    #[test]
    fn multi_hop_invite_chain_verifies_without_other_shards() {
        let owner = key(1);
        let alice = key(2);
        let bob = key(3);
        let owner_id = owner.member_id();
        let alice_member = owner_invited(&owner, &alice);
        let bob_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: alice_member.member.id(),
                member_vk: bob.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &alice,
        );
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&bob_member.member.id()),
        };
        let entry = MemberShardEntryV1 {
            member: bob_member,
            invite_chain: vec![alice_member],
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let mut state = MemberShardStateV1::default();
        state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![entry],
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
    }

    #[test]
    fn token_joined_member_verifies_and_respects_board_overlay_revocation() {
        let owner = key(1);
        let link_sk = key(7);
        let bob = key(8);
        let owner_id = owner.member_id();
        let bob_id = bob.member_id();
        let role_id = [5u8; 16];

        let token = AuthorizedInviteToken::new(
            InviteToken {
                id: [9u8; 16],
                verifying_key: link_sk.token_verifying_key(),
                role_id,
                label: "Test".to_string(),
                max_uses: None,
                not_after: None,
                includes_category_keys: false,
                created_at: Some(SystemTime::UNIX_EPOCH),
                generation: 1,
                deleted: false,
            },
            &owner,
        );
        let proof = JoinProof::new(
            token.token.id,
            &link_sk,
            &join_message(&owner.key_set_id(), &bob_id),
        );
        let bob_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: bob_id,
                member_vk: bob.verifying_key(),
                join_proof: Some(proof),
                open_join: None,
            },
            &bob,
        );

        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&bob_id),
        };
        let entry = MemberShardEntryV1 {
            member: bob_member,
            invite_chain: Vec::new(),
            invite_token: Some(token.clone()),
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let mut state = MemberShardStateV1::default();
        state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![entry],
                },
            )
            .unwrap();
        state.verify(&params).unwrap();

        let board_params = ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        let mut board = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        };
        board.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "Member".to_string(),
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
                signed_at: SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));
        board.invites.tokens.push(token);

        let mut merged = MembersV1::default();
        merge_into_members(&state.entries, &board, &board_params, &mut merged);
        assert_eq!(merged.members.len(), 1);

        // Once banned on the parent board, the overlay hides the member.
        board.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH,
                banned_user: bob_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner,
        ));
        let mut merged_after_ban = MembersV1::default();
        merge_into_members(&state.entries, &board, &board_params, &mut merged_after_ban);
        assert!(merged_after_ban.members.is_empty());
    }

    #[test]
    fn summarize_and_delta_send_only_missing_members() {
        let owner = key(1);
        let (bucket, sk1, sk2) = two_keys_same_bucket(10);
        let bucket_entries = vec![
            MemberShardEntryV1 {
                member: owner_invited(&owner, &sk1),
                invite_chain: Vec::new(),
                invite_token: None,
                ownership_transfers: Vec::new(),
                board_config: None,
            },
            MemberShardEntryV1 {
                member: owner_invited(&owner, &sk2),
                invite_chain: Vec::new(),
                invite_token: None,
                ownership_transfers: Vec::new(),
                board_config: None,
            },
        ];
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket,
        };

        let mut peer_a = MemberShardStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![bucket_entries[0].clone()],
                },
            )
            .unwrap();
        let mut peer_b = MemberShardStateV1::default();
        peer_b
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: bucket_entries.clone(),
                },
            )
            .unwrap();

        let summary_a = peer_a.summarize();
        let delta = peer_b.delta(&summary_a).expect("delta carries one member");
        assert_eq!(delta.entries.len(), 1);
        assert_eq!(delta.entries[0].member_id(), bucket_entries[1].member_id());
        peer_a.apply_delta(&params, &delta).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn self_signed_non_token_member_is_rejected() {
        let owner = key(1);
        let attacker = key(99);
        let owner_id = owner.member_id();
        let attacker_id = attacker.member_id();
        let bogus = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: attacker_id,
                member_vk: attacker.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &attacker,
        );
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&attacker_id),
        };
        let entry = MemberShardEntryV1 {
            member: bogus,
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let mut state = MemberShardStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![entry],
                },
            )
            .is_err());
    }

    #[test]
    fn forged_non_owner_invite_token_without_authority_is_rejected() {
        let owner = key(1);
        let attacker = key(50);
        let link_sk = key(51);
        let bob = key(52);
        let owner_id = owner.member_id();
        let attacker_id = attacker.member_id();
        let bob_id = bob.member_id();

        // Attacker mints their own token without any owner-signed authority.
        let forged_token = AuthorizedInviteToken::signed_by(
            InviteToken {
                id: [42u8; 16],
                verifying_key: link_sk.token_verifying_key(),
                role_id: [1u8; 16],
                label: "Forged".to_string(),
                max_uses: None,
                not_after: None,
                includes_category_keys: false,
                created_at: Some(SystemTime::UNIX_EPOCH),
                generation: 1,
                deleted: false,
            },
            attacker_id,
            &attacker,
        );
        let proof = JoinProof::new(
            forged_token.token.id,
            &link_sk,
            &join_message(&owner.key_set_id(), &bob_id),
        );
        let bob_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: bob_id,
                member_vk: bob.verifying_key(),
                join_proof: Some(proof),
                open_join: None,
            },
            &bob,
        );
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&bob_id),
        };
        let entry = MemberShardEntryV1 {
            member: bob_member,
            invite_chain: Vec::new(),
            invite_token: Some(forged_token),
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let mut state = MemberShardStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![entry],
                },
            )
            .is_err());
    }

    #[test]
    fn delegated_admin_and_role_manager_tokens_verify_with_authority_proof() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};
        use crate::board_state::roles::{
            AuthorizedRoleAssignment, RoleAssignment, RoleGrantProof,
        };

        let owner = key(1);
        let owner_vk = owner.verifying_key();
        let admin_sk = key(20);
        let manager_sk = key(21);
        let link_admin_sk = key(22);
        let link_mgr_sk = key(23);
        let bob = key(24);
        let carol = key(25);
        let owner_id = owner.member_id();
        let admin_id = admin_sk.member_id();
        let manager_id = manager_sk.member_id();
        let bob_id = bob.member_id();
        let carol_id = carol.member_id();

        let admin_record = AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        );
        let admin_proof = AuthorityProof {
            admin: Some(admin_record),
            grant: None,
        };

        // 1) Admin-delegated invite token verifies.
        let admin_token = AuthorizedInviteToken::signed_by(
            InviteToken {
                id: [61u8; 16],
                verifying_key: link_admin_sk.token_verifying_key(),
                role_id: [2u8; 16],
                label: "Admin link".to_string(),
                max_uses: None,
                not_after: None,
                includes_category_keys: false,
                created_at: Some(SystemTime::UNIX_EPOCH),
                generation: 1,
                deleted: false,
            },
            admin_id,
            &admin_sk,
        )
        .with_authority(admin_proof.clone());
        let bob_proof = JoinProof::new(
            admin_token.token.id,
            &link_admin_sk,
            &join_message(&owner.key_set_id(), &bob_id),
        );
        let bob_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: bob_id,
                member_vk: bob.verifying_key(),
                join_proof: Some(bob_proof),
                open_join: None,
            },
            &bob,
        );
        let bob_entry = MemberShardEntryV1 {
            member: bob_member,
            invite_chain: Vec::new(),
            invite_token: Some(admin_token),
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let bob_params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&bob_id),
        };
        bob_entry
            .verify(&bob_params, &owner_vk)
            .expect("admin token verifies");

        // 2) Role-manager-delegated invite token verifies (role + assignment by admin).
        let role_id = [7u8; 16];
        let auth_role = AuthorizedRole::signed_by(
            Role {
                id: role_id,
                name: "AccessMgr".to_string(),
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
                signed_at: SystemTime::UNIX_EPOCH,
            },
            admin_id,
            &admin_sk,
        )
        .with_authority(admin_proof.clone());
        let auth_assignment = AuthorizedRoleAssignment::signed_by(
            RoleAssignment {
                member_id: manager_id,
                role_id,
                generation: 1,
                revoked: false,
                signed_at: SystemTime::UNIX_EPOCH,
            },
            admin_id,
            &admin_sk,
        )
        .with_authority(admin_proof);
        let mgr_proof = AuthorityProof {
            admin: None,
            grant: Some(Box::new(RoleGrantProof {
                role: auth_role,
                assignment: auth_assignment,
            })),
        };
        let mgr_token = AuthorizedInviteToken::signed_by(
            InviteToken {
                id: [62u8; 16],
                verifying_key: link_mgr_sk.token_verifying_key(),
                role_id,
                label: "Mgr link".to_string(),
                max_uses: None,
                not_after: None,
                includes_category_keys: false,
                created_at: Some(SystemTime::UNIX_EPOCH),
                generation: 1,
                deleted: false,
            },
            manager_id,
            &manager_sk,
        )
        .with_authority(mgr_proof);
        let carol_proof = JoinProof::new(
            mgr_token.token.id,
            &link_mgr_sk,
            &join_message(&owner.key_set_id(), &carol_id),
        );
        let carol_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: carol_id,
                member_vk: carol.verifying_key(),
                join_proof: Some(carol_proof),
                open_join: None,
            },
            &carol,
        );
        let carol_entry = MemberShardEntryV1 {
            member: carol_member,
            invite_chain: Vec::new(),
            invite_token: Some(mgr_token),
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let carol_params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&carol_id),
        };
        carol_entry
            .verify(&carol_params, &owner_vk)
            .expect("role-manager token verifies");
    }

    #[test]
    fn post_transfer_and_post_succession_owners_can_admit_shard_members() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};
        use crate::board_state::ownership::{
            AuthorizedOwnerTransfer, AuthorizedSuccessionVoteV1, OutgoingOwnerAction,
            OwnerTransferV1, SuccessionVoteV1,
        };

        let founding = key(1);
        let founding_vk = founding.verifying_key();
        let admin1 = key(2);
        let admin2 = key(3);
        let successor = key(4);
        let new_member = key(5);
        let founding_id = founding.member_id();
        let admin1_id = admin1.member_id();
        let admin2_id = admin2.member_id();
        let successor_id = successor.member_id();
        let new_member_id = new_member.member_id();

        let t0 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let t1 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200);
        let t2 = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(300);

        // 1) Direct owner transfer founding -> admin1; admin1 invites new_member.
        let direct_transfer = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founding_id,
                to: admin1_id,
                to_key: admin1.verifying_key(),
                generation: 1,
                transferred_at: t1,
                outgoing: OutgoingOwnerAction::KeepAdmin,
            },
            &founding,
        );
        let invited_by_new_owner = AuthorizedMember::new(
            Member {
                owner_member_id: founding_id,
                invited_by: admin1_id,
                member_vk: new_member.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &admin1,
        );
        let params = MemberShardParametersV1 {
            owner: founding.key_set_id(),
            bucket: member_shard_bucket(&new_member_id),
        };
        let entry = MemberShardEntryV1 {
            member: invited_by_new_owner,
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: vec![direct_transfer.clone()],
            board_config: None,
        };
        entry
            .verify(&params, &founding_vk)
            .expect("member invited by post-transfer owner verifies");

        // 2) Emergency succession transfers cannot be verified in standalone proofs
        // without a full board authority commitment.
        let vote1 = AuthorizedSuccessionVoteV1::new(
            SuccessionVoteV1 {
                from: admin1_id,
                to: successor_id,
                to_key: successor.verifying_key(),
                generation: 2,
                voter: admin2_id,
                voter_key: admin2.verifying_key(),
                signed_at: t1 + std::time::Duration::from_secs(10),
            },
            &admin2,
        );
        let vote2 = AuthorizedSuccessionVoteV1::new(
            SuccessionVoteV1 {
                from: admin1_id,
                to: successor_id,
                to_key: successor.verifying_key(),
                generation: 2,
                voter: successor_id,
                voter_key: successor.verifying_key(),
                signed_at: t1 + std::time::Duration::from_secs(10),
            },
            &successor,
        );
        let succession_transfer = AuthorizedOwnerTransfer::new_by_succession(
            OwnerTransferV1 {
                from: admin1_id,
                to: successor_id,
                to_key: successor.verifying_key(),
                generation: 2,
                transferred_at: t2,
                outgoing: OutgoingOwnerAction::Member,
            },
            vec![vote1, vote2],
            &successor,
        );
        let invited_by_successor = AuthorizedMember::new(
            Member {
                owner_member_id: founding_id,
                invited_by: successor_id,
                member_vk: new_member.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &successor,
        );
        let entry_succ = MemberShardEntryV1 {
            member: invited_by_successor.clone(),
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: vec![direct_transfer.clone(), succession_transfer.clone()],
            board_config: None,
        };
        assert!(
            entry_succ.verify(&params, &founding_vk).is_err(),
            "standalone succession proof without full roster commitment must be rejected"
        );

        // 3) A deposed owner cannot appoint an admin after transferring ownership.
        let post_transfer_admin_by_deposed = AuthorizedAdmin::new(
            Admin {
                member_id: admin2_id,
                generation: 1,
                signed_at: t2,
                appointed_at: None,
                can_edit_news: false,
            },
            &founding,
        );
        let epochs = verify_ownership_epochs(&founding_vk, &[direct_transfer]).unwrap();
        assert!(
            MemberShardEntryV1::verify_standalone_admin_authority(
                &epochs,
                &admin2_id,
                Some(&AuthorityProof {
                    admin: Some(post_transfer_admin_by_deposed),
                    grant: None,
                }),
                MAX_SHARD_AUTHORITY_DEPTH,
                Some(system_time_ms(t2)),
            )
            .is_err(),
            "deposed owner cannot appoint admin post-transfer"
        );
        let _ = t0;
    }

    #[test]
    fn member_shard_unsorted_fails_verify_and_total_merge_converges() {
        let owner = ForaSigningKey::from_bytes(&[31u8; 32]);
        let (bucket, k0, k1) = two_keys_same_bucket(1);
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket,
        };
        let make_entry = |sk: &ForaSigningKey| MemberShardEntryV1 {
            member: AuthorizedMember::new(
                Member {
                    owner_member_id: owner.member_id(),
                    invited_by: owner.member_id(),
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner,
            ),
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        };

        let mut a = MemberShardStateV1::default();
        a.apply_delta(
            &params,
            &MemberShardDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                entries: vec![make_entry(&k0)],
            },
        )
        .unwrap();
        let mut b = MemberShardStateV1::default();
        b.apply_delta(
            &params,
            &MemberShardDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                entries: vec![make_entry(&k1)],
            },
        )
        .unwrap();

        let mut ab = a.clone();
        ab.apply_delta(&params, &b.delta(&a.summarize()).unwrap())
            .unwrap();
        let mut ba = b.clone();
        ba.apply_delta(&params, &a.delta(&b.summarize()).unwrap())
            .unwrap();
        assert_eq!(ab, ba);
        ab.verify(&params).unwrap();

        let mut unsorted = ab.clone();
        unsorted.entries.reverse();
        assert!(unsorted.verify(&params).is_err());
    }

    #[test]
    fn merge_into_members_preserves_valid_open_join_and_filters_viso_banned() {
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
        use crate::board_state::identity_proof::{
            viso_connect_message, OpenJoinCredentialV1, VisoDelegationCertV1, VisoIdentityProofV1,
        };
        use data_encoding::HEXLOWER;
        use ed25519_dalek::Signer;

        let owner = key(1);
        let owner_vk = owner.verifying_key();
        let alice = key(2);
        let viso_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let owner_id = owner.member_id();
        let alice_id = alice.member_id();

        let base = "http://127.0.0.1:7509/v1/contract/web/TestBoard/".to_string();
        let challenge = format!("wd1.{}.nonce1", HEXLOWER.encode(alice_id.as_bytes()));
        let ts = 1_796_000_000_000u64;
        let msg = viso_connect_message(&viso_sk.verifying_key(), &base, &challenge, ts);
        let cred = OpenJoinCredentialV1 {
            pow: None,
            viso: Some(VisoIdentityProofV1 {
                viso_pk: viso_sk.verifying_key(),
                delegation: VisoDelegationCertV1 {
                    base,
                    challenge,
                    ts,
                    sig: viso_sk.sign(&msg),
                },
                ante: None,
            }),
            ghostkey: None,
            joined_at: 1_000,
        };
        let alice_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: alice_id,
                member_vk: alice.verifying_key(),
                join_proof: None,
                open_join: Some(cred),
            },
            &alice,
        );
        let auth_cfg = AuthorizedConfigurationV1::new(
            Configuration {
                owner_member_id: owner_id,
                open_join_enabled: true,
                min_identity_pow_bits: 0,
                ..Default::default()
            },
            &owner,
        );
        let entry = MemberShardEntryV1 {
            member: alice_member,
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: Some(auth_cfg.clone()),
        };
        let shard_params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&alice_id),
        };
        entry.verify(&shard_params, &owner_vk).unwrap();

        let board_params = ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        let mut board = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_vk),
            configuration: auth_cfg,
            ..Default::default()
        };

        let mut target = MembersV1::default();
        merge_into_members(std::iter::once(&entry), &board, &board_params, &mut target);
        assert_eq!(target.members.len(), 1);
        assert_eq!(target.members[0].member.id(), alice_id);

        // Once the Viso key is banned on the board, merge_into_members filters Alice out.
        board.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH,
                banned_user: MemberId::from_bytes([0xDDu8; 32]),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: Some(viso_sk.verifying_key()),
            },
            owner_id,
            &owner,
        ));
        let mut target_after_ban = MembersV1::default();
        merge_into_members(
            std::iter::once(&entry),
            &board,
            &board_params,
            &mut target_after_ban,
        );
        assert!(target_after_ban.members.is_empty());
    }

    #[test]
    fn token_join_with_forged_open_join_credential_is_rejected() {
        use crate::board_state::identity_proof::{GhostKeyProofV1, OpenJoinCredentialV1};

        let owner = key(40);
        let owner_vk = owner.verifying_key();
        let owner_id = owner.member_id();
        let alice = key(41);
        let alice_id = alice.member_id();
        let token_sk = key(42);
        let role_id = [0xAAu8; 16];
        let token_id = [0xBBu8; 16];

        let invite_token = AuthorizedInviteToken::new(
            InviteToken {
                id: token_id,
                verifying_key: token_sk.token_verifying_key(),
                role_id,
                max_uses: None,
                not_after: None,
                generation: 1,
                deleted: false,
                label: String::new(),
                created_at: None,
                includes_category_keys: false,
            },
            &owner,
        );
        let proof = JoinProof::new(
            token_id,
            &token_sk,
            &join_message(&owner.key_set_id(), &alice_id),
        );
        let forged_cred = OpenJoinCredentialV1 {
            pow: None,
            viso: None,
            ghostkey: Some(GhostKeyProofV1 {
                scoped_payload: vec![1, 2, 3],
                signature: ed25519_dalek::Signature::from_bytes(&[0u8; 64]),
                certificate_pem: "-----BEGIN GHOSTKEY CERTIFICATE-----\nforged\n-----END GHOSTKEY CERTIFICATE-----".to_string(),
            }),
            joined_at: 1_000,
        };
        let member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: alice_id,
                member_vk: alice.verifying_key(),
                join_proof: Some(proof),
                open_join: Some(forged_cred),
            },
            &alice,
        );
        let entry = MemberShardEntryV1 {
            member,
            invite_chain: Vec::new(),
            invite_token: Some(invite_token.clone()),
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&alice_id),
        };
        assert!(
            entry.verify(&params, &owner_vk).is_err(),
            "token-joined member with forged GhostKey credential must fail shard verify"
        );

        let board_params = ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        let mut board = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_vk),
            ..Default::default()
        };
        board.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "member".to_string(),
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
                signed_at: SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));
        board.invites.tokens.push(invite_token);
        let mut target = MembersV1::default();
        merge_into_members(std::iter::once(&entry), &board, &board_params, &mut target);
        assert!(
            target.members.is_empty(),
            "merge_into_members must skip token-joined member carrying forged credential"
        );
    }

    #[test]
    fn merge_ownership_transfers_truncates_broken_suffix_on_gen1_fork() {
        use crate::board_state::ownership::{OutgoingOwnerAction, OwnerTransferV1};
        use crate::board_state::rate_limit::system_time_from_ms;

        let founder = key(60);
        let a = key(61);
        let b = key(62);
        let c = key(63);
        let founder_vk = founder.verifying_key();

        let t1_a = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founder.member_id(),
                to: a.member_id(),
                to_key: a.verifying_key(),
                generation: 1,
                transferred_at: system_time_from_ms(1_000),
                outgoing: OutgoingOwnerAction::Member,
            },
            &founder,
        );
        let t1_b = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founder.member_id(),
                to: b.member_id(),
                to_key: b.verifying_key(),
                generation: 1,
                transferred_at: system_time_from_ms(1_000),
                outgoing: OutgoingOwnerAction::Member,
            },
            &founder,
        );
        // Determine which gen-1 fork has the lower canonical (digest, sig_tie) and put a gen-2
        // suffix on the LOSING fork so merging must truncate the broken gen-2 suffix.
        let (winner, loser, loser_sk) = if (t1_a.transfer.digest(), sig_tie_hash(&t1_a.signature))
            < (t1_b.transfer.digest(), sig_tie_hash(&t1_b.signature))
        {
            (t1_a, t1_b, &b)
        } else {
            (t1_b, t1_a, &a)
        };
        let t2_on_loser = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: loser_sk.member_id(),
                to: c.member_id(),
                to_key: c.verifying_key(),
                generation: 2,
                transferred_at: system_time_from_ms(2_000),
                outgoing: OutgoingOwnerAction::Member,
            },
            loser_sk,
        );

        let mut chain_ab = vec![loser.clone(), t2_on_loser.clone()];
        merge_ownership_transfers(&founder_vk, &mut chain_ab, std::slice::from_ref(&winner))
            .expect("gen-1 fork merge must succeed and truncate broken suffix");
        assert_eq!(chain_ab, vec![winner.clone()]);
        verify_ownership_epochs(&founder_vk, &chain_ab).unwrap();

        let mut chain_ba = vec![winner.clone()];
        merge_ownership_transfers(&founder_vk, &mut chain_ba, &[loser, t2_on_loser])
            .expect("reverse order merge must also succeed");
        assert_eq!(chain_ba, chain_ab);
    }

    #[test]
    fn member_shard_delta_converges_concurrent_entries_for_same_member() {
        let owner = key(70);
        let inviter = key(71);
        let bob = key(72);
        let owner_vk = owner.verifying_key();
        let params = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: member_shard_bucket(&bob.member_id()),
        };
        let inviter_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner.member_id(),
                invited_by: owner.member_id(),
                member_vk: inviter.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        );
        // Two valid entries for Bob: one invited directly by owner, one by inviter.
        let entry_direct = MemberShardEntryV1 {
            member: AuthorizedMember::new(
                Member {
                    owner_member_id: owner.member_id(),
                    invited_by: owner.member_id(),
                    member_vk: bob.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner,
            ),
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let entry_chain = MemberShardEntryV1 {
            member: AuthorizedMember::new(
                Member {
                    owner_member_id: owner.member_id(),
                    invited_by: inviter.member_id(),
                    member_vk: bob.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &inviter,
            ),
            invite_chain: vec![inviter_member],
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        };
        let mut peer_a = MemberShardStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner_vk.clone()),
                    entries: vec![entry_direct],
                },
            )
            .unwrap();
        let mut peer_b = MemberShardStateV1::default();
        peer_b
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(owner_vk),
                    entries: vec![entry_chain],
                },
            )
            .unwrap();

        // Exactly one direction produces a delta, and applying it converges both peers with zero spin!
        let d_ab = peer_a.delta(&peer_b.summarize());
        let d_ba = peer_b.delta(&peer_a.summarize());
        assert_ne!(d_ab.is_some(), d_ba.is_some(), "tie-break must be strictly directional");
        if let Some(d) = d_ab {
            peer_b.apply_delta(&params, &d).unwrap();
        }
        if let Some(d) = d_ba {
            peer_a.apply_delta(&params, &d).unwrap();
        }
        assert_eq!(peer_a, peer_b);
        assert!(peer_a.delta(&peer_b.summarize()).is_none());
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }
}
