//! Compact board authority for topics.
//!
//! A topic does not need every member, role and ban of the board. It needs the
//! authority records of its participants and moderators. The board authority is
//! committed to a Merkle root; each topic keeps the root and a proof for each
//! member it references. A role or ban change moves one leaf, and the topic
//! only needs that member's new proof.

use crate::sort::CompactSort;
use crate::board_state::ban::{AuthorizedBanRevocation, AuthorizedUserBan};
use crate::board_state::member::{AuthorizedMember, MemberId};
use crate::board_state::member_info::AuthorizedMemberInfo;
use crate::board_state::member_moderation::AuthorizedSuspension;
use crate::board_state::rate_limit::system_time_from_ms;
use crate::board_state::roles::{AuthorizedRole, AuthorizedRoleAssignment};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    identity_key_set_id, sig_tie_hash, AlgId, ForaSigningKey, KeySetId, SignatureSet,
    VerifyingKeySet, REQUIRED_DEFAULT, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};

pub const AUTHORITY_ROOT_VERSION: u8 = 1;
const EMPTY_LEAF: &[u8] = b"fora-authority-empty";

/// The authority records that belong to one member: their member record, the
/// roles they hold (definitions and assignments), bans and suspensions against
/// them, and the revocations of those bans.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct MemberStatusV1 {
    pub member: AuthorizedMember,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<AuthorizedRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignments: Vec<AuthorizedRoleAssignment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bans: Vec<AuthorizedUserBan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocations: Vec<AuthorizedBanRevocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspensions: Vec<AuthorizedSuspension>,
    /// The member's current nickname record. Covered by the root so a board
    /// with thousands of nicknames does not verify each signature again when
    /// the owner-signed root already attests it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_info: Option<AuthorizedMemberInfo>,
}

impl MemberStatusV1 {
    pub fn member_id(&self) -> MemberId {
        self.member.member.id()
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        if ciborium::ser::into_writer(self, &mut bytes).is_err() {
            return [0u8; 32];
        }
        *blake3::hash(&bytes).as_bytes()
    }
}

/// A root committed by the board authority. The epoch is a client timestamp:
/// a topic keeps the highest epoch it has seen, so an older root cannot roll a
/// ban back.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorityRootV1 {
    pub version: u8,
    /// Founding board owner [`KeySetId`] this root belongs to, so a root cannot
    /// be replayed on another board with the same owner and member set.
    #[serde(default)]
    pub board: KeySetId,
    /// Monotonic client timestamp; a newer root wins when merging.
    pub epoch: i64,
    /// Hash of the authority content, so a sync can skip an unchanged set.
    #[serde(default)]
    pub content_hash: i64,
    pub digest: [u8; 32],
}

/// A root signed by the board owner. Members copy this value into their
/// topics, so a topic can verify that the root is the board's canonical one
/// instead of accepting a root assembled by whichever client created it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedAuthorityRootV1 {
    pub root: AuthorityRootV1,
    pub signer: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    pub signature: SignatureSet,
}

impl AuthorizedAuthorityRootV1 {
    pub fn new(root: AuthorityRootV1, owner: &ForaSigningKey) -> Self {
        Self::new_for_board(root, &owner.key_set_id(), owner)
    }

    /// Sign an authority root bound to `founding_board_owner` (`parameters.owner`)
    /// with `signer_owner`, preventing cross-board replay when one owner controls
    /// multiple boards after an ownership transfer.
    pub fn new_for_board(
        mut root: AuthorityRootV1,
        founding_board_owner: &KeySetId,
        signer_owner: &ForaSigningKey,
    ) -> Self {
        root.board = *founding_board_owner;
        Self {
            signature: sign_struct(&root, signer_owner),
            root,
            signer: signer_owner.member_id(),
            signer_key: Some(signer_owner.verifying_key()),
        }
    }

    pub fn verify(&self, owner_key: &VerifyingKeySet) -> Result<(), String> {
        let board_id = identity_key_set_id(owner_key);
        self.verify_for_board(&board_id, owner_key)
    }

    /// Verify that the root is bound to `founding_board_owner` (`parameters.owner`)
    /// and validly signed by `signer_owner_key` (the board owner at `root.epoch`).
    pub fn verify_for_board(
        &self,
        founding_board_owner: &KeySetId,
        signer_owner_key: &VerifyingKeySet,
    ) -> Result<(), String> {
        self.verify_for_board_with_algs(founding_board_owner, signer_owner_key, REQUIRED_DEFAULT)
    }

    pub fn verify_for_board_with_algs(
        &self,
        founding_board_owner: &KeySetId,
        signer_owner_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        if self.signer != MemberId::from(signer_owner_key) {
            return Err("authority root is signed by someone other than the owner".to_string());
        }
        if let Some(key) = &self.signer_key {
            if key != signer_owner_key {
                return Err("authority root signer key does not match the owner".to_string());
            }
        }
        if self.root.board != *founding_board_owner {
            return Err("authority root belongs to another board".to_string());
        }
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.root,
            &self.signature,
            signer_owner_key,
            required,
        )
        .map_err(|error| format!("invalid authority root signature: {error}"))
    }
    pub fn summary_digest(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

/// The board's stored root. It is the last composable field, so its
/// verification sees the authority records that were applied in the same delta.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct AuthorityRootStateV1(pub Option<AuthorizedAuthorityRootV1>);

impl ComposableState for AuthorityRootStateV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = Option<(i64, [u8; 32])>;
    type Delta = AuthorizedAuthorityRootV1;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let Some(root) = &self.0 else {
            return Ok(());
        };
        self.verify_signature(parent_state, parameters)?;
        let tree = AuthorityTreeV1::from_board(parent_state);
        let expected = tree.root(root.root.epoch);
        if expected.digest != root.root.digest {
            return Err("the authority root does not match the board members".to_string());
        }
        if tree.content_hash() != root.root.content_hash {
            return Err("the authority root content hash is stale".to_string());
        }
        Ok(())
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        self.0
            .as_ref()
            .map(|root| (root.root.epoch, root.summary_digest()))
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let current = self.0.as_ref()?;
        let digest = current.summary_digest();
        match old_state_summary {
            Some((prev_epoch, prev_digest))
                if *prev_epoch > current.root.epoch
                    || (*prev_epoch == current.root.epoch && *prev_digest == digest) =>
            {
                None
            }
            _ => Some(current.clone()),
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let last_transfer_ms = parent_state
            .ownership
            .transfers
            .last()
            .map(|t| crate::board_state::rate_limit::system_time_ms(t.transfer.transferred_at));

        if let (Some(existing), Some(last_ms)) = (&self.0, last_transfer_ms) {
            // An ownership transfer invalidates any commitment signed before it;
            // drop it so the new owner can sign a fresh one.
            if existing.root.epoch < last_ms {
                self.0 = None;
            }
        }

        if let Some(root) = delta {
            let required = parent_state.required_sig_algs()?;
            let owner_key = parent_state.ownership.owner_key_at(
                parent_state,
                parameters,
                system_time_from_ms(root.root.epoch),
            )?;
            root.verify_for_board_with_algs(&parameters.owner, &owner_key, &required)?;

            // Ignore a genuinely-signed historical root from before the latest
            // ownership transfer (e.g. gossiped by a peer that has not seen the
            // transfer yet) so merges remain commutative without resurrecting it.
            let superseded = last_transfer_ms.is_some_and(|last_ms| root.root.epoch < last_ms);
            if !superseded {
                let should_replace = match &self.0 {
                    Some(existing) => {
                        root.root.epoch > existing.root.epoch
                            || (root.root.epoch == existing.root.epoch
                                && sig_tie_hash(&root.signature)
                                    < sig_tie_hash(&existing.signature))
                    }
                    None => true,
                };
                if should_replace {
                    self.0 = Some(root.clone());
                }
            }
        }
        // The tree may still change in `post_apply_cleanup` (a member can be
        // pruned); the board verifies the full root after cleanup. Here we
        // only need the signature and the board binding.
        self.verify_signature(parent_state, parameters)
    }
}

impl AuthorityRootStateV1 {
    fn verify_signature(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let Some(root) = &self.0 else {
            return Ok(());
        };
        if let Some(last_transfer) = parent_state.ownership.transfers.last() {
            let last_ms = crate::board_state::rate_limit::system_time_ms(
                last_transfer.transfer.transferred_at,
            );
            if root.root.epoch < last_ms {
                return Err(
                    "Authority root signed by a former owner before the latest ownership transfer is no longer valid"
                        .to_string(),
                );
            }
        }
        let required = parent_state.required_sig_algs()?;
        let owner_key = parent_state.ownership.owner_key_at(
            parent_state,
            parameters,
            system_time_from_ms(root.root.epoch),
        )?;
        root.verify_for_board_with_algs(&parameters.owner, &owner_key, &required)
    }
}

/// One member's leaf and its path to the root. `leaf_count` is the padded tree
/// size, so the verifier knows which levels are padding.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct MemberStatusProofV1 {
    pub status: MemberStatusV1,
    pub index: u32,
    pub leaf_count: u32,
    pub path: Vec<[u8; 32]>,
}

/// A deterministic Merkle tree over the board's member statuses. The leaf set
/// is sorted by member id and padded to a power of two, so every member has a
/// fixed position while the member set is unchanged.
pub struct AuthorityTreeV1 {
    statuses: Vec<MemberStatusV1>,
    leaves: Vec<[u8; 32]>,
    levels: Vec<Vec<[u8; 32]>>,
}

impl AuthorityTreeV1 {
    pub fn new(mut statuses: Vec<MemberStatusV1>) -> Self {
        statuses.compact_sort_by_key(|status| *status.member_id().as_bytes());
        let padded = statuses.len().max(1).next_power_of_two();
        let mut leaves: Vec<[u8; 32]> = statuses
            .iter()
            .map(MemberStatusV1::leaf_hash)
            .collect();
        let empty = *blake3::hash(EMPTY_LEAF).as_bytes();
        leaves.resize(padded, empty);
        let mut levels = vec![leaves.clone()];
        while levels.last().map_or(0, Vec::len) > 1 {
            let previous = levels.last().expect("a level exists");
            let mut next = Vec::with_capacity(previous.len() / 2);
            for pair in previous.chunks(2) {
                let mut bytes = Vec::with_capacity(64);
                bytes.extend_from_slice(&pair[0]);
                bytes.extend_from_slice(pair.get(1).unwrap_or(&empty));
                next.push(*blake3::hash(&bytes).as_bytes());
            }
            levels.push(next);
        }
        Self {
            statuses,
            leaves,
            levels,
        }
    }

    pub fn from_board(state: &ChatBoardStateV1) -> Self {
        use std::collections::{BTreeMap, HashMap};

        // A ban removes the member from the board list but keeps the target
        // record in the ban. The topic still needs a status leaf for that
        // member so it can show the ban and reject new posts.
        let mut members: BTreeMap<MemberId, AuthorizedMember> = state
            .members
            .members
            .iter()
            .map(|member| (member.member.id(), member.clone()))
            .collect();
        for ban in &state.bans.0 {
            if let Some(target) = &ban.ban.target_member {
                members
                    .entry(target.member.id())
                    .or_insert_with(|| target.clone());
            }
        }

        let mut assignments_by_member: HashMap<MemberId, Vec<AuthorizedRoleAssignment>> =
            HashMap::new();
        for assignment in &state.roles.assignments {
            assignments_by_member
                .entry(assignment.assignment.member_id)
                .or_default()
                .push(assignment.clone());
        }
        let mut role_indices_by_id: HashMap<_, Vec<usize>> =
            HashMap::with_capacity(state.roles.roles.len());
        for (idx, role) in state.roles.roles.iter().enumerate() {
            role_indices_by_id
                .entry(role.role.id)
                .or_default()
                .push(idx);
        }
        let mut bans_by_member: HashMap<MemberId, Vec<AuthorizedUserBan>> = HashMap::new();
        for ban in &state.bans.0 {
            bans_by_member
                .entry(ban.ban.banned_user)
                .or_default()
                .push(ban.clone());
        }
        let mut revocations_by_member: HashMap<MemberId, Vec<AuthorizedBanRevocation>> =
            HashMap::new();
        for revocation in &state.ban_revocations.revocations {
            revocations_by_member
                .entry(revocation.revocation.banned_user)
                .or_default()
                .push(revocation.clone());
        }
        let mut suspensions_by_member: HashMap<MemberId, Vec<AuthorizedSuspension>> =
            HashMap::new();
        for suspension in &state.suspensions.suspensions {
            suspensions_by_member
                .entry(suspension.suspension.target)
                .or_default()
                .push(suspension.clone());
        }
        let mut member_info_by_member: HashMap<MemberId, &AuthorizedMemberInfo> =
            HashMap::with_capacity(state.member_info.member_info.len());
        for info in &state.member_info.member_info {
            member_info_by_member
                .entry(info.member_info.member_id)
                .and_modify(|existing| {
                    if existing.member_info.version <= info.member_info.version {
                        *existing = info;
                    }
                })
                .or_insert(info);
        }

        let mut statuses = Vec::with_capacity(members.len());
        for (member_id, member) in members {
            let assignments = assignments_by_member.remove(&member_id).unwrap_or_default();
            let mut matched_role_indices: Vec<usize> = Vec::new();
            for assignment in &assignments {
                if let Some(indices) = role_indices_by_id.get(&assignment.assignment.role_id) {
                    matched_role_indices.extend_from_slice(indices);
                }
            }
            matched_role_indices.compact_sort();
            matched_role_indices.dedup();
            let roles: Vec<AuthorizedRole> = matched_role_indices
                .into_iter()
                .map(|idx| state.roles.roles[idx].clone())
                .collect();
            let bans = bans_by_member.remove(&member_id).unwrap_or_default();
            let revocations = revocations_by_member.remove(&member_id).unwrap_or_default();
            let suspensions = suspensions_by_member.remove(&member_id).unwrap_or_default();
            let member_info = member_info_by_member.get(&member_id).copied().cloned();
            statuses.push(MemberStatusV1 {
                member,
                roles,
                assignments,
                bans,
                revocations,
                suspensions,
                member_info,
            });
        }
        Self::new(statuses)
    }

    pub fn root(&self, epoch: i64) -> AuthorityRootV1 {
        AuthorityRootV1 {
            version: AUTHORITY_ROOT_VERSION,
            board: KeySetId::ZERO,
            epoch,
            content_hash: 0,
            digest: *self
                .levels
                .last()
                .and_then(|level| level.first())
                .unwrap_or(&[0u8; 32]),
        }
    }

    /// Canonical hash of the leaf set. Both the board contract and the client
    /// derive it from the same sorted leaves.
    pub fn content_hash(&self) -> i64 {
        let mut bytes = Vec::with_capacity(self.leaves.len() * 32);
        for leaf in &self.leaves {
            bytes.extend_from_slice(leaf);
        }
        let hash = blake3::hash(&bytes);
        i64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap_or([0u8; 8]))
    }

    pub fn proof(&self, member_id: MemberId) -> Option<MemberStatusProofV1> {
        let index = self
            .statuses
            .iter()
            .position(|status| status.member_id() == member_id)?;
        let mut path = Vec::with_capacity(self.levels.len().saturating_sub(1));
        let mut position = index;
        for level in self.levels.iter().take(self.levels.len().saturating_sub(1)) {
            let sibling = position ^ 1;
            let hash = level.get(sibling).copied().unwrap_or(*blake3::hash(EMPTY_LEAF).as_bytes());
            path.push(hash);
            position /= 2;
        }
        Some(MemberStatusProofV1 {
            status: self.statuses[index].clone(),
            index: index as u32,
            leaf_count: self.leaves.len() as u32,
            path,
        })
    }

    pub fn proofs_for<'a>(
        &self,
        ids: impl IntoIterator<Item = &'a MemberId>,
    ) -> Vec<MemberStatusProofV1> {
        let mut seen = std::collections::HashSet::new();
        let mut proofs = Vec::new();
        for id in ids {
            if !seen.insert(*id) {
                continue;
            }
            if let Some(proof) = self.proof(*id) {
                proofs.push(proof);
            }
        }
        proofs.compact_sort_by_key(|proof| *proof.status.member_id().as_bytes());
        proofs
    }
}

impl MemberStatusProofV1 {
    pub fn verify(&self, root: &AuthorityRootV1) -> Result<(), String> {
        if root.version != AUTHORITY_ROOT_VERSION {
            return Err("unsupported authority root version".to_string());
        }
        if !self.leaf_count.is_power_of_two() {
            return Err("authority proof leaf count is not a power of two".to_string());
        }
        if self.index >= self.leaf_count {
            return Err("authority proof index is out of range".to_string());
        }
        let expected_depth = self.leaf_count.trailing_zeros() as usize;
        if self.path.len() != expected_depth {
            return Err(format!(
                "authority proof path length {} does not match tree depth {}",
                self.path.len(),
                expected_depth
            ));
        }
        let mut position = self.index as usize;
        let mut hash = self.status.leaf_hash();
        for sibling in &self.path {
            let mut bytes = Vec::with_capacity(64);
            if position.is_multiple_of(2) {
                bytes.extend_from_slice(&hash);
                bytes.extend_from_slice(sibling);
            } else {
                bytes.extend_from_slice(sibling);
                bytes.extend_from_slice(&hash);
            }
            hash = *blake3::hash(&bytes).as_bytes();
            position /= 2;
        }
        if hash != root.digest {
            return Err("authority proof does not match the root".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::member::{Member, MembersV1};
    use crate::board_state::OwnerKeysV1;
    use std::time::SystemTime;

    fn member(index: u8, owner: &ForaSigningKey) -> AuthorizedMember {
        AuthorizedMember::new(
            Member {
                owner_member_id: owner.member_id(),
                invited_by: owner.member_id(),
                member_vk: ForaSigningKey::from_bytes(&[index; 32]).verifying_key(),
                join_proof: None,
                open_join: None,
            },
            owner,
        )
    }

    fn status(index: u8, owner: &ForaSigningKey) -> MemberStatusV1 {
        MemberStatusV1 {
            member: member(index, owner),
            roles: Vec::new(),
            assignments: Vec::new(),
            bans: Vec::new(),
            revocations: Vec::new(),
            suspensions: Vec::new(),
            member_info: None,
        }
    }

    #[test]
    fn a_proof_verifies_against_the_root() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let tree = AuthorityTreeV1::new(vec![status(2, &owner), status(3, &owner), status(4, &owner)]);
        let root = tree.root(10);
        for index in [2u8, 3, 4] {
            let id = ForaSigningKey::from_bytes(&[index; 32]).member_id();
            let proof = tree.proof(id).expect("a proof exists");
            proof.verify(&root).expect("the proof verifies");
        }
    }

    #[test]
    fn a_tampered_status_breaks_the_proof() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let tree = AuthorityTreeV1::new(vec![status(2, &owner), status(3, &owner)]);
        let root = tree.root(10);
        let id = ForaSigningKey::from_bytes(&[2u8; 32]).member_id();
        let mut proof = tree.proof(id).unwrap();
        proof.status.member = member(9, &owner);
        assert!(proof.verify(&root).is_err());
    }

    #[test]
    fn a_member_outside_the_tree_has_no_proof() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let tree = AuthorityTreeV1::new(vec![status(2, &owner)]);
        let id = ForaSigningKey::from_bytes(&[9u8; 32]).member_id();
        assert!(tree.proof(id).is_none());
    }

    #[test]
    fn a_signed_root_matches_the_board() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        };
        state.members.members.push(member(2, &owner));
        let tree = AuthorityTreeV1::from_board(&state);
        let mut root = tree.root(1);
        root.content_hash = tree.content_hash();
        let stored = AuthorityRootStateV1(Some(AuthorizedAuthorityRootV1::new(root, &owner)));
        let params = crate::board_state::ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        stored.verify(&state, &params).unwrap();
    }

    #[test]
    fn a_root_from_another_board_is_rejected() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let other = ForaSigningKey::from_bytes(&[9u8; 32]);
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        };
        state.members.members.push(member(2, &owner));
        let tree = AuthorityTreeV1::from_board(&state);
        let root = AuthorizedAuthorityRootV1::new(tree.root(1), &other);
        assert!(root.verify(&owner.verifying_key()).is_err());
    }

    #[test]
    fn a_stale_root_is_rejected() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        };
        state.members.members.push(member(2, &owner));
        let tree = AuthorityTreeV1::from_board(&state);
        let mut root = tree.root(1);
        root.content_hash = tree.content_hash();
        let stored = AuthorityRootStateV1(Some(AuthorizedAuthorityRootV1::new(root, &owner)));
        let params = crate::board_state::ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        state.members.members.push(member(3, &owner));
        assert!(stored.verify(&state, &params).is_err());
    }

    #[test]
    fn a_banned_non_member_gets_a_status_leaf() {
        use crate::board_state::ban::UserBan;
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let owner_id = owner.member_id();
        let target = member(2, &owner);
        let mut state = ChatBoardStateV1::default();
        state.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH,
                banned_user: target.member.id(),
                expires_at: None,
                target_member: Some(target.clone()),
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner,
        ));
        let tree = AuthorityTreeV1::from_board(&state);
        let proof = tree.proof(target.member.id()).expect("the banned member has a leaf");
        assert_eq!(proof.status.bans.len(), 1);
    }

    #[test]
    fn a_board_status_contains_roles_and_bans_for_one_member() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let state = ChatBoardStateV1 {
            members: MembersV1 {
                members: vec![member(2, &owner), member(3, &owner)],
            },
            ..Default::default()
        };
        let tree = AuthorityTreeV1::from_board(&state);
        assert_eq!(tree.statuses.len(), 2);
        let proof = tree
            .proof(ForaSigningKey::from_bytes(&[2u8; 32]).member_id())
            .unwrap();
        assert!(proof.status.roles.is_empty());
        assert!(proof.status.bans.is_empty());
    }

    #[test]
    fn ownership_transfer_drops_stale_root_and_merges_commutatively() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
        use crate::board_state::ownership::{
            AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1, OwnershipDelta,
        };
        use crate::board_state::ChatBoardStateV1Delta;
        use std::time::Duration;

        let founder = ForaSigningKey::from_bytes(&[1u8; 32]);
        let next_owner = ForaSigningKey::from_bytes(&[2u8; 32]);
        let founder_id = founder.member_id();
        let next_id = next_owner.member_id();
        let params = ChatBoardParametersV1 {
            owner: founder.key_set_id(),
        };

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let t_transfer = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000);

        let mut base = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(founder.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &founder),
            mode: crate::board_state::BoardModeV1::SectionedTopicIndex,
            ..Default::default()
        };
        base.members.members.push(member(2, &founder));
        base.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: next_id,
                generation: 0,
                signed_at: t0,
                appointed_at: None,
                can_edit_news: false,
            },
            &founder,
        ));
        let tree = AuthorityTreeV1::from_board(&base);
        let mut old_root_body = tree.root(1_500_000);
        old_root_body.content_hash = tree.content_hash();
        let old_root = AuthorizedAuthorityRootV1::new(old_root_body, &founder);
        base.authority_root = AuthorityRootStateV1(Some(old_root.clone()));
        base.verify(&base, &params).unwrap();

        let transfer = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founder_id,
                to: next_id,
                to_key: next_owner.verifying_key(),
                generation: 1,
                transferred_at: t_transfer,
                outgoing: OutgoingOwnerAction::KeepAdmin,
            },
            &founder,
        );

        let mut transferred = base.clone();
        transferred
            .apply_delta(
                &base,
                &params,
                &Some(ChatBoardStateV1Delta {
                    ownership: Some(OwnershipDelta {
                        transfers: vec![transfer],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            )
            .expect("transfer delta drops the former owner's stale root");
        assert!(transferred.authority_root.0.is_none());
        transferred.verify(&transferred, &params).unwrap();

        // Commutative merge with a stale peer still carrying the pre-transfer root.
        let mut ab = transferred.clone();
        ab.merge(&transferred, &params, &base)
            .expect("merging stale pre-transfer root into transferred state succeeds");
        let mut ba = base.clone();
        ba.merge(&base, &params, &transferred)
            .expect("merging transferred state into stale state succeeds");
        assert_eq!(ab, ba);
        assert!(ab.authority_root.0.is_none());

        // A deposed owner cannot forge a root dated at or after the transfer.
        let mut forged_body = tree.root(2_500_000);
        forged_body.content_hash = tree.content_hash();
        let forged_root = AuthorizedAuthorityRootV1::new(forged_body, &founder);
        let mut attempt = transferred.clone();
        assert!(attempt
            .apply_delta(
                &transferred,
                &params,
                &Some(ChatBoardStateV1Delta {
                    authority_root: Some(forged_root),
                    ..Default::default()
                }),
            )
            .is_err());
    }

    #[test]
    fn compact_authority_root_summary_skips_stale_epochs() {
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
        let founder = ForaSigningKey::from_bytes(&[71u8; 32]);
        let params = ChatBoardParametersV1 {
            owner: founder.key_set_id(),
        };
        let parent = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(founder.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: founder.member_id(),
                    ..Default::default()
                },
                &founder,
            ),
            ..Default::default()
        };
        let tree = AuthorityTreeV1::from_board(&parent);
        let mut root_old = tree.root(1_000);
        root_old.content_hash = tree.content_hash();
        let old = AuthorityRootStateV1(Some(AuthorizedAuthorityRootV1::new(root_old, &founder)));

        let mut root_new = tree.root(2_000);
        root_new.content_hash = tree.content_hash();
        let newer = AuthorityRootStateV1(Some(AuthorizedAuthorityRootV1::new(root_new, &founder)));

        let summary_new: Option<(i64, [u8; 32])> = newer.summarize(&parent, &params);
        assert_eq!(summary_new.map(|(epoch, _)| epoch), Some(2_000));
        assert!(old.delta(&parent, &params, &summary_new).is_none());
        assert!(newer
            .delta(&parent, &params, &old.summarize(&parent, &params))
            .is_some());
    }

    #[test]
    fn cross_board_authority_root_replay_is_rejected_after_ownership_transfer() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
        use crate::board_state::ownership::{
            AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1,
        };
        use std::time::Duration;

        // Alice founded Board 1; Bob founded Board 2 and transferred Board 2 to Alice.
        let alice = ForaSigningKey::from_bytes(&[1u8; 32]);
        let bob = ForaSigningKey::from_bytes(&[2u8; 32]);
        let alice_id = alice.member_id();
        let bob_id = bob.member_id();

        let board1_params = ChatBoardParametersV1 {
            owner: alice.key_set_id(),
        };
        let board2_params = ChatBoardParametersV1 {
            owner: bob.key_set_id(),
        };

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let t_transfer = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000);

        let mut board2 = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(bob.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: bob_id,
                    ..Default::default()
                },
                &bob,
            ),
            ..Default::default()
        };
        board2.members.members.push(member(1, &bob));
        board2.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: alice_id,
                generation: 1,
                signed_at: t0,
                appointed_at: None,
                can_edit_news: false,
            },
            &bob,
        ));
        board2
            .ownership
            .transfers
            .push(AuthorizedOwnerTransfer::new(
                OwnerTransferV1 {
                    from: bob_id,
                    to: alice_id,
                    to_key: alice.verifying_key(),
                    generation: 1,
                    transferred_at: t_transfer,
                    outgoing: OutgoingOwnerAction::KeepAdmin,
                },
                &bob,
            ));

        let tree2 = AuthorityTreeV1::from_board(&board2);
        let mut raw_root = tree2.root(3_000_000);
        raw_root.content_hash = tree2.content_hash();

        // A root signed by Alice bound to Board 1 (alice's key) must be rejected on Board 2!
        let board1_bound = AuthorizedAuthorityRootV1::new(raw_root.clone(), &alice);
        let mut state_attempt = AuthorityRootStateV1::default();
        assert!(state_attempt
            .apply_delta(&board2, &board2_params, &Some(board1_bound))
            .is_err());

        // A root signed by Alice bound to Board 2 (bob's founding key) succeeds on Board 2...
        let board2_bound =
            AuthorizedAuthorityRootV1::new_for_board(raw_root, &board2_params.owner, &alice);
        let mut state_ok = AuthorityRootStateV1::default();
        state_ok
            .apply_delta(&board2, &board2_params, &Some(board2_bound.clone()))
            .expect("board-bound post-transfer authority root applies");
        state_ok.verify(&board2, &board2_params).unwrap();

        // ...and is rejected if replayed onto Board 1!
        let board1 = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(alice.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: alice_id,
                    ..Default::default()
                },
                &alice,
            ),
            ..Default::default()
        };
        let mut board1_attempt = AuthorityRootStateV1::default();
        assert!(board1_attempt
            .apply_delta(&board1, &board1_params, &Some(board2_bound))
            .is_err());
    }
}
