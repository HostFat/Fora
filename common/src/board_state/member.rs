use crate::sort::CompactSort;
use crate::board_state::ban::BansV1;
use crate::board_state::id::BoardId;
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    identity_key_set_id, AlgId, ForaSigningKey, KeySetId, SignatureSet, VerifyingKeySet,
};
use crate::util::{sign_struct, truncated_base32, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;

use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fmt::{Debug, Display};
use std::hash::{Hash, Hasher};
use std::str::FromStr;

/*
Note that the owner should not be in the members list but for most purposes (eg. sending messages)
they should be treated as if they are in the list. The reason is to avoid storing the owner's
VerifyingKey twice because it's already stored in the ChatBoardParametersV1.
*/

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug, Default)]
pub struct MembersV1 {
    pub members: Vec<AuthorizedMember>,
}

impl ComposableState for MembersV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = BTreeSet<MemberId>;
    type Delta = MembersDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if self.members.is_empty() {
            return Ok(());
        }

        let owner_id = parameters.owner_id();
        let required_algs = parent_state.required_sig_algs()?;
        let members_by_id = self.members_by_member_id();
        let mut seen_ids = HashSet::with_capacity(self.members.len());

        for member in &self.members {
            if !seen_ids.insert(member.member.id()) {
                return Err(format!(
                    "Duplicate member ID in members list: {:?}",
                    member.member.id()
                ));
            }
            if member.member.owner_member_id != owner_id {
                return Err(format!(
                    "Member {:?} belongs to a different board",
                    member.member.id()
                ));
            }
            if member.member.member_vk.get(AlgId::ED25519).is_none()
                || member.member.member_vk.get(AlgId::ML_DSA_65).is_none()
            {
                return Err(format!(
                    "Member {:?} verifying key set must include Ed25519 and ML-DSA-65",
                    member.member.id()
                ));
            }
            let has_transferred = !parent_state.ownership.transfers.is_empty();
            if member.member.id() == owner_id && !has_transferred {
                return Err("Owner should not be included in the members list".to_string());
            }
            if identity_key_set_id(&member.member.member_vk) == parameters.owner && !has_transferred {
                return Err(
                    "Member cannot have the same verifying key as the board owner".to_string(),
                );
            }
            if let Some(proof) = &member.member.join_proof {
                Self::verify_existing_token_join(member, proof, parent_state, parameters)?;
                continue;
            }
            if member.member.invited_by == member.member.id() {
                if let Some(open_join) = &member.member.open_join {
                    Self::verify_existing_open_join(member, open_join, parent_state, parameters)?;
                    continue;
                }
                // A former owner rejoins as a member after handing the board
                // over; it signs its own record because the new owner cannot
                // sign on its behalf.
                if !parent_state.ownership.was_owner(&member.member.id()) {
                    return Err("Self-invitation detected".to_string());
                }
                member
                    .verify_signature_with_algs(&member.member.member_vk, &required_algs)
                    .map_err(|e| {
                        format!(
                            "Invalid self-registration signature for member {:?}: {}",
                            member.member.id(),
                            e
                        )
                    })?;
                continue;
            }

            // Verify the full invite chain with hybrid PQ signature checks
            self.get_invite_chain_with_lookup(member, parent_state, parameters, &members_by_id)?;
            if let Some(cred) = &member.member.open_join {
                Self::verify_attached_credential_integrity(member, cred, parent_state)?;
            }
        }
        Self::verify_unique_external_credentials(self.members.iter())?;
        Ok(())
    }
    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        self.members.iter().map(|m| m.member.id()).collect()
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let added = self
            .members
            .iter()
            .filter(|m| !old_state_summary.contains(&m.member.id()))
            .cloned()
            .collect::<Vec<_>>();
        if added.is_empty() {
            None
        } else {
            Some(MembersDelta { added })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            // Build a combined lookup map that includes both existing members
            // AND members being added in this delta. This is necessary because
            // during merge, a member and their inviter may both be in the delta
            // (e.g., member B invited by member A, both being added from the
            // other state). Without this, verify would fail with "Inviter not found".
            let mut combined_members_by_id = self.members_by_member_id();
            for member in &delta.added {
                combined_members_by_id
                    .entry(member.member.id())
                    .or_insert(member);
            }

            let owner_id = parameters.owner_id();
            let required_algs = parent_state.required_sig_algs()?;
            // Verify that all new members have valid invites
            for member in &delta.added {
                // Already-admitted identical member records are idempotent
                // no-ops even if board admission policy was tightened later.
                if self.members.iter().any(|existing| existing == member) {
                    continue;
                }
                if member.member.owner_member_id != owner_id {
                    return Err(format!(
                        "Member {:?} belongs to a different board",
                        member.member.id()
                    ));
                }
                if member.member.member_vk.get(AlgId::ED25519).is_none()
                    || member.member.member_vk.get(AlgId::ML_DSA_65).is_none()
                {
                    return Err(format!(
                        "Member {:?} verifying key set must include Ed25519 and ML-DSA-65",
                        member.member.id()
                    ));
                }
                if let Some(proof) = &member.member.join_proof {
                    Self::verify_token_join(member, proof, parent_state, parameters)?;
                } else if member.member.invited_by == member.member.id() {
                    if let Some(open_join) = &member.member.open_join {
                        Self::verify_open_join(member, open_join, parent_state, parameters)?;
                    } else {
                        if !parent_state.ownership.was_owner(&member.member.id()) {
                            return Err("Self-invitation detected".to_string());
                        }
                        member
                            .verify_signature_with_algs(&member.member.member_vk, &required_algs)
                            .map_err(|e| {
                                format!(
                                    "Invalid self-registration signature for member {:?}: {}",
                                    member.member.id(),
                                    e
                                )
                            })?;
                    }
                } else {
                    self.verify_member_invite_with_lookup(
                        member,
                        parent_state,
                        parameters,
                        &combined_members_by_id,
                    )?;
                    let cfg = &parent_state.configuration.configuration;
                    let require_gk_on_invite =
                        cfg.ghostkey_only_join && !cfg.allow_invites_without_ghostkey;
                    if let Some(cred) = &member.member.open_join {
                        let min_bits = if !require_gk_on_invite && cfg.require_pow_for_invites {
                            cfg.min_identity_pow_bits
                        } else {
                            0
                        };
                        let verified = cred.verify_against_policy(
                            &member.member.id(),
                            min_bits,
                            cfg.ghostkey_bypass_min_usd,
                            require_gk_on_invite,
                        )?;
                        if let Some(gk) = &verified.ghostkey {
                            if parent_state.bans.is_ghostkey_banned(&gk.fingerprint) {
                                return Err("This GhostKey is banned from this board".to_string());
                            }
                        }
                        if let Some(vpk) = &verified.viso_pk {
                            if parent_state.bans.is_viso_pk_banned(vpk) {
                                return Err(
                                    "This Viso identity is banned from this board".to_string(),
                                );
                            }
                        }
                    } else if require_gk_on_invite {
                        let min_usd = cfg.ghostkey_bypass_min_usd.unwrap_or(1).max(1);
                        return Err(format!(
                            "This board requires a GhostKey certificate (>= ${min_usd}) even for direct invites"
                        ));
                    } else if cfg.require_pow_for_invites && cfg.min_identity_pow_bits > 0 {
                        return Err(format!(
                            "This board requires a {}-bit identity PoW (or eligible GhostKey) even for direct invites",
                            cfg.min_identity_pow_bits
                        ));
                    }
                }
            }

            // Add ALL new members (deduplicated), allowing a verified
            // invited/promoted record to upgrade an existing self-signed
            // open-join record for the same MemberId.
            for member in &delta.added {
                let incoming_is_full = member.member.invited_by != member.member.id()
                    || member.member.join_proof.is_some();
                if let Some(existing) = self
                    .members
                    .iter_mut()
                    .find(|m| m.member.id() == member.member.id())
                {
                    let existing_is_open_join = existing.member.invited_by
                        == existing.member.id()
                        && existing.member.join_proof.is_none()
                        && existing.member.open_join.is_some();
                    if existing_is_open_join && incoming_is_full {
                        *existing = member.clone();
                    }
                    continue;
                }
                self.members.push(member.clone());
            }
        }

        // Always check for and remove banned members
        self.remove_banned_members(&parent_state.bans, parameters);

        // Sort for deterministic ordering (CRDT convergence requirement)
        self.members.compact_sort_by_key(|m| m.member.id());

        // Deterministically resolve concurrent duplicate GhostKey / Viso
        // credentials by keeping the member with the smallest MemberId so
        // `merge(A, B) == merge(B, A)` always converges.
        self.deduplicate_external_credentials();

        Ok(())
    }
}

impl MembersV1 {
    /// Verify cryptographic integrity and ban status of an optional attached
    /// `OpenJoinCredentialV1` without enforcing current board admission thresholds.
    pub(crate) fn verify_attached_credential_integrity(
        member: &AuthorizedMember,
        cred: &crate::board_state::identity_proof::OpenJoinCredentialV1,
        parent_state: &ChatBoardStateV1,
    ) -> Result<(), String> {
        let verified = cred.verify_against_policy(&member.member.id(), 0, None, false)?;
        if let Some(gk) = &verified.ghostkey {
            if parent_state.bans.is_ghostkey_banned(&gk.fingerprint) {
                return Err("This GhostKey is banned from this board".to_string());
            }
        }
        if let Some(vpk) = &verified.viso_pk {
            if parent_state.bans.is_viso_pk_banned(vpk) {
                return Err("This Viso identity is banned from this board".to_string());
            }
        }
        Ok(())
    }

    /// Verify an already-admitted token-joined member during full state
    /// verification. Allows tombstoned/revoked tokens and deleted roles so
    /// revoking an invite link or tightening admission policy never bricks
    /// verification of existing members.
    pub(crate) fn verify_existing_token_join(
        member: &AuthorizedMember,
        proof: &crate::board_state::invites::JoinProof,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        if member.member.owner_member_id != parameters.owner_id() {
            return Err("Token-joined member belongs to a different board".to_string());
        }
        if member.member.invited_by != member.member.id() {
            return Err("A token-joined member must be self-signed".to_string());
        }
        let required_algs = parent_state.required_sig_algs()?;
        member.verify_signature_with_algs(&member.member.member_vk, &required_algs)?;

        let token = parent_state
            .invites
            .token_including_deleted(&proof.token_id)
            .ok_or_else(|| "Invite token is not known".to_string())?;
        if !parent_state
            .roles
            .roles
            .iter()
            .any(|r| r.role.id == token.role_id)
        {
            return Err("The invite token grants a role that no longer exists".to_string());
        }

        proof.verify(
            &token.verifying_key,
            &crate::board_state::invites::join_message(&parameters.owner, &member.member.id()),
        )?;

        if let Some(cred) = &member.member.open_join {
            Self::verify_attached_credential_integrity(member, cred, parent_state)?;
        }

        Ok(())
    }

    /// A member who joined through a link signs their own record, and the link
    /// key signs the join proof. No inviter is involved. Enforces current
    /// admission policy for newly arriving joins in `apply_delta`.
    pub(crate) fn verify_token_join(
        member: &AuthorizedMember,
        proof: &crate::board_state::invites::JoinProof,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        if member.member.owner_member_id != parameters.owner_id() {
            return Err("Token-joined member belongs to a different board".to_string());
        }
        if member.member.invited_by != member.member.id() {
            return Err("A token-joined member must be self-signed".to_string());
        }
        let required_algs = parent_state.required_sig_algs()?;
        member.verify_signature_with_algs(&member.member.member_vk, &required_algs)?;

        let token = parent_state
            .invites
            .token(&proof.token_id)
            .ok_or_else(|| "Invite token is not active".to_string())?;
        if parent_state.roles.role(&token.role_id).is_none() {
            return Err("The invite token grants a role that no longer exists".to_string());
        }

        proof.verify(
            &token.verifying_key,
            &crate::board_state::invites::join_message(&parameters.owner, &member.member.id()),
        )?;

        let cfg = &parent_state.configuration.configuration;
        let require_gk_on_invite =
            cfg.ghostkey_only_join && !cfg.allow_invites_without_ghostkey;
        if let Some(cred) = &member.member.open_join {
            let min_bits = if !require_gk_on_invite && cfg.require_pow_for_invites {
                cfg.min_identity_pow_bits
            } else {
                0
            };
            let verified = cred.verify_against_policy(
                &member.member.id(),
                min_bits,
                cfg.ghostkey_bypass_min_usd,
                require_gk_on_invite,
            )?;
            if let Some(gk) = &verified.ghostkey {
                if parent_state.bans.is_ghostkey_banned(&gk.fingerprint) {
                    return Err("This GhostKey is banned from this board".to_string());
                }
            }
            if let Some(vpk) = &verified.viso_pk {
                if parent_state.bans.is_viso_pk_banned(vpk) {
                    return Err("This Viso identity is banned from this board".to_string());
                }
            }
        } else if require_gk_on_invite {
            let min_usd = cfg.ghostkey_bypass_min_usd.unwrap_or(1).max(1);
            return Err(format!(
                "This board requires a GhostKey certificate (>= ${min_usd}) even for invite links"
            ));
        } else if cfg.require_pow_for_invites && cfg.min_identity_pow_bits > 0 {
            return Err(format!(
                "This board requires a {}-bit identity PoW (or eligible GhostKey) even for invite links",
                cfg.min_identity_pow_bits
            ));
        }

        Ok(())
    }

    /// Verify cryptographic integrity and ban status of an already-admitted
    /// open-join member without requiring current `open_join_enabled`,
    /// `PrivacyMode::Public`, `min_identity_pow_bits`, or `ghostkey_only_join`.
    pub(crate) fn verify_existing_open_join(
        member: &AuthorizedMember,
        cred: &crate::board_state::identity_proof::OpenJoinCredentialV1,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        if member.member.owner_member_id != parameters.owner_id() {
            return Err("Open-joined member belongs to a different board".to_string());
        }
        if member.member.invited_by != member.member.id() {
            return Err("An open-joined member must be self-signed".to_string());
        }
        let required_algs = parent_state.required_sig_algs()?;
        member.verify_signature_with_algs(&member.member.member_vk, &required_algs)?;
        Self::verify_attached_credential_integrity(member, cred, parent_state)
    }

    /// A member who joined a public board via Open Join signs their own record
    /// and attaches a verified Identity PoW, Viso `ante` proof, or GhostKey.
    /// Enforces current admission policy for newly arriving joins in `apply_delta`.
    pub(crate) fn verify_open_join(
        member: &AuthorizedMember,
        cred: &crate::board_state::identity_proof::OpenJoinCredentialV1,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let cfg = &parent_state.configuration.configuration;
        if member.member.owner_member_id != parameters.owner_id() {
            return Err("Open-joined member belongs to a different board".to_string());
        }
        if member.member.invited_by != member.member.id() {
            return Err("An open-joined member must be self-signed".to_string());
        }
        let required_algs = parent_state.required_sig_algs()?;
        member.verify_signature_with_algs(&member.member.member_vk, &required_algs)?;

        let verified = cred.verify_open_join_admission(
            &parameters.owner,
            &member.member.id(),
            cfg,
            None,
        )?;
        if let Some(gk) = &verified.ghostkey {
            if parent_state.bans.is_ghostkey_banned(&gk.fingerprint) {
                return Err("This GhostKey is banned from this board".to_string());
            }
        }
        if let Some(vpk) = &verified.viso_pk {
            if parent_state.bans.is_viso_pk_banned(vpk) {
                return Err("This Viso identity is banned from this board".to_string());
            }
        }
        Ok(())
    }

    /// Enforce at most 1 active member per GhostKey fingerprint and at most 1
    /// active member per Viso persona key on a single board.
    pub(crate) fn verify_unique_external_credentials<'a>(
        members: impl Iterator<Item = &'a AuthorizedMember>,
    ) -> Result<(), String> {
        let mut seen_gk: HashSet<[u8; 8]> = HashSet::new();
        let mut seen_viso: HashSet<[u8; 32]> = HashSet::new();
        for m in members {
            if let Some(oj) = &m.member.open_join {
                if let Some(fp) = oj.ghostkey_fingerprint_if_valid() {
                    if !seen_gk.insert(fp) {
                        return Err(
                            "Duplicate GhostKey identity detected on this board".to_string(),
                        );
                    }
                }
                if let Some(vpk) = oj.viso_pk() {
                    if !seen_viso.insert(*vpk.as_bytes()) {
                        return Err(
                            "Duplicate Viso persona detected on this board".to_string(),
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// Deterministically resolve concurrent duplicate GhostKey fingerprints or
    /// Viso persona public keys by keeping the member with the smallest
    /// `MemberId` (and dropping any downstream invitees of dropped duplicates).
    /// Requires `self.members` to be sorted by `MemberId` ascending.
    fn deduplicate_external_credentials(&mut self) {
        let mut seen_gk: HashSet<[u8; 8]> = HashSet::new();
        let mut seen_viso: HashSet<[u8; 32]> = HashSet::new();
        let mut dropped_ids: HashSet<MemberId> = HashSet::new();

        for m in &self.members {
            let Some(oj) = &m.member.open_join else {
                continue;
            };
            let gk_fp = oj.ghostkey_fingerprint_if_valid();
            let viso_pk = oj.viso_pk().map(|vk| *vk.as_bytes());
            let dup_gk = gk_fp.is_some_and(|fp| seen_gk.contains(&fp));
            let dup_viso = viso_pk.is_some_and(|vpk| seen_viso.contains(&vpk));
            if dup_gk || dup_viso {
                dropped_ids.insert(m.member.id());
                continue;
            }
            if let Some(fp) = gk_fp {
                seen_gk.insert(fp);
            }
            if let Some(vpk) = viso_pk {
                seen_viso.insert(vpk);
            }
        }

        if dropped_ids.is_empty() {
            return;
        }

        let initial_dropped: Vec<MemberId> = dropped_ids.iter().copied().collect();
        for id in initial_dropped {
            dropped_ids.extend(self.get_downstream_members(id));
        }
        self.members
            .retain(|m| !dropped_ids.contains(&m.member.id()));
    }

    /// Verify a member's invite chain using a pre-built lookup map.
    /// The lookup map should include both existing members AND delta members
    /// when called during apply_delta, so that inviters in the same delta
    /// can be found.
    fn verify_member_invite_with_lookup(
        &self,
        member: &AuthorizedMember,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        members_by_id: &HashMap<MemberId, &AuthorizedMember>,
    ) -> Result<(), String> {
        if member.member.owner_member_id != parameters.owner_id() {
            return Err(format!(
                "Member {:?} belongs to a different board",
                member.member.id()
            ));
        }
        if let Some(owner_vk) = parent_state.ownership.owner_key_if_owner(
            parent_state,
            parameters,
            &member.member.invited_by,
        )? {
            // Member was invited by the founding owner or a post-transfer owner.
            let required_algs = parent_state.required_sig_algs()?;
            member
                .verify_signature_with_algs(&owner_vk, &required_algs)
                .map_err(|e| format!("Invalid signature for member invited by owner: {}", e))?;
        } else {
            // Member was invited by another member, verify the invite chain
            self.get_invite_chain_with_lookup(member, parent_state, parameters, members_by_id)?;
        }
        Ok(())
    }
}

impl MembersV1 {
    /// Returns true if the given member_id invited the target_id, properly handling both
    /// regular members and the board owner. Use this instead of checking the members list directly.
    pub fn is_inviter_of(
        &self,
        member_id: MemberId,
        target_id: MemberId,
        _params: &ChatBoardParametersV1,
    ) -> bool {
        self.members
            .iter()
            .find(|m| m.member.id() == target_id)
            .map(|m| m.member.invited_by == member_id)
            .unwrap_or(false)
    }

    /// Note: doesn't include owner
    pub fn members_by_member_id(&self) -> HashMap<MemberId, &AuthorizedMember> {
        self.members.iter().map(|m| (m.member.id(), m)).collect()
    }

    /// Checks if there are any banned members or members downstream of banned members in the invite chain
    pub fn has_banned_members(&self, bans_v1: &BansV1, parameters: &ChatBoardParametersV1) -> bool {
        self.check_banned_members(bans_v1, parameters).is_some()
    }

    /// Removes banned members or members downstream of banned members in the invite chain
    fn remove_banned_members(&mut self, bans_v1: &BansV1, _parameters: &ChatBoardParametersV1) {
        let mut directly_banned = HashSet::new();
        for ban in &bans_v1.0 {
            directly_banned.insert(ban.ban.banned_user);
        }
        for m in &self.members {
            if let Some(oj) = &m.member.open_join {
                if oj
                    .ghostkey_fingerprint_if_valid()
                    .is_some_and(|fp| bans_v1.is_ghostkey_banned(&fp))
                    || oj
                        .viso_pk()
                        .is_some_and(|vpk| bans_v1.is_viso_pk_banned(&vpk))
                {
                    directly_banned.insert(m.member.id());
                }
            }
        }
        let mut banned_ids = directly_banned.clone();
        for id in directly_banned {
            banned_ids.extend(self.get_downstream_members(id));
        }
        self.members
            .retain(|m| !banned_ids.contains(&m.member.id()));
    }

    /// Helper function to get all downstream members of a given member
    fn get_downstream_members(&self, member_id: MemberId) -> HashSet<MemberId> {
        let mut downstream = HashSet::new();
        let mut to_check = vec![member_id];
        // A token-joined member invites itself, so the walk must not revisit it.
        let mut visited = HashSet::new();
        visited.insert(member_id);
        while let Some(current) = to_check.pop() {
            for member in &self.members {
                let id = member.member.id();
                if member.member.invited_by == current && visited.insert(id) {
                    downstream.insert(id);
                    to_check.push(id);
                }
            }
        }
        downstream
    }

    /// Checks for banned members and returns a set of member IDs to be removed if any are found.
    /// Uses chain walking without Ed25519 verification since we only need to check membership,
    /// not cryptographic validity.
    fn check_banned_members(
        &self,
        bans_v1: &BansV1,
        parameters: &ChatBoardParametersV1,
    ) -> Option<HashSet<MemberId>> {
        if bans_v1.0.is_empty() {
            return None;
        }
        let mut banned_user_ids: HashSet<MemberId> =
            bans_v1.0.iter().map(|b| b.ban.banned_user).collect();
        for m in &self.members {
            if let Some(oj) = &m.member.open_join {
                if oj
                    .ghostkey_fingerprint_if_valid()
                    .is_some_and(|fp| bans_v1.is_ghostkey_banned(&fp))
                    || oj
                        .viso_pk()
                        .is_some_and(|vpk| bans_v1.is_viso_pk_banned(&vpk))
                {
                    banned_user_ids.insert(m.member.id());
                }
            }
        }

        let members_by_id = self.members_by_member_id();
        let owner_id = parameters.owner_id();
        let mut result = HashSet::new();

        for m in &self.members {
            // Walk the invite chain without Ed25519 verification
            let chain_ids = Self::invite_chain_ids(m, owner_id, &members_by_id);
            if chain_ids.iter().any(|id| banned_user_ids.contains(id)) {
                result.insert(m.member.id());
            }
        }

        if result.is_empty() {
            None
        } else {
            Some(result)
        }
    }

    /// Get the full invite chain with hybrid PQ signature verification at each link.
    /// This is the authoritative verification used by `verify()`.
    pub fn get_invite_chain(
        &self,
        member: &AuthorizedMember,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<Vec<AuthorizedMember>, String> {
        let members_by_id = self.members_by_member_id();
        self.get_invite_chain_with_lookup(member, parent_state, parameters, &members_by_id)
    }

    /// Get the full invite chain with hybrid PQ signature verification, using a pre-built
    /// HashMap for O(1) member lookups instead of linear scans.
    pub(crate) fn get_invite_chain_with_lookup(
        &self,
        member: &AuthorizedMember,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        members_by_id: &HashMap<MemberId, &AuthorizedMember>,
    ) -> Result<Vec<AuthorizedMember>, String> {
        let mut invite_chain = Vec::new();
        let mut current_member = member;
        let owner_id = parameters.owner_id();
        let required_algs = parent_state.required_sig_algs()?;
        let mut visited_members = HashSet::new();

        loop {
            if current_member.member.owner_member_id != owner_id {
                return Err(format!(
                    "Member {:?} belongs to a different board",
                    current_member.member.id()
                ));
            }
            if !visited_members.insert(current_member.member.id()) {
                return Err(format!(
                    "Circular invite chain detected for member {:?}",
                    current_member.member.id()
                ));
            }

            if current_member.member.invited_by == current_member.member.id() {
                if !invite_chain.is_empty()
                    && (current_member.member.join_proof.is_some()
                        || current_member.member.open_join.is_some()
                        || parent_state
                            .ownership
                            .was_owner(&current_member.member.id()))
                {
                    current_member
                        .verify_signature_with_algs(&current_member.member.member_vk, &required_algs)
                        .map_err(|e| {
                            format!(
                                "Invalid signature for root member {:?}: {}",
                                current_member.member.id(),
                                e
                            )
                        })?;
                    break;
                }
                return Err(format!(
                    "Self-invitation detected for member {:?}",
                    current_member.member.id()
                ));
            }

            if let Some(owner_vk) = parent_state.ownership.owner_key_if_owner(
                parent_state,
                parameters,
                &current_member.member.invited_by,
            )? {
                current_member
                    .verify_signature_with_algs(&owner_vk, &required_algs)
                    .map_err(|e| {
                        format!(
                            "Invalid signature for member {:?} invited by owner: {}",
                            current_member.member.id(),
                            e
                        )
                    })?;
                break;
            } else {
                let inviter = members_by_id
                    .get(&current_member.member.invited_by)
                    .ok_or_else(|| {
                        format!(
                            "Inviter {:?} not found for member {:?}",
                            current_member.member.invited_by,
                            current_member.member.id()
                        )
                    })?;

                current_member
                    .verify_signature_with_algs(&inviter.member.member_vk, &required_algs)
                    .map_err(|e| {
                        format!(
                            "Invalid signature for member {:?}: {}",
                            current_member.member.id(),
                            e
                        )
                    })?;

                invite_chain.push((*inviter).clone());
                current_member = inviter;
            }
        }

        Ok(invite_chain)
    }

    /// Walk the invite chain and return all member IDs in the chain WITHOUT Ed25519 verification.
    /// Used by `check_banned_members` where we only need to check if any chain member is banned.
    fn invite_chain_ids(
        member: &AuthorizedMember,
        owner_id: MemberId,
        members_by_id: &HashMap<MemberId, &AuthorizedMember>,
    ) -> Vec<MemberId> {
        let mut chain_ids = vec![member.member.id()];
        let mut current_id = member.member.invited_by;
        let mut visited = HashSet::new();
        visited.insert(member.member.id());

        while current_id != owner_id {
            if !visited.insert(current_id) {
                break;
            }
            chain_ids.push(current_id);
            match members_by_id.get(&current_id) {
                Some(inviter) => current_id = inviter.member.invited_by,
                None => break,
            }
        }
        chain_ids
    }
}

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug)]
pub struct MembersDelta {
    added: Vec<AuthorizedMember>,
}

impl MembersDelta {
    pub fn new(added: Vec<AuthorizedMember>) -> Self {
        MembersDelta { added }
    }
}

// TODO: need to generalize to support multiple authorization mechanisms such as ghost keys

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug)]
pub struct AuthorizedMember {
    pub member: Member,
    pub signature: SignatureSet,
}

impl AuthorizedMember {
    pub fn new(member: Member, inviter_signing_key: &ForaSigningKey) -> Self {
        assert_eq!(
            member.invited_by,
            inviter_signing_key.member_id(),
            "The member's invited_by must match the inviter's signing key"
        );
        Self {
            member: member.clone(),
            signature: sign_struct(&member, inviter_signing_key),
        }
    }

    /// Create an AuthorizedMember with a pre-computed signature.
    /// Use this when signing is done externally (e.g., via delegate).
    pub fn with_signature(member: Member, signature: SignatureSet) -> Self {
        Self { member, signature }
    }

    pub fn verify_signature(&self, inviter_vk: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.member, &self.signature, inviter_vk)
            .map_err(|e| format!("Invalid signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        inviter_vk: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            crate::crypto::SIGNING_DOMAIN_BOARD,
            &self.member,
            &self.signature,
            inviter_vk,
            required,
        )
        .map_err(|e| format!("Invalid signature: {}", e))
    }
}

impl Hash for AuthorizedMember {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.member.hash(state);
    }
}

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone)]
pub struct Member {
    pub owner_member_id: MemberId,
    pub invited_by: MemberId,
    pub member_vk: VerifyingKeySet,
    /// Present when the member joined through a reusable invite link instead of
    /// a personal invitation. Such a member is self-signed and the proof is
    /// checked against the token key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_proof: Option<crate::board_state::invites::JoinProof>,
    /// Present when the member joined a public board via Open Join (or attaches
    /// an identity PoW / Viso `ante` / GhostKey credential).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_join: Option<crate::board_state::identity_proof::OpenJoinCredentialV1>,
}

impl Hash for Member {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.owner_member_id.hash(state);
        self.invited_by.hash(state);
        self.id().hash(state);
    }
}

impl fmt::Debug for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Member")
            .field(
                "public_key",
                &format_args!("{}", truncated_base32(self.id().as_bytes())),
            )
            .finish()
    }
}

/*
Finding a VerifyingKeySet that would have a MemberId collision would require approximately
3 * 10^59 years on current hardware.
*/
#[derive(Eq, PartialEq, Hash, Serialize, Deserialize, Clone, Ord, PartialOrd, Copy)]
pub struct MemberId(pub BoardId);

impl MemberId {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(BoardId::from_bytes(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl Display for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Debug for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MemberId({})", truncated_base32(self.0.as_bytes()))
    }
}

impl FromStr for MemberId {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(value.parse::<BoardId>()?))
    }
}

impl From<&VerifyingKeySet> for MemberId {
    fn from(vk: &VerifyingKeySet) -> Self {
        identity_key_set_id(vk).to_member_id()
    }
}

impl From<VerifyingKeySet> for MemberId {
    fn from(vk: VerifyingKeySet) -> Self {
        identity_key_set_id(&vk).to_member_id()
    }
}

impl From<&KeySetId> for MemberId {
    fn from(id: &KeySetId) -> Self {
        id.to_member_id()
    }
}

impl From<KeySetId> for MemberId {
    fn from(id: KeySetId) -> Self {
        id.to_member_id()
    }
}

impl Member {
    pub fn id(&self) -> MemberId {
        MemberId::from(&self.member_vk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::ban::{AuthorizedUserBan, UserBan};
    use crate::board_state::OwnerKeysV1;
    use rand::RngCore;
    use std::time::SystemTime;

    fn random_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    fn bogus_sig() -> SignatureSet {
        SignatureSet::new(vec![]).unwrap()
    }

    fn state_for_owner(owner_sk: &ForaSigningKey) -> (ChatBoardStateV1, ChatBoardParametersV1) {
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            ..Default::default()
        };
        (state, params)
    }

    fn create_test_member(owner_id: MemberId, invited_by: MemberId) -> (Member, ForaSigningKey) {
        let signing_key = random_sk();
        let verifying_key = signing_key.verifying_key();
        let member = Member {
            owner_member_id: owner_id,
            invited_by,
            member_vk: verifying_key,
            join_proof: None,
            open_join: None,
        };
        (member, signing_key)
    }

    #[test]
    fn test_members_verify() {
        let owner_signing_key = random_sk();
        let owner_verifying_key = owner_signing_key.verifying_key();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);

        let members = MembersV1 {
            members: vec![authorized_member1.clone(), authorized_member2.clone()],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let result = members.verify(&parent_state, &parameters);
        assert!(result.is_ok(), "Verification failed: {:?}", result);

        // Test that including the owner in the members list fails verification
        let owner_member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: owner_verifying_key,
            join_proof: None,
            open_join: None,
        };
        let authorized_owner = AuthorizedMember::new(owner_member, &owner_signing_key);
        let members_with_owner = MembersV1 {
            members: vec![authorized_owner, authorized_member1, authorized_member2],
        };
        let result_with_owner = members_with_owner.verify(&parent_state, &parameters);
        assert!(
            result_with_owner.is_err(),
            "Verification should fail when owner is included: {:?}",
            result_with_owner
        );
    }

    #[test]
    fn test_members_summarize() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);

        let members = MembersV1 {
            members: vec![authorized_member1, authorized_member2],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let summary = members.summarize(&parent_state, &parameters);
        assert_eq!(summary.len(), 2);
        assert!(summary.contains(&member1.id()));
        assert!(summary.contains(&member2.id()));
    }

    #[test]
    fn test_members_delta() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());
        let (member3, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);
        let authorized_member3 = AuthorizedMember::new(member3.clone(), &member1_signing_key);

        let old_members = MembersV1 {
            members: vec![authorized_member1.clone(), authorized_member2.clone()],
        };

        let new_members = MembersV1 {
            members: vec![authorized_member1.clone(), authorized_member3.clone()],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let old_summary = old_members.summarize(&parent_state, &parameters);
        let delta = new_members
            .delta(&parent_state, &parameters, &old_summary)
            .unwrap();

        assert_eq!(delta.added.len(), 1);
        assert_eq!(delta.added[0].member.id(), member3.id());
    }

    #[test]
    fn test_members_apply_delta_simple() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());
        let (member3, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);
        let authorized_member3 = AuthorizedMember::new(member3.clone(), &member1_signing_key);

        let original_members = MembersV1 {
            members: vec![authorized_member1.clone(), authorized_member2.clone()],
        };

        let delta = MembersDelta {
            added: vec![authorized_member3.clone()],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let mut modified_members = original_members.clone();

        assert!(modified_members
            .apply_delta(&parent_state, &parameters, &Some(delta))
            .is_ok());

        assert_eq!(modified_members.members.len(), 3);
        assert!(modified_members
            .members
            .iter()
            .any(|m| m.member.id() == member1.id()));
        assert!(modified_members
            .members
            .iter()
            .any(|m| m.member.id() == member3.id()));
        assert!(modified_members
            .members
            .iter()
            .any(|m| m.member.id() == member2.id()));
    }

    #[test]
    fn test_authorized_member_validate() {
        let owner_signing_key = random_sk();
        let owner_verifying_key = owner_signing_key.verifying_key();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);

        assert!(authorized_member1
            .verify_signature(&owner_verifying_key)
            .is_ok());
        assert!(authorized_member2
            .verify_signature(&member1.member_vk)
            .is_ok());

        // Test with invalid signature
        let invalid_member2 = AuthorizedMember {
            member: member2.clone(),
            signature: bogus_sig(),
        };
        assert!(invalid_member2
            .verify_signature(&member1.member_vk)
            .is_err());
    }

    #[test]
    fn test_member_id() {
        let owner_id = MemberId::from_bytes([0u8; 32]);
        let (member, _) = create_test_member(owner_id, owner_id);
        let member_id = member.id();

        assert_eq!(member_id, MemberId::from(&member.member_vk));
    }

    #[test]
    fn test_verify_self_invited_member() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (mut member, member_signing_key) = create_test_member(owner_id, owner_id);
        member.invited_by = member.id(); // Self-invite

        let authorized_member = AuthorizedMember::new(member, &member_signing_key);

        let members = MembersV1 {
            members: vec![authorized_member],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let result = members.verify(&parent_state, &parameters);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Self-invitation detected"));
    }

    #[test]
    fn test_verify_circular_invite_chain() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (mut member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, member2_signing_key) = create_test_member(owner_id, member1.id());
        let (member3, member3_signing_key) = create_test_member(owner_id, member2.id());
        member1.invited_by = member3.id(); // Create a circular chain

        let authorized_member1 = AuthorizedMember::new(member1, &member3_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2, &member1_signing_key);
        let authorized_member3 = AuthorizedMember::new(member3, &member2_signing_key);

        let members = MembersV1 {
            members: vec![authorized_member1, authorized_member2, authorized_member3],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let result = members.verify(&parent_state, &parameters);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("Circular invite chain detected"));
    }

    #[test]
    fn test_check_invite_chain() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        // Test case 1: Valid invite chain
        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, member2_signing_key) = create_test_member(owner_id, member1.id());
        let (member3, _) = create_test_member(owner_id, member2.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2, &member1_signing_key);
        let authorized_member3 = AuthorizedMember::new(member3, &member2_signing_key);

        let members = MembersV1 {
            members: vec![authorized_member1, authorized_member2.clone()],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let result = members.get_invite_chain(&authorized_member3, &parent_state, &parameters);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 2);

        // Test case 2: Circular invite chain
        let (mut circular_member1, circular_member1_signing_key) =
            create_test_member(owner_id, owner_id);
        let (circular_member2, circular_member2_signing_key) =
            create_test_member(owner_id, circular_member1.id());
        circular_member1.invited_by = circular_member2.id();

        let circular_authorized_member1 =
            AuthorizedMember::new(circular_member1, &circular_member2_signing_key);
        let circular_authorized_member2 =
            AuthorizedMember::new(circular_member2, &circular_member1_signing_key);

        let circular_members = MembersV1 {
            members: vec![
                circular_authorized_member1.clone(),
                circular_authorized_member2,
            ],
        };

        let result = circular_members.get_invite_chain(
            &circular_authorized_member1,
            &parent_state,
            &parameters,
        );
        assert!(result.is_err());
        assert!(result
            .clone()
            .unwrap_err()
            .contains("Circular invite chain detected"));

        // Test case 3: Missing inviter
        let non_existent_inviter_id = MemberId::from_bytes([0x99u8; 32]);
        let (orphan_member, _) = create_test_member(owner_id, non_existent_inviter_id);
        let orphan_authorized_member = AuthorizedMember {
            member: orphan_member,
            signature: bogus_sig(),
        };

        let result =
            members.get_invite_chain(&orphan_authorized_member, &parent_state, &parameters);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains("Inviter"), "Error message: {}", err);
        assert!(err.contains("not found"), "Error message: {}", err);

        // Test case 4: Invalid signature
        let (invalid_member, _) = create_test_member(owner_id, member1.id());
        let invalid_authorized_member = AuthorizedMember {
            member: invalid_member,
            signature: bogus_sig(),
        };

        let result =
            members.get_invite_chain(&invalid_authorized_member, &parent_state, &parameters);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid signature"));
    }

    #[test]
    fn test_has_banned_members() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, member2_signing_key) = create_test_member(owner_id, member1.id());
        let (member3, _) = create_test_member(owner_id, member2.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);
        let authorized_member3 = AuthorizedMember::new(member3.clone(), &member2_signing_key);

        let members = MembersV1 {
            members: vec![authorized_member1, authorized_member2, authorized_member3],
        };

        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        // Test case 1: No banned members
        let empty_bans = BansV1(vec![]);
        assert!(!members.has_banned_members(&empty_bans, &parameters));

        // Test case 2: One banned member
        let banned_member = UserBan {
            owner_member_id: owner_id,
            banned_at: SystemTime::now(),
            banned_user: member2.id(),
            expires_at: None,
            target_member: None,
            invite_chain: Vec::new(),
            banned_ghostkey_fingerprint: None,
            banned_viso_pk: None,
        };
        let authorized_ban = AuthorizedUserBan::new(banned_member, owner_id, &owner_signing_key);
        let bans = BansV1(vec![authorized_ban]);
        assert!(members.has_banned_members(&bans, &parameters));
    }

    #[test]
    fn test_remove_banned_members() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, member2_signing_key) = create_test_member(owner_id, member1.id());
        let (member3, _) = create_test_member(owner_id, member2.id());
        let (member4, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);
        let authorized_member3 = AuthorizedMember::new(member3.clone(), &member2_signing_key);
        let authorized_member4 = AuthorizedMember::new(member4.clone(), &member1_signing_key);

        let mut members = MembersV1 {
            members: vec![
                authorized_member1.clone(),
                authorized_member2.clone(),
                authorized_member3.clone(),
                authorized_member4.clone(),
            ],
        };

        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        // Test case 1: No banned members
        let empty_bans = BansV1(vec![]);
        members.remove_banned_members(&empty_bans, &parameters);
        assert_eq!(members.members.len(), 4);

        // Test case 2: One banned member
        let banned_member = UserBan {
            owner_member_id: owner_id,
            banned_at: SystemTime::now(),
            banned_user: member2.id(),
            expires_at: None,
            target_member: None,
            invite_chain: Vec::new(),
            banned_ghostkey_fingerprint: None,
            banned_viso_pk: None,
        };
        let authorized_ban = AuthorizedUserBan::new(banned_member, owner_id, &owner_signing_key);
        let bans = BansV1(vec![authorized_ban]);
        members.remove_banned_members(&bans, &parameters);
        assert_eq!(members.members.len(), 2);
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member1.id()));
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member4.id()));
        assert!(!members
            .members
            .iter()
            .any(|m| m.member.id() == member2.id()));
        assert!(!members
            .members
            .iter()
            .any(|m| m.member.id() == member3.id()));

        // Test case 3: Banning a member with no downstream members
        members = MembersV1 {
            members: vec![
                authorized_member1,
                authorized_member2,
                authorized_member3,
                authorized_member4,
            ],
        };
        let banned_member = UserBan {
            owner_member_id: owner_id,
            banned_at: SystemTime::now(),
            banned_user: member4.id(),
            expires_at: None,
            target_member: None,
            invite_chain: Vec::new(),
            banned_ghostkey_fingerprint: None,
            banned_viso_pk: None,
        };
        let authorized_ban = AuthorizedUserBan::new(banned_member, owner_id, &owner_signing_key);
        let bans = BansV1(vec![authorized_ban]);
        members.remove_banned_members(&bans, &parameters);
        assert_eq!(members.members.len(), 3);
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member1.id()));
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member2.id()));
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member3.id()));
        assert!(!members
            .members
            .iter()
            .any(|m| m.member.id() == member4.id()));
    }

    #[test]
    fn banning_a_token_joined_member_terminates() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let joined_signing_key = random_sk();
        let joined_verifying_key = joined_signing_key.verifying_key();
        let joined_id = joined_signing_key.member_id();
        let joined = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: joined_id,
                member_vk: joined_verifying_key,
                join_proof: None,
                open_join: None,
            },
            &joined_signing_key,
        );

        let mut members = MembersV1 {
            members: vec![joined.clone()],
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };
        let ban = UserBan {
            owner_member_id: owner_id,
            banned_at: SystemTime::now(),
            banned_user: joined_id,
            expires_at: None,
            target_member: None,
            invite_chain: Vec::new(),
            banned_ghostkey_fingerprint: None,
            banned_viso_pk: None,
        };
        let bans = BansV1(vec![AuthorizedUserBan::new(
            ban,
            owner_id,
            &owner_signing_key,
        )]);

        // The self-invite must not loop the downstream walk.
        members.remove_banned_members(&bans, &parameters);
        assert!(members.members.is_empty());
    }

    #[test]
    fn test_members_by_member_id() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);

        let members = MembersV1 {
            members: vec![authorized_member1.clone(), authorized_member2.clone()],
        };

        let members_map = members.members_by_member_id();

        assert_eq!(members_map.len(), 2);
        assert_eq!(
            members_map.get(&member1.id()).unwrap().member.id(),
            member1.id()
        );
        assert_eq!(
            members_map.get(&member2.id()).unwrap().member.id(),
            member2.id()
        );
    }

    #[test]
    fn test_invite_chain_ids() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        // Build a chain: owner -> m1 -> m2 -> m3
        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, member2_signing_key) = create_test_member(owner_id, member1.id());
        let (member3, _) = create_test_member(owner_id, member2.id());

        let auth_m1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let auth_m2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);
        let auth_m3 = AuthorizedMember::new(member3.clone(), &member2_signing_key);

        let members = MembersV1 {
            members: vec![auth_m1.clone(), auth_m2.clone(), auth_m3.clone()],
        };
        let members_by_id = members.members_by_member_id();

        // m1 (depth 0): chain is just [m1] (no ancestors other than owner)
        let ids = MembersV1::invite_chain_ids(&auth_m1, owner_id, &members_by_id);
        assert_eq!(ids, vec![member1.id()]);

        // m2 (depth 1): chain is [m2, m1]
        let ids = MembersV1::invite_chain_ids(&auth_m2, owner_id, &members_by_id);
        assert_eq!(ids, vec![member2.id(), member1.id()]);

        // m3 (depth 2): chain is [m3, m2, m1]
        let ids = MembersV1::invite_chain_ids(&auth_m3, owner_id, &members_by_id);
        assert_eq!(ids, vec![member3.id(), member2.id(), member1.id()]);
    }

    #[test]
    fn test_members_apply_delta_complex() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());
        let (member3, _) = create_test_member(owner_id, member1.id());
        let (member4, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);
        let authorized_member3 = AuthorizedMember::new(member3.clone(), &member1_signing_key);
        let authorized_member4 = AuthorizedMember::new(member4.clone(), &member1_signing_key);

        let mut members = MembersV1 {
            members: vec![authorized_member1.clone(), authorized_member2.clone()],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        // Test applying delta - all members are kept
        let delta = MembersDelta {
            added: vec![authorized_member3.clone(), authorized_member4.clone()],
        };

        let result = members.apply_delta(&parent_state, &parameters, &Some(delta));
        assert!(result.is_ok());
        assert_eq!(members.members.len(), 4, "All 4 members should be kept");
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member1.id()));
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member2.id()));
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member3.id()));
        assert!(members
            .members
            .iter()
            .any(|m| m.member.id() == member4.id()));

        // Test applying delta with already existing member (deduplication)
        let delta = MembersDelta {
            added: vec![authorized_member2.clone()],
        };

        let result = members.apply_delta(&parent_state, &parameters, &Some(delta));
        assert!(result.is_ok());
        assert_eq!(members.members.len(), 4, "Duplicate should not be added");
    }

    #[test]
    #[should_panic(expected = "The member's invited_by must match the inviter's signing key")]
    fn test_authorized_member_new_mismatch() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (member, _) = create_test_member(owner_id, owner_id);
        let wrong_signing_key = random_sk();

        AuthorizedMember::new(member, &wrong_signing_key);
    }

    #[test]
    fn test_members_verify_edge_cases() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        // Test with empty member list
        let empty_members = MembersV1 { members: vec![] };
        assert!(empty_members.verify(&parent_state, &parameters).is_ok());

        // Test with valid members
        let (member1, member1_signing_key) = create_test_member(owner_id, owner_id);
        let (member2, _) = create_test_member(owner_id, member1.id());

        let authorized_member1 = AuthorizedMember::new(member1.clone(), &owner_signing_key);
        let authorized_member2 = AuthorizedMember::new(member2.clone(), &member1_signing_key);

        let valid_members = MembersV1 {
            members: vec![authorized_member1, authorized_member2],
        };
        assert!(valid_members.verify(&parent_state, &parameters).is_ok());

        // Test with members invited by non-existent members
        let non_existent_signing_key = random_sk();
        let non_existent_id = non_existent_signing_key.member_id();
        let (invalid_member, _) = create_test_member(owner_id, non_existent_id);
        let invalid_authorized_member =
            AuthorizedMember::new(invalid_member, &non_existent_signing_key);

        let invalid_members = MembersV1 {
            members: vec![invalid_authorized_member],
        };
        assert!(invalid_members.verify(&parent_state, &parameters).is_err());
    }

    #[test]
    fn test_board_owner_key_not_allowed_in_members() {
        let owner_signing_key = random_sk();
        let owner_verifying_key = owner_signing_key.verifying_key();
        let owner_id = owner_signing_key.member_id();

        let owner_member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: owner_verifying_key,
            join_proof: None,
            open_join: None,
        };

        let authorized_owner_member = AuthorizedMember::new(owner_member, &owner_signing_key);

        let members = MembersV1 {
            members: vec![authorized_owner_member],
        };

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let result = members.verify(&parent_state, &parameters);
        assert!(
            result.is_err(),
            "Board owner should not be allowed in the members list"
        );
        assert!(result
            .unwrap_err()
            .contains("Owner should not be included in the members list"));
    }

    fn make_test_viso_cred(
        viso_sk: &ed25519_dalek::SigningKey,
        member_id: &MemberId,
    ) -> crate::board_state::identity_proof::OpenJoinCredentialV1 {
        use crate::board_state::identity_proof::{
            viso_connect_message, OpenJoinCredentialV1, VisoDelegationCertV1, VisoIdentityProofV1,
        };
        use data_encoding::HEXLOWER;
        use ed25519_dalek::Signer;

        let base = "http://127.0.0.1:7509/v1/contract/web/TestBoard/".to_string();
        let challenge = format!("wd1.{}.nonce1", HEXLOWER.encode(member_id.as_bytes()));
        let ts = 1_796_000_000_000u64;
        let msg = viso_connect_message(&viso_sk.verifying_key(), &base, &challenge, ts);
        OpenJoinCredentialV1 {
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
            ..Default::default()
        }
    }

    #[test]
    fn has_banned_members_detects_viso_ban_and_downstream_invitees() {
        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let alice_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let bob_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let viso_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let owner_id = owner_sk.member_id();
        let alice_id = alice_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };

        let alice = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: alice_id,
                member_vk: alice_sk.verifying_key(),
                join_proof: None,
                open_join: Some(make_test_viso_cred(&viso_sk, &alice_id)),
            },
            &alice_sk,
        );
        let bob = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: alice_id,
                member_vk: bob_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &alice_sk,
        );

        let mut members = MembersV1 {
            members: vec![alice, bob],
        };
        let bans = BansV1(vec![AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH,
                banned_user: MemberId::from_bytes([0xEEu8; 32]),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: Some(viso_sk.verifying_key()),
            },
            owner_id,
            &owner_sk,
        )]);

        assert!(members.has_banned_members(&bans, &params));
        let found = members.check_banned_members(&bans, &params).unwrap();
        assert_eq!(found.len(), 2);
        members.remove_banned_members(&bans, &params);
        assert!(members.members.is_empty());
    }

    #[test]
    fn direct_invite_with_attached_credential_dispatches_as_direct_invite() {
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let alice_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let viso_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let owner_id = owner_sk.member_id();
        let alice_id = alice_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };

        // Board with open_join_enabled = false: direct invite carrying open_join
        // credential must NOT be routed into verify_open_join.
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: owner_id,
                    open_join_enabled: false,
                    ..Default::default()
                },
                &owner_sk,
            ),
            ..Default::default()
        };
        let alice = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: alice_sk.verifying_key(),
                join_proof: None,
                open_join: Some(make_test_viso_cred(&viso_sk, &alice_id)),
            },
            &owner_sk,
        );
        let parent = state.clone();
        state
            .members
            .apply_delta(&parent, &params, &Some(MembersDelta::new(vec![alice.clone()])))
            .expect("direct invite with valid attached credential must succeed even with open_join disabled");
        state.verify(&state, &params).unwrap();

        // On ghostkey_only_join && !allow_invites_without_ghostkey, a direct
        // invite carrying only a Viso credential hits the direct-invite GhostKey
        // check (not the open-join self-signed error).
        let gk_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: owner_id,
                    open_join_enabled: false,
                    ghostkey_only_join: true,
                    ghostkey_bypass_min_usd: Some(5),
                    allow_invites_without_ghostkey: false,
                    ..Default::default()
                },
                &owner_sk,
            ),
            ..Default::default()
        };
        let mut gk_members = MembersV1::default();
        let err = gk_members
            .apply_delta(&gk_state, &params, &Some(MembersDelta::new(vec![alice])))
            .unwrap_err();
        assert!(
            err.contains("GhostKey"),
            "expected GhostKey policy error from direct-invite branch, got: {err}"
        );
    }

    #[test]
    fn tightening_open_join_policy_keeps_existing_members_valid_but_blocks_new_joins() {
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
        use crate::board_state::identity_proof::{grind_identity_pow_sync, OpenJoinCredentialV1};

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let alice_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let bob_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let owner_id = owner_sk.member_id();
        let alice_id = alice_sk.member_id();
        let bob_id = bob_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };

        let mut cfg = Configuration {
            owner_member_id: owner_id,
            open_join_enabled: true,
            min_identity_pow_bits: 4,
            ..Default::default()
        };
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(cfg.clone(), &owner_sk),
            ..Default::default()
        };

        let alice = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: alice_id,
                member_vk: alice_sk.verifying_key(),
                join_proof: None,
                open_join: Some(OpenJoinCredentialV1 {
                    pow: Some(grind_identity_pow_sync(&alice_id, 4)),
                    viso: None,
                    ghostkey: None,
                    joined_at: 1_000,
                    ..Default::default()
                }),
            },
            &alice_sk,
        );
        let parent = state.clone();
        state
            .apply_delta(
                &parent,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    members: Some(MembersDelta::new(vec![alice.clone()])),
                    ..Default::default()
                }),
            )
            .expect("alice joins under open_join_enabled = true");
        state.verify(&state, &params).unwrap();

        // Owner disables open join and requires GhostKey + higher PoW.
        cfg.configuration_version = 2;
        cfg.open_join_enabled = false;
        cfg.min_identity_pow_bits = 24;
        cfg.ghostkey_only_join = true;
        cfg.ghostkey_bypass_min_usd = Some(10);
        let parent = state.clone();
        state
            .apply_delta(
                &parent,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    configuration: Some(AuthorizedConfigurationV1::new(cfg, &owner_sk)),
                    ..Default::default()
                }),
            )
            .expect("policy tightening applies");

        // Existing open-join member Alice still verifies!
        state
            .verify(&state, &params)
            .expect("tightening admission policy must not brick verify() for existing members");

        // Re-applying Alice's identical record is idempotent.
        let parent = state.clone();
        state
            .members
            .apply_delta(&parent, &params, &Some(MembersDelta::new(vec![alice])))
            .expect("existing open-join member delta is idempotent");

        // New open-join member Bob is rejected by apply_delta under tightened policy.
        let bob = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: bob_id,
                member_vk: bob_sk.verifying_key(),
                join_proof: None,
                open_join: Some(OpenJoinCredentialV1 {
                    pow: Some(grind_identity_pow_sync(&bob_id, 4)),
                    viso: None,
                    ghostkey: None,
                    joined_at: 2_000,
                    ..Default::default()
                }),
            },
            &bob_sk,
        );
        let mut attempt = state.clone();
        assert!(attempt
            .members
            .apply_delta(&state, &params, &Some(MembersDelta::new(vec![bob])))
            .is_err());
    }

    #[test]
    fn concurrent_duplicate_viso_open_joins_converge_to_smallest_member_id() {
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let sk_a = ForaSigningKey::from_bytes(&[2u8; 32]);
        let sk_b = ForaSigningKey::from_bytes(&[3u8; 32]);
        let shared_viso_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let owner_id = owner_sk.member_id();
        let id_a = sk_a.member_id();
        let id_b = sk_b.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };

        let base = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: owner_id,
                    open_join_enabled: true,
                    min_identity_pow_bits: 0,
                    ..Default::default()
                },
                &owner_sk,
            ),
            ..Default::default()
        };

        let member_a = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: id_a,
                member_vk: sk_a.verifying_key(),
                join_proof: None,
                open_join: Some(make_test_viso_cred(&shared_viso_sk, &id_a)),
            },
            &sk_a,
        );
        let member_b = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: id_b,
                member_vk: sk_b.verifying_key(),
                join_proof: None,
                open_join: Some(make_test_viso_cred(&shared_viso_sk, &id_b)),
            },
            &sk_b,
        );

        let mut peer_a = base.clone();
        peer_a
            .apply_delta(
                &base,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    members: Some(MembersDelta::new(vec![member_a])),
                    ..Default::default()
                }),
            )
            .unwrap();
        let mut peer_b = base.clone();
        peer_b
            .apply_delta(
                &base,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    members: Some(MembersDelta::new(vec![member_b])),
                    ..Default::default()
                }),
            )
            .unwrap();

        let mut ab = peer_a.clone();
        ab.merge(&peer_a, &params, &peer_b)
            .expect("merge(A, B) resolves duplicate Viso open-join deterministically");
        let mut ba = peer_b.clone();
        ba.merge(&peer_b, &params, &peer_a)
            .expect("merge(B, A) resolves duplicate Viso open-join deterministically");

        assert_eq!(ab, ba);
        assert_eq!(ab.members.members.len(), 1);
        assert_eq!(ab.members.members[0].member.id(), id_a.min(id_b));
        ab.verify(&ab, &params).unwrap();
    }
}
