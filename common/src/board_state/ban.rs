use crate::sort::CompactSort;
use crate::board_state::id::BoardId;
use crate::board_state::member::{AuthorizedMember, MemberId};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    payload_id_hash, sig_tie_hash, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet,
    SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::time::SystemTime;

/// Represents a collection of user bans in a chat board
///
/// This structure maintains a list of authorized bans and provides methods
/// to verify, summarize, and apply changes to the ban list while ensuring
/// all bans are valid according to board rules.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct BansV1(pub Vec<AuthorizedUserBan>);

/// Verify a signed membership proof for a target that is no longer present.
/// The proof is part of the signed ban, so a member cannot invent an absent id.
fn verify_member_proof(
    parent_state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    ban: &AuthorizedUserBan,
) -> Result<(), String> {
    let owner_id = parameters.owner_id();
    let owner_vk = parent_state.founding_owner_keys(parameters)?.clone();
    let required_algs = parent_state.required_sig_algs()?;
    let target = ban
        .ban
        .target_member
        .as_ref()
        .ok_or("Missing membership proof")?;
    if target.member.id() != ban.ban.banned_user {
        return Err("Proof is for another member".to_string());
    }
    let mut by_id: HashMap<MemberId, &AuthorizedMember> = ban
        .ban
        .invite_chain
        .iter()
        .map(|member| (member.member.id(), member))
        .collect();
    by_id.insert(target.member.id(), target);

    for member in by_id.values() {
        if member.member.owner_member_id != owner_id {
            return Err("Membership proof belongs to another board".to_string());
        }
        if member.member.join_proof.is_some() {
            return Err("Token-joined target needs the owner or an admin".to_string());
        }
        let inviter = member.member.invited_by;
        if inviter == member.member.id() {
            return Err("Self-invitation detected in membership proof".to_string());
        }
        if inviter == owner_id {
            member.verify_signature_with_algs(&owner_vk, &required_algs)?;
        } else if let Some(parent) = by_id.get(&inviter) {
            member.verify_signature_with_algs(&parent.member.member_vk, &required_algs)?;
        } else {
            return Err("Membership proof is incomplete".to_string());
        }
    }

    if let Some(oj) = &target.member.open_join {
        oj.verify_against_policy(&target.member.id(), 0, None, false)?;
    }

    let mut current = target.member.id();
    let mut visited = HashSet::new();
    let mut saw_banner = false;
    for _ in 0..64 {
        if current == owner_id {
            return if saw_banner {
                Ok(())
            } else {
                Err("The banner is not in the target's invite chain".to_string())
            };
        }
        if !visited.insert(current) {
            return Err("Invite chain is cyclic".to_string());
        }
        if current == ban.banned_by {
            saw_banner = true;
        }
        let member = by_id
            .get(&current)
            .ok_or("Membership proof is missing an ancestor")?;
        current = member.member.invited_by;
    }
    Err("Invite chain is cyclic".to_string())
}

/// Represents different types of validation errors that can occur with bans
#[derive(Debug, Clone, PartialEq)]
pub enum BanValidationError {
    /// The banned member was not found in the member list
    MemberNotFound(MemberId),

    /// The banning member was not found in the member list
    BannerNotFound(MemberId),

    /// The banning member is not in the invite chain of the banned member
    NotInInviteChain(MemberId, MemberId),

    /// The board owner cannot be banned
    TargetIsOwner,

    /// The ban names a different board owner
    OwnerMismatch,

    /// The signed membership proof is missing or invalid
    InvalidMembershipProof,

    /// A circular invite chain was detected
    SelfInvitationDetected(MemberId),

    /// The inviting member was not found for a member in the chain
    InviterNotFound(MemberId),

    /// The number of bans exceeds the maximum allowed
    ExceededMaximumBans,

    /// A non-admin ban attached a GhostKey fingerprint or Viso public key that
    /// does not belong to the banned member
    ExternalCredentialMismatch,

    /// The banning member's key was deactivated at or before the ban timestamp
    BannerDeactivated(MemberId),
}

impl fmt::Display for BanValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BanValidationError::MemberNotFound(id) => {
                write!(f, "Banned member not found in member list: {:?}", id)
            }
            BanValidationError::BannerNotFound(id) => {
                write!(f, "Banning member not found in member list: {:?}", id)
            }
            BanValidationError::TargetIsOwner => {
                write!(f, "The board owner cannot be banned")
            }
            BanValidationError::OwnerMismatch => {
                write!(f, "The ban names a different board owner")
            }
            BanValidationError::InvalidMembershipProof => {
                write!(f, "The ban's membership proof is invalid")
            }
            BanValidationError::NotInInviteChain(banner_id, banned_id) => write!(
                f,
                "Banner {:?} is not in the invite chain of banned member {:?}",
                banner_id, banned_id
            ),
            BanValidationError::SelfInvitationDetected(id) => {
                write!(f, "Self-invitation detected for member {:?}", id)
            }
            BanValidationError::InviterNotFound(id) => {
                write!(f, "Inviting member not found for {:?}", id)
            }
            BanValidationError::ExceededMaximumBans => {
                write!(f, "Exceeded maximum number of user bans")
            }
            BanValidationError::ExternalCredentialMismatch => {
                write!(
                    f,
                    "Non-admin ban cannot ban a GhostKey or Viso identity that does not match the banned member"
                )
            }
            BanValidationError::BannerDeactivated(id) => {
                write!(f, "Banning member {:?} is deactivated", id)
            }
        }
    }
}

impl BansV1 {
    /// Returns true if the given GhostKey fingerprint belongs to any currently
    /// banned user (via explicit `banned_ghostkey_fingerprint` or embedded
    /// `target_member.open_join`).
    pub fn is_ghostkey_banned(&self, fingerprint: &[u8; 8]) -> bool {
        self.0.iter().any(|b| {
            b.ban.banned_ghostkey_fingerprint.as_ref() == Some(fingerprint)
                || b.ban
                    .target_member
                    .as_ref()
                    .and_then(|m| m.member.open_join.as_ref())
                    .and_then(|oj| oj.ghostkey_fingerprint_if_valid())
                    .as_ref()
                    == Some(fingerprint)
        })
    }

    /// Returns true if the given Viso persona public key belongs to any
    /// currently banned user.
    pub fn is_viso_pk_banned(&self, viso_pk: &ed25519_dalek::VerifyingKey) -> bool {
        self.0.iter().any(|b| {
            b.ban.banned_viso_pk.as_ref() == Some(viso_pk)
                || b.ban
                    .target_member
                    .as_ref()
                    .and_then(|m| m.member.open_join.as_ref())
                    .and_then(|oj| oj.viso_pk())
                    .as_ref()
                    == Some(viso_pk)
        })
    }

    /// Delta-time verification: a ban and the member record of its banner may
    /// arrive in the same update, so a missing banner is deferred to the final
    /// state verification instead of rejecting the whole update.
    fn verify_for_apply(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let invalid_bans = self.get_invalid_bans(parent_state, parameters, true);
        if !invalid_bans.is_empty() {
            let error_messages: Vec<String> = invalid_bans
                .iter()
                .map(|(id, error)| format!("{:?}: {}", id, error))
                .collect();
            return Err(format!("Invalid bans: {}", error_messages.join(", ")));
        }
        if self.0.len() > parent_state.configuration.configuration.max_user_bans {
            return Err("Number of bans exceeds the maximum allowed".to_string());
        }

        let required_algs = parent_state.required_sig_algs()?;
        for ban in &self.0 {
            let key = crate::board_state::roles::resolve_signer_key(
                parent_state,
                parameters,
                &ban.banned_by,
                ban.signer_key.as_ref(),
            )?;
            ban.verify_signature_with_algs(&key, &required_algs)
                .map_err(|e| format!("Invalid ban signature: {}", e))?;
        }
        Ok(())
    }

    /// Validates all bans in the collection and returns a map of invalid bans with errors
    ///
    /// This method checks:
    /// - If the banned member still exists, verifies the banning member is in their invite chain
    ///   (unless banner is owner or admin). If the banned member was already removed, the ban is valid.
    /// - If the banning member exists (for non-owner/non-admin bans where banned member still exists)
    /// - If the number of bans exceeds the maximum allowed
    fn get_invalid_bans(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        allow_missing_banner: bool,
    ) -> BTreeMap<BanId, BanValidationError> {
        let member_map = parent_state.members.members_by_member_id();
        let admin_ids: HashSet<MemberId> = parent_state
            .admin
            .admins
            .iter()
            .map(|a| a.admin.id())
            .collect();
        let revoked_admin_ids: HashSet<MemberId> = parent_state
            .admin
            .revoked
            .iter()
            .map(|entry| entry.id())
            .collect();
        let mut invalid_bans = BTreeMap::new();
        let banned_user_ids: HashSet<MemberId> = self.0.iter().map(|b| b.ban.banned_user).collect();

        // Validate each ban
        for ban in &self.0 {
            self.validate_single_ban(
                ban,
                &member_map,
                parent_state,
                parameters,
                &admin_ids,
                &revoked_admin_ids,
                &mut invalid_bans,
                &banned_user_ids,
                allow_missing_banner,
            );
        }

        // Check for excess bans
        self.identify_excess_bans(parent_state, parameters, &mut invalid_bans);

        invalid_bans
    }

    /// Validates a single ban and adds any validation errors to the invalid_bans map
    #[allow(clippy::too_many_arguments)]
    fn validate_single_ban(
        &self,
        ban: &AuthorizedUserBan,
        member_map: &HashMap<MemberId, &AuthorizedMember>,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        admin_ids: &HashSet<MemberId>,
        revoked_admin_ids: &HashSet<MemberId>,
        invalid_bans: &mut BTreeMap<BanId, BanValidationError>,
        banned_user_ids: &HashSet<MemberId>,
        allow_missing_banner: bool,
    ) {
        let ownership = &parent_state.ownership;
        if ban.ban.owner_member_id != parameters.owner_id() {
            invalid_bans.insert(ban.id(), BanValidationError::OwnerMismatch);
            return;
        }
        if ban.ban.banned_user == parameters.owner_id()
            || ban.ban.banned_user == ownership.current_owner(parameters)
        {
            invalid_bans.insert(ban.id(), BanValidationError::TargetIsOwner);
            return;
        }
        if ownership.is_deactivated_at(&ban.banned_by, ban.ban.banned_at) {
            invalid_bans.insert(ban.id(), BanValidationError::BannerDeactivated(ban.banned_by));
            return;
        }

        let is_owner = ban.banned_by == ownership.owner_at(parameters, ban.ban.banned_at)
            || ban.banned_by == ownership.current_owner(parameters);
        let required_algs = parent_state.required_sig_algs().ok();
        let proof_admin = ban
            .authority
            .as_ref()
            .and_then(|proof| proof.admin.as_ref())
            .map(|admin| {
                let Ok(owner_key) =
                    ownership.owner_key_at(parent_state, parameters, admin.admin.signed_at)
                else {
                    return false;
                };
                let sig_ok = required_algs
                    .as_deref()
                    .is_some_and(|algs| admin.verify_signature_with_algs(&owner_key, algs).is_ok());
                admin.admin.id() == ban.banned_by
                    && sig_ok
                    // A revoked adminship cannot vouch for later bans.
                    && !revoked_admin_ids.contains(&ban.banned_by)
            })
            .unwrap_or(false);
        let is_admin = admin_ids.contains(&ban.banned_by) || proof_admin;
        if !is_owner && !is_admin {
            let has_external_ban = ban.ban.banned_ghostkey_fingerprint.is_some()
                || ban.ban.banned_viso_pk.is_some();

            // Helper checking that any GhostKey/Viso ban fields on a non-admin
            // ban match the target member's actual verified `open_join` credential.
            let external_credentials_match = |subject: &AuthorizedMember| -> bool {
                let oj = subject.member.open_join.as_ref();
                if let Some(expected_fp) = ban.ban.banned_ghostkey_fingerprint {
                    if oj.and_then(|c| c.ghostkey_fingerprint_if_valid()) != Some(expected_fp) {
                        return false;
                    }
                }
                if let Some(expected_vpk) = ban.ban.banned_viso_pk {
                    if oj.and_then(|c| c.viso_pk()) != Some(expected_vpk) {
                        return false;
                    }
                }
                true
            };

            // A signed membership proof names the target and the invite chain,
            // so it works after the banner or the target has been pruned.
            if ban.ban.target_member.is_some() {
                let _ = banned_user_ids;
                if let Err(error) = verify_member_proof(parent_state, parameters, ban) {
                    let _ = error;
                    invalid_bans.insert(ban.id(), BanValidationError::InvalidMembershipProof);
                    return;
                }
                if has_external_ban {
                    let subject = member_map
                        .get(&ban.ban.banned_user)
                        .copied()
                        .or(ban.ban.target_member.as_ref());
                    if !subject.is_some_and(external_credentials_match) {
                        invalid_bans
                            .insert(ban.id(), BanValidationError::ExternalCredentialMismatch);
                    }
                }
                return;
            }

            if has_external_ban {
                match member_map.get(&ban.ban.banned_user) {
                    Some(banned_member) if external_credentials_match(banned_member) => {}
                    _ => {
                        invalid_bans
                            .insert(ban.id(), BanValidationError::ExternalCredentialMismatch);
                        return;
                    }
                }
            }

            let Some(banning_member) = member_map.get(&ban.banned_by) else {
                let _ = banned_user_ids;
                if allow_missing_banner {
                    // The members delta may arrive in the same update; the
                    // final state verification remains strict.
                    return;
                }
                invalid_bans.insert(ban.id(), BanValidationError::BannerNotFound(ban.banned_by));
                return;
            };

            // Legacy ban without a proof: walk the current invite chain.
            let Some(banned_member) = member_map.get(&ban.ban.banned_user) else {
                invalid_bans.insert(ban.id(), BanValidationError::InvalidMembershipProof);
                return;
            };

            if let Err(error) = self.validate_invite_chain(
                banned_member,
                banning_member,
                member_map,
                parameters.owner_id(),
                ban.id(),
            ) {
                invalid_bans.insert(ban.id(), error);
            }
        }
    }

    /// Validates that the banning member is in the invite chain of the banned member
    fn validate_invite_chain(
        &self,
        banned_member: &AuthorizedMember,
        banning_member: &AuthorizedMember,
        member_map: &HashMap<MemberId, &AuthorizedMember>,
        owner_id: MemberId,
        _ban_id: BanId,
    ) -> Result<(), BanValidationError> {
        let mut current_member = banned_member;
        let mut chain = Vec::new();

        while current_member.member.id() != owner_id {
            chain.push(current_member);

            // If we found the banning member in the chain, the ban is valid
            if current_member.member.id() == banning_member.member.id() {
                return Ok(());
            }

            // Move up the invite chain
            current_member = match member_map.get(&current_member.member.invited_by) {
                Some(m) => m,
                None => {
                    return Err(BanValidationError::InviterNotFound(
                        current_member.member.id(),
                    ));
                }
            };

            // Check for circular invite chains
            if chain.contains(&current_member) {
                return Err(BanValidationError::SelfInvitationDetected(
                    current_member.member.id(),
                ));
            }
        }

        // If we reached the owner without finding the banning member, the ban is invalid
        Err(BanValidationError::NotInInviteChain(
            banning_member.member.id(),
            banned_member.member.id(),
        ))
    }

    /// Identifies bans that exceed the maximum allowed limit using the same
    /// priority order as `enforce_cap` and `summarize` (`(is_owner, banned_at_ms, ban_id)`).
    fn identify_excess_bans(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        invalid_bans: &mut BTreeMap<BanId, BanValidationError>,
    ) {
        let max_bans = parent_state.configuration.configuration.max_user_bans;
        let extra_bans = self.0.len().saturating_sub(max_bans);

        if extra_bans > 0 {
            let owner_id = parameters.owner_id();
            let current_owner = parent_state.ownership.current_owner(parameters);
            let mut extra_bans_vec = self.0.clone();
            extra_bans_vec.compact_sort_by_cached_key(|b| {
                let is_owner = b.banned_by == owner_id || b.banned_by == current_owner;
                (
                    is_owner,
                    crate::board_state::rate_limit::system_time_ms(b.ban.banned_at),
                    b.id(),
                )
            });

            for ban in extra_bans_vec.iter().take(extra_bans) {
                invalid_bans.insert(ban.id(), BanValidationError::ExceededMaximumBans);
            }
        }
    }
}

/// Compact summary for incremental ban sync: known ban IDs plus an eviction
/// retention floor `(is_owner_ban, banned_at_ms, ban_id)` when the peer is at
/// `max_user_bans`, stopping anti-entropy spin on evicted bans.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct BansSummaryV1 {
    #[serde(default)]
    pub ids: BTreeSet<BanId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<(bool, i64, BanId)>,
}

impl ComposableState for BansV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = BansSummaryV1;
    type Delta = Vec<AuthorizedUserBan>;
    type Parameters = ChatBoardParametersV1;

    /// Verifies that all bans in the collection are valid
    ///
    /// Checks that:
    /// - All bans have valid signatures
    /// - Banning members are authorized to ban (in invite chain)
    /// - The number of bans doesn't exceed the maximum allowed
    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let mut seen_ids = HashSet::with_capacity(self.0.len());
        for ban in &self.0 {
            if !seen_ids.insert(ban.id()) {
                return Err(format!("Duplicate ban ID in bans list: {:?}", ban.id()));
            }
        }

        let invalid_bans = self.get_invalid_bans(parent_state, parameters, false);
        if !invalid_bans.is_empty() {
            let error_messages: Vec<String> = invalid_bans
                .iter()
                .map(|(id, error)| format!("{:?}: {}", id, error))
                .collect();
            return Err(format!("Invalid bans: {}", error_messages.join(", ")));
        }

        // Check if the number of bans exceeds the maximum allowed
        if self.0.len() > parent_state.configuration.configuration.max_user_bans {
            return Err(format!(
                "Number of bans ({}) exceeds the maximum allowed ({})",
                self.0.len(),
                parent_state.configuration.configuration.max_user_bans
            ));
        }

        // Verify signatures for all bans. The banner's key may be embedded so a
        // ban stays verifiable after the banner is pruned.
        if !self.0.is_empty() {
            let required_algs = parent_state.required_sig_algs()?;
            for ban in &self.0 {
                let key = crate::board_state::roles::resolve_signer_key(
                    parent_state,
                    parameters,
                    &ban.banned_by,
                    ban.signer_key.as_ref(),
                )?;
                ban.verify_signature_with_algs(&key, &required_algs)
                    .map_err(|e| format!("Invalid ban signature: {}", e))?;
            }
        }

        // A banner may not issue more bans than the window allows. The check
        // uses the signed times, so every peer agrees on the result.
        let configuration = &parent_state.configuration.configuration;
        if let Some(banner) = crate::board_state::rate_limit::exceeding_member(
            self.0.iter().map(|ban| {
                (
                    ban.banned_by,
                    crate::board_state::rate_limit::system_time_ms(ban.ban.banned_at),
                )
            }),
            configuration.rate_window() as i64,
            configuration.ban_limit() as usize,
        ) {
            return Err(format!("Banner {banner:?} exceeded the ban rate limit"));
        }

        Ok(())
    }

    /// Creates a summary of the current ban state
    ///
    /// Returns the set of ban IDs plus a retention floor when at `max_user_bans`.
    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Self::Summary {
        let max_bans = parent_state.configuration.configuration.max_user_bans;
        let owner_id = parameters.owner_id();
        let current_owner = parent_state.ownership.current_owner(parameters);
        let retention_floor = if max_bans > 0 && self.0.len() >= max_bans {
            self.0
                .iter()
                .map(|ban| {
                    let is_owner = ban.banned_by == owner_id || ban.banned_by == current_owner;
                    (
                        is_owner,
                        crate::board_state::rate_limit::system_time_ms(ban.ban.banned_at),
                        ban.id(),
                    )
                })
                .min()
        } else {
            None
        };
        BansSummaryV1 {
            ids: self.0.iter().map(|ban| ban.id()).collect(),
            retention_floor,
        }
    }

    /// Computes the difference between current ban state and old state
    ///
    /// Returns a vector of bans that exist in the current state but not in the old state,
    /// skipping bans strictly below the peer's retention floor, or None if empty.
    fn delta(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let owner_id = parameters.owner_id();
        let current_owner = parent_state.ownership.current_owner(parameters);
        let delta = self
            .0
            .iter()
            .filter(|ban| {
                let id = ban.id();
                if old_state_summary.ids.contains(&id) {
                    return false;
                }
                if let Some((floor_owner, floor_ms, ref floor_id)) =
                    old_state_summary.retention_floor
                {
                    let is_owner = ban.banned_by == owner_id || ban.banned_by == current_owner;
                    let key = (
                        is_owner,
                        crate::board_state::rate_limit::system_time_ms(ban.ban.banned_at),
                        id,
                    );
                    if key < (floor_owner, floor_ms, floor_id.clone()) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect::<Vec<_>>();
        if delta.is_empty() {
            None
        } else {
            Some(delta)
        }
    }

    /// Applies changes from a delta to the current ban state
    ///
    /// This method:
    /// - Deduplicates bans deterministically by lowest `sig_tie_hash`
    /// - Verifies all new bans are cryptographically valid and authorized
    /// - Drops already-revoked bans BEFORE enforcing rate limits and caps
    /// - Deterministically enforces per-banner rate limits (union-then-choose)
    /// - Removes oldest bans if the total exceeds max_user_bans (keeping owner bans)
    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            let mut existing_by_id: HashMap<BanId, &AuthorizedUserBan> =
                self.0.iter().map(|ban| (ban.id(), ban)).collect();
            let mut incoming_by_id: BTreeMap<BanId, AuthorizedUserBan> = BTreeMap::new();
            for new_ban in delta {
                let id = new_ban.id();
                if existing_by_id
                    .get(&id)
                    .is_some_and(|existing| *existing == new_ban)
                {
                    continue;
                }
                match incoming_by_id.get(&id) {
                    Some(prev)
                        if sig_tie_hash(&prev.signature) <= sig_tie_hash(&new_ban.signature) => {}
                    _ => {
                        incoming_by_id.insert(id, new_ban.clone());
                    }
                }
            }
            let new_bans: Vec<AuthorizedUserBan> = incoming_by_id.into_values().collect();
            if new_bans.is_empty() {
                return Ok(());
            }

            // Verify every incoming ban's authority and signature BEFORE
            // trimming caps/rate limits so forged bans are always rejected.
            {
                let incoming_view = BansV1(new_bans.clone());
                let member_map = parent_state.members.members_by_member_id();
                let admin_ids: HashSet<MemberId> = parent_state
                    .admin
                    .admins
                    .iter()
                    .map(|a| a.admin.id())
                    .collect();
                let revoked_admin_ids: HashSet<MemberId> = parent_state
                    .admin
                    .revoked
                    .iter()
                    .map(|entry| entry.id())
                    .collect();
                let mut invalid_incoming = BTreeMap::new();
                let banned_user_ids: HashSet<MemberId> = self
                    .0
                    .iter()
                    .chain(new_bans.iter())
                    .map(|b| b.ban.banned_user)
                    .collect();
                for ban in &new_bans {
                    incoming_view.validate_single_ban(
                        ban,
                        &member_map,
                        parent_state,
                        parameters,
                        &admin_ids,
                        &revoked_admin_ids,
                        &mut invalid_incoming,
                        &banned_user_ids,
                        true,
                    );
                }
                if !invalid_incoming.is_empty() {
                    let error_messages: Vec<String> = invalid_incoming
                        .iter()
                        .map(|(id, error)| format!("{:?}: {}", id, error))
                        .collect();
                    return Err(format!("Invalid delta: Invalid bans: {}", error_messages.join(", ")));
                }
                let required_algs = parent_state
                    .required_sig_algs()
                    .map_err(|e| format!("Invalid delta: {e}"))?;
                for ban in &new_bans {
                    let key = crate::board_state::roles::resolve_signer_key(
                        parent_state,
                        parameters,
                        &ban.banned_by,
                        ban.signer_key.as_ref(),
                    )
                    .map_err(|e| format!("Invalid delta: {e}"))?;
                    ban.verify_signature_with_algs(&key, &required_algs)
                        .map_err(|e| format!("Invalid delta: Invalid ban signature: {}", e))?;
                }
            }

            // Merge existing + verified incoming bans, deterministically
            // breaking duplicate BanId ties by lowest `sig_tie_hash`.
            let mut merged_by_id: BTreeMap<BanId, AuthorizedUserBan> = self
                .0
                .iter()
                .map(|b| (b.id(), b.clone()))
                .collect();
            for ban in new_bans {
                let id = ban.id();
                match merged_by_id.get(&id) {
                    Some(existing)
                        if sig_tie_hash(&existing.signature) <= sig_tie_hash(&ban.signature) => {}
                    _ => {
                        merged_by_id.insert(id, ban);
                    }
                }
            }
            let _ = existing_by_id.drain();

            // Drop already-revoked bans BEFORE enforcing rate limits and caps
            // so revoked bans cannot consume slots or evict active bans.
            let mut temp_bans = BansV1(
                merged_by_id
                    .into_values()
                    .filter(|ban| !parent_state.ban_revocations.revoked(&ban.id()))
                    .collect(),
            );

            // Deterministically keep canonical allowed bans per banner window
            // (union-then-choose instead of failing on valid concurrent merges).
            temp_bans.enforce_rate_limit(parent_state);

            // Enforce the cap, keeping owner bans
            temp_bans.enforce_cap(parent_state, parameters);

            // Verify the temporary bans. A banner that is being added in the
            // same update is deferred to the final state verification.
            if let Err(e) = temp_bans.verify_for_apply(parent_state, parameters) {
                return Err(format!("Invalid delta: {}", e));
            }

            // If verification passes, update the actual board_state
            self.0 = temp_bans.0;
        }

        // Sort for deterministic ordering (CRDT convergence requirement, ms-aligned with summary/cap)
        self.0.compact_sort_by(|a, b| {
            crate::board_state::rate_limit::system_time_ms(a.ban.banned_at)
                .cmp(&crate::board_state::rate_limit::system_time_ms(b.ban.banned_at))
                .then_with(|| a.id().cmp(&b.id()))
        });

        Ok(())
    }
}

impl BansV1 {
    /// Drop bans that no longer verify: a revoked admin proof stops vouching
    /// for the bans it signed. Called by the state cleanup so the state does
    /// not stay unverifiable forever.
    pub fn cleanup(&mut self, state: &ChatBoardStateV1, parameters: &ChatBoardParametersV1) {
        let invalid = self.get_invalid_bans(state, parameters, false);
        if invalid.is_empty() {
            return;
        }
        self.0.retain(|ban| !invalid.contains_key(&ban.id()));
    }

    /// Deterministically trim bans that exceed a banner's per-window rate limit,
    /// keeping the earliest canonical bans `(banned_at_ms, ban_id)` per banner so
    /// merging two valid concurrent states always produces a lawful state.
    pub fn enforce_rate_limit(&mut self, parent_state: &ChatBoardStateV1) {
        let configuration = &parent_state.configuration.configuration;
        let window_ms = configuration.rate_window() as i64;
        let limit = configuration.ban_limit() as usize;
        if limit == 0 || window_ms <= 0 {
            return;
        }
        let mut by_banner: BTreeMap<MemberId, Vec<AuthorizedUserBan>> = BTreeMap::new();
        for ban in std::mem::take(&mut self.0) {
            by_banner.entry(ban.banned_by).or_default().push(ban);
        }
        let mut kept = Vec::new();
        for mut list in by_banner.into_values() {
            list.compact_sort_by(|a, b| {
                crate::board_state::rate_limit::system_time_ms(a.ban.banned_at)
                    .cmp(&crate::board_state::rate_limit::system_time_ms(b.ban.banned_at))
                    .then_with(|| a.id().cmp(&b.id()))
            });
            let mut accepted_times: Vec<i64> = Vec::new();
            for ban in list {
                let t = crate::board_state::rate_limit::system_time_ms(ban.ban.banned_at);
                let in_window = accepted_times
                    .iter()
                    .filter(|&&prev| t.saturating_sub(prev) < window_ms)
                    .count();
                if in_window < limit {
                    accepted_times.push(t);
                    kept.push(ban);
                }
            }
        }
        kept.compact_sort_by(|a, b| {
            crate::board_state::rate_limit::system_time_ms(a.ban.banned_at)
                .cmp(&crate::board_state::rate_limit::system_time_ms(b.ban.banned_at))
                .then_with(|| a.id().cmp(&b.id()))
        });
        self.0 = kept;
    }

    /// Trim the collection to `max_user_bans`.
    ///
    /// Eviction is oldest-first (ms-aligned with `BansSummaryV1::retention_floor`
    /// and `BanId` tie-breaking) so every peer drops the same entries, except
    /// that bans issued by the owner are kept: they are signed by the party the
    /// parameters name, so an attacker flooding bans cannot age out the owner's
    /// moderation. If owner bans alone exceed the cap, the oldest of those are
    /// dropped too, because `verify` refuses an over-cap state.
    pub fn enforce_cap(
        &mut self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) {
        let current_owner = parent_state.ownership.current_owner(parameters);
        let max_bans = parent_state.configuration.configuration.max_user_bans;

        self.0.compact_sort_by(|a, b| {
            crate::board_state::rate_limit::system_time_ms(a.ban.banned_at)
                .cmp(&crate::board_state::rate_limit::system_time_ms(b.ban.banned_at))
                .then_with(|| a.id().cmp(&b.id()))
        });

        if self.0.len() <= max_bans {
            return;
        }

        let mut to_remove = self.0.len() - max_bans;
        let mut kept = Vec::with_capacity(max_bans.min(self.0.len()));
        for ban in std::mem::take(&mut self.0) {
            if to_remove > 0 && ban.banned_by != current_owner {
                to_remove -= 1;
                continue;
            }
            kept.push(ban);
        }
        if kept.len() > max_bans {
            let excess = kept.len() - max_bans;
            kept.drain(0..excess);
        }
        self.0 = kept;
    }
}

/// A user ban with authorization proof
///
/// Contains the ban details, the ID of the member who created the ban,
/// and a cryptographic signature proving the ban's authenticity
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AuthorizedUserBan {
    pub ban: UserBan,
    pub banned_by: MemberId,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    /// Admin authority at signing time, so an admin's bans survive a demotion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<crate::board_state::roles::AuthorityProof>>,
}

impl Eq for AuthorizedUserBan {}

impl Hash for AuthorizedUserBan {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id().hash(state);
    }
}

impl AuthorizedUserBan {
    /// Creates a new authorized ban
    ///
    /// Signs the ban with the provided signing key and verifies that the
    /// banned_by ID matches the public key derived from the signing key
    pub fn new(ban: UserBan, banned_by: MemberId, banner_signing_key: &ForaSigningKey) -> Self {
        assert_eq!(banner_signing_key.member_id(), banned_by);

        let signature = sign_struct(&ban, banner_signing_key);

        Self {
            ban,
            banned_by,
            signature,
            signer_key: Some(banner_signing_key.verifying_key()),
            authority: None,
        }
    }

    /// Create an AuthorizedUserBan with a pre-computed signature.
    /// Use this when signing is done externally (e.g., via delegate).
    pub fn with_signature(ban: UserBan, banned_by: MemberId, signature: SignatureSet) -> Self {
        Self {
            ban,
            banned_by,
            signature,
            signer_key: None,
            authority: None,
        }
    }

    pub fn with_signer_key(mut self, key: VerifyingKeySet) -> Self {
        self.signer_key = Some(key);
        self
    }

    pub fn with_optional_authority(
        mut self,
        proof: Option<crate::board_state::roles::AuthorityProof>,
    ) -> Self {
        self.authority = proof.map(Box::new);
        self
    }

    /// Verifies that the ban's signature is valid
    ///
    /// Checks that the signature was created by the key corresponding to the provided verifying key
    pub fn verify_signature(&self, banner_verifying_key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.ban, &self.signature, banner_verifying_key)
            .map_err(|e| format!("Invalid ban signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        banner_verifying_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.ban,
            &self.signature,
            banner_verifying_key,
            required,
        )
        .map_err(|e| format!("Invalid ban signature: {}", e))
    }

    /// Generates a deterministic unique identifier for this ban from its canonical
    /// payload hash (independent of randomized post-quantum signature bytes).
    pub fn id(&self) -> BanId {
        BanId(BoardId::from_bytes(payload_id_hash(
            b"fora-v2-ban-id",
            &self.ban,
        )))
    }
}

/// Contains the core information about a user ban
///
/// Includes the board owner's ID, the time of the ban, and the ID of the banned user
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UserBan {
    pub owner_member_id: MemberId,
    pub banned_at: SystemTime,
    pub banned_user: MemberId,
    /// When the ban should be lifted. The contract cannot use a clock, so a
    /// moderator publishes a revocation after this moment; the UI offers it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<SystemTime>,
    /// Signed membership proof of the target, used when the target is no
    /// longer in the members list. Without it a member cannot prove that an
    /// absent id was ever part of their invite chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_member: Option<AuthorizedMember>,
    /// Ancestors of the target up to (excluding) the owner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invite_chain: Vec<AuthorizedMember>,
    /// Optional GhostKey 8-byte fingerprint of the banned user so the same
    /// GhostKey cannot re-enter the board under a fresh `member_vk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banned_ghostkey_fingerprint: Option<[u8; 8]>,
    /// Optional Viso persona public key (external Ed25519) of the banned user
    /// so the same Viso persona cannot re-enter the board under a fresh identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banned_viso_pk: Option<ed25519_dalek::VerifyingKey>,
}

/// A unique identifier for a ban
///
/// Created from a canonical hash of the ban payload to ensure determinism
#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Hash, Debug, Ord, PartialOrd)]
pub struct BanId(pub BoardId);

impl BanId {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(BoardId::from_bytes(bytes))
    }
}

/// A signed record that lifts one ban. Revocations stay in state as tombstones
/// so a stale peer cannot reintroduce the ban. The contract cannot use a wall
/// clock, so a temporary ban ends when a moderator publishes this record.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct BanRevocationV1 {
    pub ban_id: BanId,
    pub banned_user: MemberId,
    pub revoked_at: SystemTime,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedBanRevocation {
    pub revocation: BanRevocationV1,
    pub signer: Option<MemberId>,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
}

impl AuthorizedBanRevocation {
    pub fn new(revocation: BanRevocationV1, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&revocation, signing_key),
            revocation,
            signer: Some(signing_key.member_id()),
            signer_key: Some(signing_key.verifying_key()),
        }
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn verify_signature_with(&self, key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.revocation, &self.signature, key)
            .map_err(|e| format!("Invalid ban revocation signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.revocation,
            &self.signature,
            key,
            required,
        )
        .map_err(|e| format!("Invalid ban revocation signature: {}", e))
    }
}

/// Hard cap on retained ban revocation tombstones so the root board contract stays bounded.
pub const MAX_BAN_REVOCATIONS: usize = 150;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct BanRevocationsV1 {
    pub revocations: Vec<AuthorizedBanRevocation>,
}

/// Compact summary for incremental ban revocation sync: known lifted ban IDs
/// plus an eviction retention floor `(revoked_at_ms, ban_id)` when at
/// `MAX_BAN_REVOCATIONS`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct BanRevocationsSummaryV1 {
    #[serde(default)]
    pub ids: BTreeSet<BanId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<(i64, BanId)>,
}

fn verify_revocation(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    entry: &AuthorizedBanRevocation,
) -> Result<(), String> {
    let required_algs = state.required_sig_algs()?;
    let signer = entry.signer_id(parameters);
    if state
        .ownership
        .is_deactivated_at(&signer, entry.revocation.revoked_at)
    {
        return Err("Deactivated key cannot lift a ban".to_string());
    }
    let key = crate::board_state::roles::resolve_signer_key(
        state,
        parameters,
        &signer,
        entry.signer_key.as_ref(),
    )?;
    entry.verify_signature_with_algs(&key, &required_algs)?;
    // Owner-only keeps the tombstone verifiable forever: the owner key is in
    // the ownership chain even if every member record is pruned.
    if signer != state
        .ownership
        .owner_at(parameters, entry.revocation.revoked_at)
    {
        return Err("Only the board owner can lift a ban".to_string());
    }
    // Prevent a deposed former owner from backdating a revocation before the
    // target ban was issued by a later owner.
    if let Some(target_ban) = state
        .bans
        .0
        .iter()
        .find(|b| b.id() == entry.revocation.ban_id)
    {
        if entry.revocation.revoked_at < target_ban.ban.banned_at {
            return Err("Ban revocation timestamp cannot predate the ban itself".to_string());
        }
    }
    Ok(())
}

fn revocation_dedup_rank(entry: &AuthorizedBanRevocation) -> (i64, std::cmp::Reverse<[u8; 32]>) {
    (
        crate::board_state::rate_limit::system_time_ms(entry.revocation.revoked_at),
        std::cmp::Reverse(sig_tie_hash(&entry.signature)),
    )
}

fn revocation_retention_rank(entry: &AuthorizedBanRevocation) -> (i64, std::cmp::Reverse<BanId>) {
    (
        crate::board_state::rate_limit::system_time_ms(entry.revocation.revoked_at),
        std::cmp::Reverse(entry.revocation.ban_id.clone()),
    )
}

impl BanRevocationsV1 {
    pub fn revoked(&self, ban_id: &BanId) -> bool {
        self.revocations
            .iter()
            .any(|entry| entry.revocation.ban_id == *ban_id)
    }

    fn dedup_and_cap(&mut self) {
        let mut by_id: BTreeMap<BanId, AuthorizedBanRevocation> = BTreeMap::new();
        for entry in self.revocations.drain(..) {
            let id = entry.revocation.ban_id.clone();
            let replace = match by_id.get(&id) {
                None => true,
                Some(existing) => revocation_dedup_rank(&entry) > revocation_dedup_rank(existing),
            };
            if replace {
                by_id.insert(id, entry);
            }
        }
        self.revocations = by_id.into_values().collect();
        if self.revocations.len() > MAX_BAN_REVOCATIONS {
            // Retain the newest revocations deterministically by (revoked_at desc, ban_id asc).
            self.revocations
                .compact_sort_by_key(|r| std::cmp::Reverse(revocation_retention_rank(r)));
            self.revocations.truncate(MAX_BAN_REVOCATIONS);
        }
        self.revocations
            .compact_sort_by_key(|entry| entry.revocation.ban_id.0 .0);
    }

    pub fn cleanup(&mut self, state: &ChatBoardStateV1, parameters: &ChatBoardParametersV1) {
        self.revocations
            .retain(|entry| verify_revocation(state, parameters, entry).is_ok());
        self.dedup_and_cap();
    }
}

impl ComposableState for BanRevocationsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = BanRevocationsSummaryV1;
    type Delta = Vec<AuthorizedBanRevocation>;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if self.revocations.len() > MAX_BAN_REVOCATIONS {
            return Err(format!(
                "Ban revocations {} exceed limit {}",
                self.revocations.len(),
                MAX_BAN_REVOCATIONS
            ));
        }
        let mut ids = HashSet::new();
        for entry in &self.revocations {
            if !ids.insert(entry.revocation.ban_id.clone()) {
                return Err("Duplicate ban revocation".to_string());
            }
            verify_revocation(parent_state, parameters, entry)?;
        }
        Ok(())
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        let retention_floor = if self.revocations.len() >= MAX_BAN_REVOCATIONS {
            self.revocations
                .iter()
                .min_by_key(|e| revocation_retention_rank(e))
                .map(|e| {
                    (
                        crate::board_state::rate_limit::system_time_ms(e.revocation.revoked_at),
                        e.revocation.ban_id.clone(),
                    )
                })
        } else {
            None
        };
        BanRevocationsSummaryV1 {
            ids: self
                .revocations
                .iter()
                .map(|entry| entry.revocation.ban_id.clone())
                .collect(),
            retention_floor,
        }
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state: &Self::Summary,
    ) -> Option<Self::Delta> {
        let delta: Vec<AuthorizedBanRevocation> = self
            .revocations
            .iter()
            .filter(|entry| {
                if old_state.ids.contains(&entry.revocation.ban_id) {
                    return false;
                }
                if let Some((floor_ms, ref floor_id)) = old_state.retention_floor {
                    if revocation_retention_rank(entry)
                        < (floor_ms, std::cmp::Reverse(floor_id.clone()))
                    {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        if delta.is_empty() {
            None
        } else {
            Some(delta)
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let Some(delta) = delta else {
            return Ok(());
        };
        for entry in delta {
            verify_revocation(parent_state, parameters, entry)?;
            self.revocations.push(entry.clone());
        }
        self.dedup_and_cap();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::configuration::AuthorizedConfigurationV1;
    use crate::board_state::member::{AuthorizedMember, Member, MembersV1};
    use crate::board_state::OwnerKeysV1;
    use rand::RngCore;
    use std::time::Duration;

    fn random_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    fn create_test_chat_board_state(owner_key: &ForaSigningKey) -> ChatBoardStateV1 {
        ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_key.verifying_key()),
            configuration: AuthorizedConfigurationV1::default(),
            bans: Default::default(),
            members: MembersV1::default(),
            member_info: Default::default(),
            secrets: Default::default(),
            upgrade: Default::default(),
            ..Default::default()
        }
    }

    fn create_test_state_and_parameters() -> (ChatBoardStateV1, ChatBoardParametersV1, ForaSigningKey)
    {
        let owner_key = random_sk();
        let state = create_test_chat_board_state(&owner_key);
        let params = ChatBoardParametersV1 {
            owner: owner_key.key_set_id(),
        };
        (state, params, owner_key)
    }

    #[test]
    fn test_bans_verify() {
        let (mut state, params, owner_key) = create_test_state_and_parameters();
        let owner_id = owner_key.member_id();
        let member1_key = random_sk();
        let member1_id = member1_key.member_id();
        let member2_key = random_sk();
        let member2_id = member2_key.member_id();

        // Add members to the board_state
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member1_key.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_key,
        ));
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: member1_id,
                member_vk: member2_key.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &member1_key,
        ));

        // Update the configuration to allow bans
        state.configuration.configuration.max_user_bans = 5;

        // Test 1: Valid ban by owner
        let ban1 = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::now(),
                banned_user: member1_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner_key,
        );

        let bans = BansV1(vec![ban1]);
        assert!(
            bans.verify(&state, &params).is_ok(),
            "Valid ban should be verified successfully: {:?}",
            bans.verify(&state, &params).err()
        );

        // Test 2: Exceeding max_user_bans
        let mut many_bans = Vec::new();
        let base_now = SystemTime::now();
        for i in 0..6u64 {
            many_bans.push(AuthorizedUserBan::new(
                UserBan {
                    owner_member_id: owner_id,
                    banned_at: base_now + Duration::from_secs(i),
                    banned_user: member1_id,
                    expires_at: None,
                    target_member: None,
                    invite_chain: Vec::new(),
                    banned_ghostkey_fingerprint: None,
                    banned_viso_pk: None,
                },
                owner_id,
                &owner_key,
            ));
        }
        let too_many_bans = BansV1(many_bans);
        assert!(
            too_many_bans.verify(&state, &params).is_err(),
            "Exceeding max_user_bans should fail verification"
        );

        // Test 3: Ban by unknown/pruned member without membership proof — invalid
        let pruned_key = random_sk();
        let pruned_id = pruned_key.member_id();
        let pruned_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::now(),
                banned_user: member2_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            pruned_id,
            &pruned_key,
        );

        let pruned_bans = BansV1(vec![pruned_ban]);
        assert!(
            pruned_bans.verify(&state, &params).is_err(),
            "A ban whose banner key is gone cannot be verified"
        );

        // Test 3b: Orphaned ban (banner was banned) — invalid
        let orphaned_key = random_sk();
        let orphaned_id = orphaned_key.member_id();
        let orphaned_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::now(),
                banned_user: member2_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            orphaned_id,
            &orphaned_key,
        );
        let ban_of_orphaned = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::now(),
                banned_user: orphaned_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner_key,
        );
        let orphaned_bans = BansV1(vec![orphaned_ban, ban_of_orphaned]);
        assert!(
            orphaned_bans.verify(&state, &params).is_err(),
            "Orphaned ban (banner was banned) should fail verification"
        );

        // Test 4: Valid ban by non-owner member
        let ban_by_member = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::now(),
                banned_user: member2_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            member1_id,
            &member1_key,
        );

        let member_bans = BansV1(vec![ban_by_member]);
        assert!(
            member_bans.verify(&state, &params).is_ok(),
            "Valid ban by non-owner member should pass verification"
        );
    }

    #[test]
    fn test_bans_summarize() {
        let (state, params, _) = create_test_state_and_parameters();

        let key = random_sk();
        let id = key.member_id();
        let now = SystemTime::now();

        let ban1 = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: id,
                banned_at: now,
                banned_user: id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            id,
            &key,
        );

        let ban2 = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: id,
                banned_at: now + Duration::from_secs(1),
                banned_user: id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            id,
            &key,
        );

        let bans = BansV1(vec![ban1.clone(), ban2.clone()]);
        let summary = bans.summarize(&state, &params);

        assert_eq!(summary.ids.len(), 2);
        assert!(summary.ids.contains(&ban1.id()));
        assert!(summary.ids.contains(&ban2.id()));
    }

    #[test]
    fn test_bans_delta() {
        let (state, params, _) = create_test_state_and_parameters();

        let key = random_sk();
        let id = key.member_id();
        let now = SystemTime::now();

        let ban1 = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: id,
                banned_at: now,
                banned_user: id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            id,
            &key,
        );

        let ban2 = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: id,
                banned_at: now + Duration::from_secs(1),
                banned_user: id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            id,
            &key,
        );

        let bans = BansV1(vec![ban1.clone(), ban2.clone()]);

        // Test 1: Empty old summary
        let empty_summary = BansSummaryV1::default();
        let delta = bans.delta(&state, &params, &empty_summary);
        assert_eq!(delta, Some(vec![ban1.clone(), ban2.clone()]));

        // Test 2: Partial old summary
        let partial_summary = BansSummaryV1 {
            ids: vec![ban1.id()].into_iter().collect(),
            retention_floor: None,
        };
        let delta = bans.delta(&state, &params, &partial_summary);
        assert_eq!(delta, Some(vec![ban2.clone()]));

        // Test 3: Full old summary
        let full_summary = BansSummaryV1 {
            ids: vec![ban1.id(), ban2.id()].into_iter().collect(),
            retention_floor: None,
        };
        let delta = bans.delta(&state, &params, &full_summary);
        assert_eq!(delta, None);
    }

    #[test]
    fn ban_summary_is_order_independent() {
        let (state, params, _) = create_test_state_and_parameters();
        let key = random_sk();
        let id = key.member_id();

        let make = |secs: u64| {
            AuthorizedUserBan::new(
                UserBan {
                    owner_member_id: id,
                    banned_at: SystemTime::UNIX_EPOCH + Duration::from_secs(secs),
                    banned_user: id,
                    expires_at: None,
                    target_member: None,
                    invite_chain: Vec::new(),
                    banned_ghostkey_fingerprint: None,
                    banned_viso_pk: None,
                },
                id,
                &key,
            )
        };
        let (first, second) = (make(1), make(2));

        let serialize = |bans: &BansV1| {
            let mut out = Vec::new();
            ciborium::ser::into_writer(&bans.summarize(&state, &params), &mut out).unwrap();
            out
        };

        // Two peers that received the same bans in different orders must send
        // identical summary bytes, otherwise anti-entropy heals forever.
        assert_eq!(
            serialize(&BansV1(vec![first.clone(), second.clone()])),
            serialize(&BansV1(vec![second, first]))
        );
    }

    #[test]
    fn owner_bans_survive_the_cap() {
        let (mut state, params, owner_key) = create_test_state_and_parameters();
        let owner_id = params.owner_id();
        state.configuration.configuration.max_user_bans = 1;

        let member_key = random_sk();
        let member_id = member_key.member_id();
        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);

        let older_member_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: at(1),
                banned_user: MemberId::from_bytes([11u8; 32]),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            member_id,
            &member_key,
        );
        let newer_owner_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: at(2),
                banned_user: MemberId::from_bytes([12u8; 32]),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner_key,
        );

        for order in [
            vec![older_member_ban.clone(), newer_owner_ban.clone()],
            vec![newer_owner_ban.clone(), older_member_ban.clone()],
        ] {
            let mut bans = BansV1(order);
            bans.enforce_cap(&state, &params);
            assert_eq!(bans.0.len(), 1, "cap must be enforced");
            assert_eq!(
                bans.0[0].banned_by, owner_id,
                "the cap must not age out an owner ban in favour of a member's"
            );
        }
    }

    #[test]
    fn test_bans_apply_delta() {
        let (mut state, params, owner_key) = create_test_state_and_parameters();
        let owner_id = owner_key.member_id();
        let member_key = random_sk();
        let member_id = member_key.member_id();

        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_key.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_key,
        ));

        // Update the configuration to allow bans
        state.configuration.configuration.max_user_bans = 5;

        let mut bans = BansV1::default();
        let now = SystemTime::now();

        let new_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: now,
                banned_user: member_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner_key,
        );

        // Test 1: Apply valid delta
        let delta = vec![new_ban.clone()];
        assert!(
            bans.apply_delta(&state, &params, &Some(delta.clone()))
                .is_ok(),
            "Valid delta should be applied successfully: {:?}",
            bans.apply_delta(&state, &params, &Some(delta)).err()
        );
        assert_eq!(
            bans.0.len(),
            1,
            "Bans should contain one ban after applying delta"
        );
        assert_eq!(bans.0[0], new_ban, "Applied ban should match the new ban");

        // Test 2: Apply delta exceeding max_user_bans - should succeed by removing oldest bans
        let mut many_bans = Vec::new();
        for i in 0..5 {
            many_bans.push(AuthorizedUserBan::new(
                UserBan {
                    owner_member_id: owner_id,
                    // Give each ban a different timestamp so we can verify oldest are removed
                    banned_at: now + Duration::from_secs(i as u64 + 10),
                    banned_user: member_id,
                    expires_at: None,
                    target_member: None,
                    invite_chain: Vec::new(),
                    banned_ghostkey_fingerprint: None,
                    banned_viso_pk: None,
                },
                owner_id,
                &owner_key,
            ));
        }
        let delta_exceeding_max = Some(many_bans.clone());
        assert!(
            bans.apply_delta(&state, &params, &delta_exceeding_max)
                .is_ok(),
            "Delta exceeding max_user_bans should succeed by removing oldest: {:?}",
            bans.apply_delta(&state, &params, &delta_exceeding_max)
                .err()
        );
        assert_eq!(
            bans.0.len(),
            5,
            "Bans should be at max_user_bans limit after removing oldest"
        );
        // The original new_ban (the oldest) should have been removed
        assert!(
            !bans.0.contains(&new_ban),
            "Oldest ban should have been removed"
        );

        // Test 3: Applying a duplicate ban is idempotent
        let existing_ban = many_bans.last().unwrap().clone();
        let duplicate_delta = Some(vec![existing_ban]);
        assert!(
            bans.apply_delta(&state, &params, &duplicate_delta).is_ok(),
            "Applying duplicate ban should be idempotent: {:?}",
            bans.apply_delta(&state, &params, &duplicate_delta).err()
        );
        assert_eq!(
            bans.0.len(),
            5,
            "State should not change after applying duplicate ban"
        );

        // Test 4: Adding more bans should evict oldest ones but keep max_user_bans
        let mut additional_bans = Vec::new();
        for i in 0..2 {
            additional_bans.push(AuthorizedUserBan::new(
                UserBan {
                    owner_member_id: owner_id,
                    banned_at: now + Duration::from_secs(i as u64 + 100),
                    banned_user: member_id,
                    expires_at: None,
                    target_member: None,
                    invite_chain: Vec::new(),
                    banned_ghostkey_fingerprint: None,
                    banned_viso_pk: None,
                },
                owner_id,
                &owner_key,
            ));
        }
        assert!(
            bans.apply_delta(&state, &params, &Some(additional_bans))
                .is_ok(),
            "Applying more bans should succeed by evicting oldest: {:?}",
            bans.apply_delta(&state, &params, &Some(Vec::new())).err()
        );
        assert_eq!(
            bans.0.len(),
            5,
            "State should still have max number of bans after evicting oldest"
        );
    }

    #[test]
    fn test_authorized_user_ban() {
        let owner_key = random_sk();
        let owner_id = owner_key.member_id();
        let member_key = random_sk();
        let member_id = member_key.member_id();
        let now = SystemTime::now();

        let ban = UserBan {
            owner_member_id: owner_id,
            banned_at: now,
            banned_user: member_id,
            expires_at: None,
            target_member: None,
            invite_chain: Vec::new(),
            banned_ghostkey_fingerprint: None,
            banned_viso_pk: None,
        };

        let authorized_ban = AuthorizedUserBan::new(ban.clone(), owner_id, &owner_key);

        // Test 1: Verify signature
        assert!(authorized_ban
            .verify_signature(&owner_key.verifying_key())
            .is_ok());

        // Test 2: Verify signature with wrong key
        let wrong_key = random_sk();
        assert!(authorized_ban
            .verify_signature(&wrong_key.verifying_key())
            .is_err());

        // Test 3: Check ban ID determinism (payload-derived)
        let id1 = authorized_ban.id();
        let id2 = authorized_ban.id();
        assert_eq!(id1, id2);

        // Test 4: Different bans should have different IDs
        let another_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: now + Duration::from_secs(1),
                banned_user: member_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner_key,
        );
        assert_ne!(authorized_ban.id(), another_ban.id());
    }
}

#[cfg(test)]
mod revocation_tests {
    use super::*;
    use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use crate::board_state::member::{AuthorizedMember, Member, MembersV1};
    use crate::board_state::member_info::MemberInfoV1;
    use crate::board_state::secret::BoardSecretsV1;
    use crate::board_state::OwnerKeysV1;
    use rand::RngCore;
    use std::time::Duration;

    fn random_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    #[test]
    fn owner_lifts_a_ban_and_the_tombstone_stays() {
        let owner_sk = random_sk();
        let owner_id = owner_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();
        let member_id = member_sk.member_id();
        let member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk,
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::now(),
                banned_user: member_id,
                expires_at: Some(SystemTime::now() + Duration::from_secs(3600)),
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id,
            &owner_sk,
        );
        let ban_id = ban.id();
        let revocation = AuthorizedBanRevocation::new(
            BanRevocationV1 {
                ban_id: ban_id.clone(),
                banned_user: member_id,
                revoked_at: SystemTime::now(),
            },
            &owner_sk,
        );
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk),
            bans: BansV1(vec![ban]),
            ban_revocations: BanRevocationsV1 {
                revocations: vec![revocation.clone()],
            },
            members: MembersV1 {
                members: vec![member],
            },
            member_info: MemberInfoV1::default(),
            secrets: BoardSecretsV1::default(),
            ..Default::default()
        };

        state
            .ban_revocations
            .verify(&state, &params)
            .expect("the owner can lift a ban");
        state.post_apply_cleanup(&params).unwrap();
        assert!(state.bans.0.is_empty(), "the revoked ban is gone");
        assert!(state.ban_revocations.revoked(&ban_id));
    }

    #[test]
    fn members_cannot_lift_bans() {
        let owner_sk = random_sk();
        let owner_id = owner_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();
        let member_id = member_sk.member_id();
        let member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk,
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let revocation = AuthorizedBanRevocation::new(
            BanRevocationV1 {
                ban_id: BanId::from_bytes([7u8; 32]),
                banned_user: member_id,
                revoked_at: SystemTime::now(),
            },
            &member_sk,
        );
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk),
            ban_revocations: BanRevocationsV1 {
                revocations: vec![revocation],
            },
            members: MembersV1 {
                members: vec![member],
            },
            ..Default::default()
        };
        assert!(state.ban_revocations.verify(&state, &params).is_err());
    }

    /// A ban signed by an admin with a proof applies and survives the cleanup
    /// that runs in the same update.
    #[test]
    fn an_admin_ban_applies_and_stays() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};
        use crate::board_state::roles::{
            admin_authority_proof, AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
            RolesDelta,
        };
        use crate::board_state::ChatBoardStateV1Delta;
        use std::time::SystemTime;

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let owner_id = owner_sk.member_id();
        let admin_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let admin_id = admin_sk.member_id();
        let target_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let target_id = target_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    max_user_bans: 10,
                    updated_at: std::time::SystemTime::UNIX_EPOCH,
                    ..Default::default()
                },
                &owner_sk,
            ),
            ..Default::default()
        };
        for sk in [&admin_sk, &target_sk] {
            state.members.members.push(AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner_sk,
            ));
        }
        state.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_sk,
        ));
        let proof = admin_authority_proof(&state, &admin_id).expect("admin proof");
        // The target's signed record keeps the ban valid after the ban prunes
        // the member in the same update.
        let target_record = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: target_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::now(),
                banned_user: target_id,
                expires_at: None,
                target_member: Some(target_record),
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            admin_id,
            &admin_sk,
        )
        .with_optional_authority(Some(proof.clone()));

        // The ban also revokes the target's role, signed by the same admin.
        let role_id = [7u8; 16];
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "moderator".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: true,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner_sk,
        ));
        state
            .roles
            .assignments
            .push(AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id,
                    member_id: target_id,
                    generation: 1,
                    revoked: false,
                    signed_at: std::time::SystemTime::UNIX_EPOCH,
                },
                &owner_sk,
            ));
        let revocation = AuthorizedRoleAssignment::signed_by(
            RoleAssignment {
                role_id,
                member_id: target_id,
                generation: 2,
                revoked: true,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            admin_id,
            &admin_sk,
        )
        .with_optional_authority(Some(proof));

        let parent = state.clone();
        state
            .apply_delta(
                &parent,
                &params,
                &Some(ChatBoardStateV1Delta {
                    bans: Some(vec![ban]),
                    roles: Some(RolesDelta {
                        roles: Vec::new(),
                        assignments: vec![revocation],
                    }),
                    ..Default::default()
                }),
            )
            .expect("the admin ban applies");
        assert_eq!(state.bans.0.len(), 1, "the ban stays after cleanup");
        assert!(state
            .roles
            .assignments
            .iter()
            .any(|entry| entry.assignment.member_id == target_id && entry.assignment.revoked));
    }

    /// A ban signed by an admin with a proof stops verifying when the owner
    /// revokes that admin, so cleanup drops it instead of wedging the state.
    #[test]
    fn cleanup_drops_a_ban_signed_by_a_revoked_admin() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin, AuthorizedAdminRevocation};
        use crate::board_state::roles::admin_authority_proof;
        use std::time::SystemTime;

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let owner_id = owner_sk.member_id();
        let admin_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let admin_id = admin_sk.member_id();
        let target_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let target_id = target_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk),
            ..Default::default()
        };
        for sk in [&admin_sk, &target_sk] {
            state.members.members.push(AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner_sk,
            ));
        }
        state.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_sk,
        ));
        let proof = admin_authority_proof(&state, &admin_id).expect("admin proof");
        state.bans.0.push(
            AuthorizedUserBan::new(
                UserBan {
                    owner_member_id: owner_id,
                    banned_at: SystemTime::now(),
                    banned_user: target_id,
                    expires_at: None,
                    target_member: None,
                    invite_chain: Vec::new(),
                    banned_ghostkey_fingerprint: None,
                    banned_viso_pk: None,
                },
                admin_id,
                &admin_sk,
            )
            .with_optional_authority(Some(proof)),
        );
        state
            .verify(&state.clone(), &params)
            .expect("an admin ban with a proof verifies");

        state.admin.admins.clear();
        state
            .admin
            .revoked
            .push(AuthorizedAdminRevocation::new(admin_id, 2, &owner_sk));
        let mut bans = std::mem::take(&mut state.bans);
        bans.cleanup(&state, &params);
        state.bans = bans;

        assert!(state.bans.0.is_empty(), "the revoked admin's ban is gone");
        state
            .verify(&state.clone(), &params)
            .expect("the state verifies after cleanup");
    }

    #[test]
    fn bans_total_merge_across_rate_limit_and_retention_horizon() {
        use crate::board_state::rate_limit::system_time_from_ms;

        let owner_sk = ForaSigningKey::from_bytes(&[21u8; 32]);
        let owner_id = owner_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let cfg = Configuration {
            owner_member_id: owner_id,
            max_user_bans: 4,
            ..Configuration::default()
        };
        let mut base = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(cfg, &owner_sk),
            ..Default::default()
        };

        // Add enough members to ban concurrently.
        let mut targets = Vec::new();
        for i in 1..=10 {
            let mut seed = [0u8; 32];
            seed[0] = (i + 50) as u8;
            let sk = ForaSigningKey::from_bytes(&seed);
            let id = sk.member_id();
            base.members.members.push(AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner_sk,
            ));
            targets.push(id);
        }

        // Two valid ban states each with 4 bans (at cap), distinct targets -> total merge!
        let make_ban = |target: MemberId, ts_ms: i64| {
            AuthorizedUserBan::new(
                UserBan {
                    owner_member_id: owner_id,
                    banned_at: system_time_from_ms(ts_ms),
                    banned_user: target,
                    expires_at: None,
                    target_member: None,
                    invite_chain: Vec::new(),
                    banned_ghostkey_fingerprint: None,
                    banned_viso_pk: None,
                },
                owner_id,
                &owner_sk,
            )
        };

        let mut peer_a = base.clone();
        peer_a
            .bans
            .apply_delta(
                &base,
                &params,
                &Some(vec![
                    make_ban(targets[0], 10_000),
                    make_ban(targets[1], 10_100),
                    make_ban(targets[2], 10_200),
                    make_ban(targets[3], 10_300),
                ]),
            )
            .unwrap();
        let mut peer_b = base.clone();
        peer_b
            .bans
            .apply_delta(
                &base,
                &params,
                &Some(vec![
                    make_ban(targets[4], 10_400),
                    make_ban(targets[5], 10_500),
                    make_ban(targets[6], 10_600),
                    make_ban(targets[7], 10_700),
                ]),
            )
            .unwrap();

        // Retention floor prevents stale peer_a from sending evicted older bans to peer_b.
        let sum_b = peer_b.bans.summarize(&peer_b, &params);
        assert!(sum_b.retention_floor.is_some());
        assert!(peer_a.bans.delta(&peer_a, &params, &sum_b).is_none());

        // Commutative union-then-choose merge.
        let mut ab = peer_a.bans.clone();
        let delta_b = Some(peer_b.bans.0.clone());
        ab.apply_delta(&base, &params, &delta_b).unwrap();
        let mut ba = peer_b.bans.clone();
        let delta_a = Some(peer_a.bans.0.clone());
        ba.apply_delta(&base, &params, &delta_a).unwrap();
        assert_eq!(ab.0.len(), 4);
        assert_eq!(ab, ba);
    }

    #[test]
    fn non_admin_cannot_inject_arbitrary_ghostkey_or_viso_bans() {
        use crate::board_state::identity_proof::{
            viso_connect_message, OpenJoinCredentialV1, VisoDelegationCertV1, VisoIdentityProofV1,
        };
        use data_encoding::HEXLOWER;
        use ed25519_dalek::Signer;

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let inviter_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let invitee_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let victim_viso_sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let invitee_viso_sk = ed25519_dalek::SigningKey::from_bytes(&[10u8; 32]);
        let owner_id = owner_sk.member_id();
        let inviter_id = inviter_sk.member_id();
        let invitee_id = invitee_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };

        let make_viso_cred = |viso_sk: &ed25519_dalek::SigningKey, member_id: &MemberId| {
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
        };

        let inviter_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: inviter_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let invitee_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: inviter_id,
                member_vk: invitee_sk.verifying_key(),
                join_proof: None,
                open_join: Some(make_viso_cred(&invitee_viso_sk, &invitee_id)),
            },
            &inviter_sk,
        );

        let mut base = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: owner_id,
                    ..Default::default()
                },
                &owner_sk,
            ),
            ..Default::default()
        };
        base.members.members.push(inviter_member.clone());
        base.members.members.push(invitee_member.clone());
        base.verify(&base, &params).unwrap();

        // Non-admin injects an arbitrary GhostKey fingerprint -> REJECTED.
        let forged_gk_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH + Duration::from_secs(10),
                banned_user: invitee_id,
                expires_at: None,
                target_member: Some(invitee_member.clone()),
                invite_chain: vec![inviter_member.clone()],
                banned_ghostkey_fingerprint: Some([0xAAu8; 8]),
                banned_viso_pk: None,
            },
            inviter_id,
            &inviter_sk,
        );
        let mut attempt = base.clone();
        assert!(attempt
            .bans
            .apply_delta(&base, &params, &Some(vec![forged_gk_ban]))
            .is_err());

        // Non-admin injects a victim's Viso public key -> REJECTED.
        let forged_viso_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH + Duration::from_secs(11),
                banned_user: invitee_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: Some(victim_viso_sk.verifying_key()),
            },
            inviter_id,
            &inviter_sk,
        );
        let mut attempt = base.clone();
        assert!(attempt
            .bans
            .apply_delta(&base, &params, &Some(vec![forged_viso_ban]))
            .is_err());

        // Non-admin bans invitee WITH invitee's actual verified Viso pubkey -> ALLOWED.
        let legit_viso_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH + Duration::from_secs(12),
                banned_user: invitee_id,
                expires_at: None,
                target_member: Some(invitee_member.clone()),
                invite_chain: vec![inviter_member.clone()],
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: Some(invitee_viso_sk.verifying_key()),
            },
            inviter_id,
            &inviter_sk,
        );
        let mut legit = base.clone();
        legit
            .apply_delta(
                &base,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    bans: Some(vec![legit_viso_ban]),
                    ..Default::default()
                }),
            )
            .expect("non-admin ban matching invitee's real Viso key succeeds");
        assert_eq!(legit.bans.0.len(), 1);
        legit.verify(&legit, &params).unwrap();

        // Owner CAN ban with arbitrary GhostKey/Viso pubkey unconditionally.
        let owner_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: SystemTime::UNIX_EPOCH + Duration::from_secs(13),
                banned_user: invitee_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: Some([0xBBu8; 8]),
                banned_viso_pk: Some(victim_viso_sk.verifying_key()),
            },
            owner_id,
            &owner_sk,
        );
        let mut by_owner = base.clone();
        by_owner
            .bans
            .apply_delta(&base, &params, &Some(vec![owner_ban]))
            .expect("owner can ban arbitrary GhostKey/Viso credentials");
        assert_eq!(by_owner.bans.0.len(), 1);
    }

    #[test]
    fn slim_root_retains_admin_issued_bans_and_blocks_deactivated_banners() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};
        use crate::board_state::configuration::Configuration;
        use crate::board_state::ownership::{AuthorizedKeyDeactivation, KeyDeactivationV1};

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let admin_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let target_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let owner_id = owner_sk.member_id();
        let admin_id = admin_sk.member_id();
        let target_id = target_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };

        // Slim-root state: `members.members` is EMPTY, admin is registered in `admin.admins`.
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration {
                    owner_member_id: owner_id,
                    ..Default::default()
                },
                &owner_sk,
            ),
            ..Default::default()
        };
        state.admin.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_sk,
        ));
        assert!(state.members.members.is_empty());

        let t_ban = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let admin_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: t_ban,
                banned_user: target_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            admin_id,
            &admin_sk,
        );
        let base = state.clone();
        state
            .apply_delta(
                &base,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    bans: Some(vec![admin_ban.clone()]),
                    ..Default::default()
                }),
            )
            .expect("admin ban on slim-root must succeed");
        assert_eq!(
            state.bans.0.len(),
            1,
            "slim-root post_apply_cleanup must retain admin-issued bans"
        );
        state.verify(&state, &params).unwrap();

        // A ban dated at/after the admin's deactivation is rejected.
        let t_deact = SystemTime::UNIX_EPOCH + Duration::from_secs(200);
        let deact = AuthorizedKeyDeactivation::new(
            KeyDeactivationV1 {
                member: admin_id,
                key: admin_sk.verifying_key(),
                generation: 1,
                deactivated_at: t_deact,
            },
            &admin_sk,
        );
        state.ownership.deactivations.push(deact);
        let post_deact_ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id,
                banned_at: t_deact + Duration::from_secs(10),
                banned_user: ForaSigningKey::from_bytes(&[4u8; 32]).member_id(),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            admin_id,
            &admin_sk,
        );
        let mut attempt = state.clone();
        assert!(attempt
            .bans
            .apply_delta(&state, &params, &Some(vec![post_deact_ban]))
            .is_err());

        // Ban revocation signed by deactivated owner is also rejected.
        let owner_deact = AuthorizedKeyDeactivation::new(
            KeyDeactivationV1 {
                member: owner_id,
                key: owner_sk.verifying_key(),
                generation: 1,
                deactivated_at: t_deact,
            },
            &owner_sk,
        );
        state.ownership.deactivations.push(owner_deact);
        let post_deact_rev = AuthorizedBanRevocation::new(
            BanRevocationV1 {
                ban_id: admin_ban.id(),
                banned_user: target_id,
                revoked_at: t_deact + Duration::from_secs(5),
            },
            &owner_sk,
        );
        assert!(state
            .ban_revocations
            .apply_delta(&state.clone(), &params, &Some(vec![post_deact_rev]))
            .is_err());
    }
}
