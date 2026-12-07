use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::ownership::OwnershipV1;
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    sig_tie_hash, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::time::SystemTime;

type AdminRank = (u32, u64, bool, Reverse<[u8; 32]>);

fn epoch_u32(epoch: usize) -> u32 {
    u32::try_from(epoch).unwrap_or(u32::MAX)
}

fn record_rank(owner_epoch: u32, generation: u64, revoked: bool, sig_tie: [u8; 32]) -> AdminRank {
    (owner_epoch, generation, revoked, Reverse(sig_tie))
}

/// Admin records plus the owner's revocations.
///
/// Every record carries a generation chosen by the owner. For a member the
/// highest generation decides: an admin record grants the rights, a revocation
/// removes them, and on a tie the revocation wins. Merging is therefore order
/// independent, and the owner can still re-add someone after revoking them by
/// issuing a higher generation.
#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug, Default)]
pub struct AdminsV1 {
    pub admins: Vec<AuthorizedAdmin>,
    #[serde(default)]
    pub revoked: Vec<AuthorizedAdminRevocation>,
}

impl ComposableState for AdminsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = AdminsSummary;
    type Delta = AdminsDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let owner_id = parameters.owner_id();

        let required = parent_state.required_sig_algs()?;
        if !self.admins.is_empty() {
            if self.admins.len() > parent_state.configuration.configuration.max_admins {
                return Err(format!(
                    "Too many admins: {} > {}",
                    self.admins.len(),
                    parent_state.configuration.configuration.max_admins
                ));
            }

            for admin in &self.admins {
                if admin.admin.generation == u64::MAX {
                    return Err("Admin generation cannot be u64::MAX".to_string());
                }
                if let Some(appointed_at) = admin.admin.appointed_at {
                    if appointed_at != SystemTime::UNIX_EPOCH
                        && admin.admin.signed_at != SystemTime::UNIX_EPOCH
                        && appointed_at > admin.admin.signed_at
                    {
                        return Err("Admin appointed_at cannot be after signed_at".to_string());
                    }
                }
                if admin.admin.id() == owner_id && parent_state.ownership.transfers.is_empty() {
                    return Err("Owner should not be included in the admins list".to_string());
                }

                let owner_key = parent_state.ownership.owner_key_at(
                    parent_state,
                    parameters,
                    admin.admin.signed_at,
                )?;
                admin.verify_signature_with_algs(&owner_key, &required)?;
            }
        }

        for revocation in &self.revoked {
            if revocation.revocation.generation == u64::MAX {
                return Err("Admin revocation generation cannot be u64::MAX".to_string());
            }
            if let Some(appointed_at) = revocation.revocation.appointed_at {
                if appointed_at != SystemTime::UNIX_EPOCH
                    && revocation.revocation.signed_at != SystemTime::UNIX_EPOCH
                    && appointed_at > revocation.revocation.signed_at
                {
                    return Err(
                        "Admin revocation appointed_at cannot be after signed_at".to_string()
                    );
                }
            }
            let owner_key = parent_state.ownership.owner_key_at(
                parent_state,
                parameters,
                revocation.revocation.signed_at,
            )?;
            revocation.verify_signature_with_algs(&owner_key, &required)?;
        }

        // One record per member: the winner is decided by generation when the
        // lists are merged, so a normalized state has no member in both.
        for admin in &self.admins {
            if self.revoked.iter().any(|r| r.id() == admin.admin.id()) {
                return Err("A member cannot be both admin and revoked".to_string());
            }
        }

        let mut seen = std::collections::HashSet::new();
        if !self.admins.iter().all(|a| seen.insert(a.admin.id())) {
            return Err("Duplicate admin records".to_string());
        }
        seen.clear();
        if !self.revoked.iter().all(|r| seen.insert(r.id())) {
            return Err("Duplicate revocation records".to_string());
        }

        Ok(())
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        let mut records = BTreeMap::new();
        for admin in &self.admins {
            records.insert(
                admin.admin.id(),
                AdminRecordState {
                    generation: admin.admin.generation,
                    revoked: false,
                    owner_epoch: epoch_u32(parent_state.ownership.epoch_at(admin.admin.signed_at)),
                    sig_tie_hash: sig_tie_hash(&admin.signature),
                },
            );
        }
        for revocation in &self.revoked {
            records.insert(
                revocation.id(),
                AdminRecordState {
                    generation: revocation.revocation.generation,
                    revoked: true,
                    owner_epoch: epoch_u32(
                        parent_state
                            .ownership
                            .epoch_at(revocation.revocation.signed_at),
                    ),
                    sig_tie_hash: sig_tie_hash(&revocation.signature),
                },
            );
        }
        let max_admins = parent_state.configuration.configuration.max_admins;
        let admin_retention_floor = if max_admins > 0 && self.admins.len() >= max_admins {
            self.admins.iter().map(|a| a.admin.id()).max()
        } else {
            None
        };
        AdminsSummary {
            records,
            admin_retention_floor,
        }
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let should_send = |member: &MemberId, rank: AdminRank| match old_state_summary
            .records
            .get(member)
        {
            Some(peer) => {
                let peer_rank =
                    record_rank(peer.owner_epoch, peer.generation, peer.revoked, peer.sig_tie_hash);
                rank > peer_rank
            }
            None => true,
        };

        let revoked = self
            .revoked
            .iter()
            .filter(|r| {
                let rank = record_rank(
                    epoch_u32(parent_state.ownership.epoch_at(r.revocation.signed_at)),
                    r.revocation.generation,
                    true,
                    sig_tie_hash(&r.signature),
                );
                should_send(&r.id(), rank)
            })
            .cloned()
            .collect::<Vec<_>>();

        let added = self
            .admins
            .iter()
            .filter(|a| {
                let id = a.admin.id();
                if revoked.is_empty()
                    && !old_state_summary.records.contains_key(&id)
                    && old_state_summary
                        .admin_retention_floor
                        .is_some_and(|floor| id > floor)
                {
                    return false;
                }
                let rank = record_rank(
                    epoch_u32(parent_state.ownership.epoch_at(a.admin.signed_at)),
                    a.admin.generation,
                    false,
                    sig_tie_hash(&a.signature),
                );
                should_send(&id, rank)
            })
            .cloned()
            .collect::<Vec<_>>();

        if added.is_empty() && revoked.is_empty() {
            None
        } else {
            Some(AdminsDelta { added, revoked })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let max_admins = parent_state.configuration.configuration.max_admins;

        if let Some(delta) = delta {
            let required = parent_state.required_sig_algs()?;
            let current_epoch = parent_state.ownership.transfers.len();
            let referenced_by_transfer = |id: &MemberId| -> bool {
                parent_state.ownership.transfers.iter().any(|t| {
                    t.transfer.from == *id
                        || t.transfer.to == *id
                        || t.succession_approvals.iter().any(|v| v.vote.voter == *id)
                })
            };
            for admin in &delta.added {
                if admin.admin.generation == u64::MAX {
                    return Err("Admin generation cannot be u64::MAX".to_string());
                }
                if let Some(appointed_at) = admin.admin.appointed_at {
                    if appointed_at != SystemTime::UNIX_EPOCH
                        && admin.admin.signed_at != SystemTime::UNIX_EPOCH
                        && appointed_at > admin.admin.signed_at
                    {
                        return Err("Admin appointed_at cannot be after signed_at".to_string());
                    }
                }
                let admin_epoch = parent_state.ownership.epoch_at(admin.admin.signed_at);
                if admin_epoch < current_epoch && !referenced_by_transfer(&admin.admin.id()) {
                    return Err(
                        "A former owner cannot appoint new admins after ownership transfer"
                            .to_string(),
                    );
                }
                let owner_id_at = parent_state
                    .ownership
                    .owner_at(parameters, admin.admin.signed_at);
                if parent_state
                    .ownership
                    .is_deactivated_at(&owner_id_at, admin.admin.signed_at)
                {
                    return Err("Deactivated owner key cannot appoint admins".to_string());
                }
                let owner_key = parent_state.ownership.owner_key_at(
                    parent_state,
                    parameters,
                    admin.admin.signed_at,
                )?;
                admin.verify_signature_with_algs(&owner_key, &required)?;
            }
            for revocation in &delta.revoked {
                if revocation.revocation.generation == u64::MAX {
                    return Err("Admin revocation generation cannot be u64::MAX".to_string());
                }
                if let Some(appointed_at) = revocation.revocation.appointed_at {
                    if appointed_at != SystemTime::UNIX_EPOCH
                        && revocation.revocation.signed_at != SystemTime::UNIX_EPOCH
                        && appointed_at > revocation.revocation.signed_at
                    {
                        return Err(
                            "Admin revocation appointed_at cannot be after signed_at".to_string()
                        );
                    }
                }
                let owner_key = parent_state.ownership.owner_key_at(
                    parent_state,
                    parameters,
                    revocation.revocation.signed_at,
                )?;
                revocation.verify_signature_with_algs(&owner_key, &required)?;
            }

            for admin in &delta.added {
                let incoming_rank = record_rank(
                    epoch_u32(parent_state.ownership.epoch_at(admin.admin.signed_at)),
                    admin.admin.generation,
                    false,
                    sig_tie_hash(&admin.signature),
                );
                if self
                    .record_rank_for(&admin.admin.id(), &parent_state.ownership)
                    .is_some_and(|local_rank| incoming_rank <= local_rank)
                {
                    continue;
                }
                self.remove_records_for(&admin.admin.id());
                self.admins.push(admin.clone());
            }

            for revocation in &delta.revoked {
                let incoming_rank = record_rank(
                    epoch_u32(
                        parent_state
                            .ownership
                            .epoch_at(revocation.revocation.signed_at),
                    ),
                    revocation.revocation.generation,
                    true,
                    sig_tie_hash(&revocation.signature),
                );
                if self
                    .record_rank_for(&revocation.id(), &parent_state.ownership)
                    .is_some_and(|local_rank| incoming_rank <= local_rank)
                {
                    continue;
                }
                self.remove_records_for(&revocation.id());
                self.revoked.push(revocation.clone());
            }

            // Deterministic ordering and cap for CRDT convergence: prioritize
            // newer-epoch admins before truncating so historical epoch-0 grants
            // can never evict current-epoch admins.
            if self.admins.len() > max_admins {
                self.admins.compact_sort_by_key(|a| {
                    (
                        std::cmp::Reverse(parent_state.ownership.epoch_at(a.admin.signed_at)),
                        a.admin.id(),
                    )
                });
                self.admins.truncate(max_admins);
            }
            self.admins.compact_sort_by_key(|a| a.admin.id());
            self.revoked.compact_sort_by_key(|r| r.id());
        }

        Ok(())
    }
}

impl AdminsV1 {
    /// Note: doesn't include the owner.
    pub fn admins_by_member_id(&self) -> HashMap<MemberId, &AuthorizedAdmin> {
        self.admins.iter().map(|m| (m.admin.id(), m)).collect()
    }

    /// The winning record for a member: (generation, is_revocation).
    pub fn record_for(&self, member_id: &MemberId) -> Option<(u64, bool)> {
        if let Some(admin) = self.admins.iter().find(|a| a.admin.id() == *member_id) {
            return Some((admin.admin.generation, false));
        }
        self.revoked
            .iter()
            .find(|r| r.id() == *member_id)
            .map(|r| (r.revocation.generation, true))
    }

    /// The winning record for a member with its signed timestamp:
    /// (generation, signed_at, is_revocation).
    pub fn record_with_time_for(&self, member_id: &MemberId) -> Option<(u64, SystemTime, bool)> {
        if let Some(admin) = self.admins.iter().find(|a| a.admin.id() == *member_id) {
            return Some((admin.admin.generation, admin.admin.signed_at, false));
        }
        self.revoked
            .iter()
            .find(|r| r.id() == *member_id)
            .map(|r| (r.revocation.generation, r.revocation.signed_at, true))
    }

    fn record_rank_for(&self, member_id: &MemberId, ownership: &OwnershipV1) -> Option<AdminRank> {
        if let Some(admin) = self.admins.iter().find(|a| a.admin.id() == *member_id) {
            return Some(record_rank(
                epoch_u32(ownership.epoch_at(admin.admin.signed_at)),
                admin.admin.generation,
                false,
                sig_tie_hash(&admin.signature),
            ));
        }
        self.revoked
            .iter()
            .find(|r| r.id() == *member_id)
            .map(|r| {
                record_rank(
                    epoch_u32(ownership.epoch_at(r.revocation.signed_at)),
                    r.revocation.generation,
                    true,
                    sig_tie_hash(&r.signature),
                )
            })
    }

    pub fn is_revoked(&self, member_id: &MemberId) -> bool {
        self.revoked.iter().any(|r| r.id() == *member_id)
    }

    /// True when `member_id` is currently an active admin explicitly granted
    /// permission by the owner to update the board's news banner.
    pub fn can_edit_news(&self, member_id: &MemberId) -> bool {
        self.admins
            .iter()
            .any(|a| a.admin.id() == *member_id && a.admin.can_edit_news)
    }

    /// Generation the owner should use for the next change to this member.
    pub fn next_generation(&self, member_id: &MemberId) -> u64 {
        self.record_for(member_id)
            .map(|(generation, _)| generation.checked_add(1).unwrap_or(u64::MAX - 1))
            .unwrap_or(1)
    }

    fn remove_records_for(&mut self, member_id: &MemberId) {
        self.admins.retain(|a| a.admin.id() != *member_id);
        self.revoked.retain(|r| r.id() != *member_id);
    }

    /// Keep only the winning record per member. Used by the state cleanup so
    /// merged states stay normalized.
    pub fn resolve_conflicts(&mut self) {
        self.resolve_conflicts_with_ownership(&OwnershipV1::default());
    }

    /// Keep only the winning record per member using epoch-aware ranking and
    /// deterministic signature tie-breaking. Used by state cleanup so merged
    /// states stay normalized.
    pub fn resolve_conflicts_with_ownership(&mut self, ownership: &OwnershipV1) {
        enum Winner {
            Admin(AuthorizedAdmin),
            Revoked(AuthorizedAdminRevocation),
        }

        let mut winners: BTreeMap<MemberId, (AdminRank, Winner)> = BTreeMap::new();

        for admin in self.admins.drain(..) {
            let member_id = admin.admin.id();
            let rank = record_rank(
                epoch_u32(ownership.epoch_at(admin.admin.signed_at)),
                admin.admin.generation,
                false,
                sig_tie_hash(&admin.signature),
            );
            if winners
                .get(&member_id)
                .map(|(existing, _)| rank > *existing)
                .unwrap_or(true)
            {
                winners.insert(member_id, (rank, Winner::Admin(admin)));
            }
        }

        for revocation in self.revoked.drain(..) {
            let member_id = revocation.id();
            let rank = record_rank(
                epoch_u32(ownership.epoch_at(revocation.revocation.signed_at)),
                revocation.revocation.generation,
                true,
                sig_tie_hash(&revocation.signature),
            );
            if winners
                .get(&member_id)
                .map(|(existing, _)| rank > *existing)
                .unwrap_or(true)
            {
                winners.insert(member_id, (rank, Winner::Revoked(revocation)));
            }
        }

        for (_, (_, winner)) in winners {
            match winner {
                Winner::Admin(admin) => self.admins.push(admin),
                Winner::Revoked(revocation) => self.revoked.push(revocation),
            }
        }
    }
}

/// Summary of the admin state: the winning record for every member.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct AdminsSummary {
    pub records: BTreeMap<MemberId, AdminRecordState>,
    /// Highest retained active admin `MemberId` when the peer is at
    /// `max_admins`, preventing peers from repeatedly sending evicted entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_retention_floor: Option<MemberId>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct AdminRecordState {
    pub generation: u64,
    pub revoked: bool,
    #[serde(default)]
    pub owner_epoch: u32,
    #[serde(default)]
    pub sig_tie_hash: [u8; 32],
}

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug)]
pub struct AdminsDelta {
    added: Vec<AuthorizedAdmin>,
    #[serde(default)]
    revoked: Vec<AuthorizedAdminRevocation>,
}

impl AdminsDelta {
    pub fn new(added: Vec<AuthorizedAdmin>) -> Self {
        AdminsDelta {
            added,
            revoked: Vec::new(),
        }
    }

    /// A delta that only revokes an admin. Requires the owner's signature.
    pub fn revocation(revoked: Vec<AuthorizedAdminRevocation>) -> Self {
        AdminsDelta {
            added: Vec::new(),
            revoked,
        }
    }
}

// TODO: need to generalize to support multiple authorization mechanisms such as ghost keys

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug)]
pub struct AuthorizedAdmin {
    pub admin: Admin,
    pub signature: SignatureSet,
}

impl AuthorizedAdmin {
    pub fn new(admin: Admin, owner_sk: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&admin, owner_sk),
            admin,
        }
    }

    /// Create an AuthorizedAdmin with a pre-computed signature.
    pub fn with_signature(admin: Admin, signature: SignatureSet) -> Self {
        Self { admin, signature }
    }

    pub fn verify_signature(&self, owner_vk: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.admin, &self.signature, owner_vk)
            .map_err(|e| format!("Invalid signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        owner_vk: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.admin,
            &self.signature,
            owner_vk,
            required,
        )
        .map_err(|e| format!("Invalid signature: {}", e))
    }
}

impl Hash for AuthorizedAdmin {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.admin.hash(state);
    }
}

#[derive(Serialize, Deserialize, Eq, PartialEq, Hash, Clone)]
pub struct Admin {
    pub member_id: MemberId,
    /// Owner-chosen generation. Higher generations supersede lower ones.
    /// Omitted at zero so records signed before generations existed keep
    /// verifying byte for byte.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,
    /// When the owner signed the appointment. The epoch means "before any
    /// ownership transfer", so records written before this field existed keep
    /// the founding owner as their authority.
    #[serde(default = "epoch_system_time", skip_serializing_if = "is_epoch")]
    pub signed_at: SystemTime,
    /// Original appointment time, preserved across subsequent permission edits
    /// (e.g. toggling `can_edit_news`) so historical transfer and succession
    /// quorum checks keep recognizing the admin's original tenure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appointed_at: Option<SystemTime>,
    /// Whether the owner explicitly authorized this admin to edit the board's
    /// top news banner. Omitted when false so older records stay byte-identical.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_edit_news: bool,
}

pub(crate) fn is_epoch(value: &SystemTime) -> bool {
    *value == SystemTime::UNIX_EPOCH
}

pub(crate) fn epoch_system_time() -> SystemTime {
    SystemTime::UNIX_EPOCH
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl fmt::Debug for Admin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admin")
            .field("member_id", &format_args!("{}", self.member_id))
            .field("generation", &self.generation)
            .field("appointed_at", &self.appointed_at)
            .field("can_edit_news", &self.can_edit_news)
            .finish()
    }
}

impl Admin {
    pub fn id(&self) -> MemberId {
        self.member_id
    }

    /// Original appointment timestamp (falls back to `signed_at` when omitted).
    pub fn effective_appointed_at(&self) -> SystemTime {
        self.appointed_at.unwrap_or(self.signed_at)
    }
}

/// Revocation of a member's admin rights. Only the board owner can issue one.
#[derive(Serialize, Deserialize, Eq, PartialEq, Hash, Clone, Copy, Debug)]
pub struct AdminRevocation {
    pub member_id: MemberId,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub generation: u64,
    /// Signed time of the removal, used to tell records made while the
    /// member was still an admin from records made afterwards.
    #[serde(default = "epoch_system_time", skip_serializing_if = "is_epoch")]
    pub signed_at: SystemTime,
    /// When the revoked admin was originally appointed. Carried on the
    /// revocation so historical admin-quorum checks do not miscount an admin
    /// who was both appointed and revoked strictly after an earlier transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appointed_at: Option<SystemTime>,
}

impl AdminRevocation {
    pub fn id(&self) -> MemberId {
        self.member_id
    }
}

#[derive(Serialize, Deserialize, Eq, PartialEq, Clone, Debug)]
pub struct AuthorizedAdminRevocation {
    pub revocation: AdminRevocation,
    pub signature: SignatureSet,
}

impl AuthorizedAdminRevocation {
    pub fn new(member_id: MemberId, generation: u64, owner_sk: &ForaSigningKey) -> Self {
        Self::new_at(member_id, generation, SystemTime::now(), owner_sk)
    }

    /// Same as [`Self::new`] with an explicit signed time. Native tests use
    /// `new`; the wasm client passes `get_current_system_time()`, because
    /// `SystemTime::now()` is not available on that target.
    pub fn new_at(
        member_id: MemberId,
        generation: u64,
        signed_at: SystemTime,
        owner_sk: &ForaSigningKey,
    ) -> Self {
        Self::new_at_with_appointment(member_id, generation, signed_at, None, owner_sk)
    }

    /// Same as [`Self::new_at`], recording when the admin was appointed so
    /// historical succession-quorum checks remain accurate even after removal.
    pub fn new_at_with_appointment(
        member_id: MemberId,
        generation: u64,
        signed_at: SystemTime,
        appointed_at: Option<SystemTime>,
        owner_sk: &ForaSigningKey,
    ) -> Self {
        let revocation = AdminRevocation {
            member_id,
            generation,
            signed_at,
            appointed_at,
        };
        Self {
            signature: sign_struct(revocation, owner_sk),
            revocation,
        }
    }

    /// Create one with a pre-computed signature (e.g. produced by the delegate).
    pub fn with_signature(revocation: AdminRevocation, signature: SignatureSet) -> Self {
        Self {
            revocation,
            signature,
        }
    }

    pub fn id(&self) -> MemberId {
        self.revocation.id()
    }

    pub fn verify_signature(&self, owner_vk: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.revocation, &self.signature, owner_vk)
            .map_err(|e| format!("Invalid revocation signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        owner_vk: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.revocation,
            &self.signature,
            owner_vk,
            required,
        )
        .map_err(|e| format!("Invalid revocation signature: {}", e))
    }
}

#[cfg(test)]
mod revocation_tests {
    use super::*;
    use crate::board_state::OwnerKeysV1;

    fn owner_key() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[1u8; 32])
    }

    fn member_key() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[2u8; 32])
    }

    fn params(owner: &ForaSigningKey) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        }
    }

    fn parent(owner: &ForaSigningKey) -> ChatBoardStateV1 {
        ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..ChatBoardStateV1::default()
        }
    }

    fn grant(member_id: MemberId, generation: u64, owner: &ForaSigningKey) -> AuthorizedAdmin {
        AuthorizedAdmin::new(
            Admin {
                member_id,
                generation,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            owner,
        )
    }

    #[test]
    fn revoke_then_readd_with_a_newer_generation() {
        let owner = owner_key();
        let admin_id = member_key().member_id();
        let params = params(&owner);
        let parent = parent(&owner);

        let mut admins = AdminsV1::default();
        admins
            .apply_delta(
                &parent,
                &params,
                &Some(AdminsDelta::new(vec![grant(admin_id, 1, &owner)])),
            )
            .unwrap();
        assert_eq!(admins.admins.len(), 1);
        assert_eq!(admins.next_generation(&admin_id), 2);

        admins
            .apply_delta(
                &parent,
                &params,
                &Some(AdminsDelta::revocation(vec![
                    AuthorizedAdminRevocation::new(admin_id, 2, &owner),
                ])),
            )
            .unwrap();
        assert!(admins.admins.is_empty());
        assert!(admins.is_revoked(&admin_id));
        admins.verify(&parent, &params).unwrap();

        admins
            .apply_delta(
                &parent,
                &params,
                &Some(AdminsDelta::new(vec![grant(admin_id, 3, &owner)])),
            )
            .unwrap();
        assert_eq!(admins.admins.len(), 1);
        assert!(!admins.is_revoked(&admin_id));
        admins.verify(&parent, &params).unwrap();
    }

    #[test]
    fn stale_records_are_ignored_in_both_orders() {
        let owner = owner_key();
        let admin_id = member_key().member_id();
        let params = params(&owner);
        let parent = parent(&owner);

        let revocation = AuthorizedAdminRevocation::new(admin_id, 2, &owner);
        let grant_v3 = grant(admin_id, 3, &owner);

        let mut a = AdminsV1::default();
        a.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::revocation(vec![revocation.clone()])),
        )
        .unwrap();
        a.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::new(vec![grant_v3.clone()])),
        )
        .unwrap();

        let mut b = AdminsV1::default();
        b.apply_delta(&parent, &params, &Some(AdminsDelta::new(vec![grant_v3])))
            .unwrap();
        b.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::revocation(vec![revocation])),
        )
        .unwrap();

        assert_eq!(a, b);
        assert_eq!(a.admins.len(), 1);
        assert!(a.revoked.is_empty());
    }

    #[test]
    fn an_older_grant_does_not_beat_a_revocation() {
        let owner = owner_key();
        let admin_id = member_key().member_id();
        let params = params(&owner);
        let parent = parent(&owner);

        let mut admins = AdminsV1::default();
        admins
            .apply_delta(
                &parent,
                &params,
                &Some(AdminsDelta::revocation(vec![
                    AuthorizedAdminRevocation::new(admin_id, 5, &owner),
                ])),
            )
            .unwrap();
        admins
            .apply_delta(
                &parent,
                &params,
                &Some(AdminsDelta::new(vec![grant(admin_id, 4, &owner)])),
            )
            .unwrap();

        assert!(admins.admins.is_empty());
        assert!(admins.is_revoked(&admin_id));
        admins.verify(&parent, &params).unwrap();
    }

    #[test]
    fn non_owner_revocations_are_rejected() {
        let owner = owner_key();
        let admin_id = member_key().member_id();
        let imposter = ForaSigningKey::from_bytes(&[3u8; 32]);
        let params = params(&owner);
        let parent = parent(&owner);

        let fake = AuthorizedAdminRevocation::new(admin_id, 1, &imposter);
        let mut admins = AdminsV1::default();
        assert!(admins
            .apply_delta(&parent, &params, &Some(AdminsDelta::revocation(vec![fake])))
            .is_err());
    }

    #[test]
    fn equal_generation_concurrent_grants_tie_break_commutatively() {
        let owner = owner_key();
        let admin_id = member_key().member_id();
        let params = params(&owner);
        let parent = parent(&owner);

        let grant_t1 = AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        );
        let grant_t2 = AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(20),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        );

        let mut a = AdminsV1::default();
        a.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::new(vec![grant_t1.clone()])),
        )
        .unwrap();
        a.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::new(vec![grant_t2.clone()])),
        )
        .unwrap();

        let mut b = AdminsV1::default();
        b.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::new(vec![grant_t2.clone()])),
        )
        .unwrap();
        b.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::new(vec![grant_t1.clone()])),
        )
        .unwrap();

        assert_eq!(a, b);
        let expected_winner = if sig_tie_hash(&grant_t1.signature) < sig_tie_hash(&grant_t2.signature)
        {
            grant_t1
        } else {
            grant_t2
        };
        assert_eq!(a.admins, vec![expected_winner]);

        // Summary/delta detects the winning tie-break when a peer holds the loser.
        let mut peer_loser = AdminsV1::default();
        let loser = if a.admins[0].admin.signed_at
            == SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10)
        {
            AuthorizedAdmin::new(
                Admin {
                    member_id: admin_id,
                    generation: 1,
                    signed_at: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(20),
                    appointed_at: None,
                    can_edit_news: false,
                },
                &owner,
            )
        } else {
            AuthorizedAdmin::new(
                Admin {
                    member_id: admin_id,
                    generation: 1,
                    signed_at: SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(10),
                    appointed_at: None,
                    can_edit_news: false,
                },
                &owner,
            )
        };
        peer_loser.admins.push(loser);
        let peer_summary = peer_loser.summarize(&parent, &params);
        let delta = a
            .delta(&parent, &params, &peer_summary)
            .expect("winner must send tie-break delta to peer with loser");
        peer_loser.apply_delta(&parent, &params, &Some(delta)).unwrap();
        assert_eq!(peer_loser, a);
    }

    #[test]
    fn max_admins_overflow_trims_deterministically_and_respects_epoch_conflicts() {
        let owner = owner_key();
        let params = params(&owner);
        let mut parent = parent(&owner);
        parent.configuration.configuration.max_admins = 2;

        let m1 = ForaSigningKey::from_bytes(&[10u8; 32]).member_id();
        let m2 = ForaSigningKey::from_bytes(&[11u8; 32]).member_id();
        let m3 = ForaSigningKey::from_bytes(&[12u8; 32]).member_id();

        let g1 = grant(m1, 1, &owner);
        let g2 = grant(m2, 1, &owner);
        let g3 = grant(m3, 1, &owner);

        let mut a = AdminsV1::default();
        a.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::new(vec![g1.clone(), g2.clone(), g3.clone()])),
        )
        .expect("overflow should trim deterministically instead of erroring");
        assert_eq!(a.admins.len(), 2);

        let mut b = AdminsV1::default();
        b.apply_delta(
            &parent,
            &params,
            &Some(AdminsDelta::new(vec![g3, g1, g2])),
        )
        .unwrap();
        assert_eq!(a, b);

        // Epoch-aware conflict resolution: higher epoch grant beats lower epoch revocation even with lower generation.
        let new_owner = ForaSigningKey::from_bytes(&[20u8; 32]);
        let t_transfer = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let t_before = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(50);
        let t_after = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200);
        let transfer = crate::board_state::ownership::AuthorizedOwnerTransfer::new(
            crate::board_state::ownership::OwnerTransferV1 {
                generation: 1,
                from: owner.member_id(),
                to: new_owner.member_id(),
                to_key: new_owner.verifying_key(),
                transferred_at: t_transfer,
                outgoing: crate::board_state::ownership::OutgoingOwnerAction::KeepAdmin,
            },
            &owner,
        );
        let ownership = OwnershipV1 {
            transfers: vec![transfer],
            ..Default::default()
        };

        let mut conflicting = AdminsV1 {
            admins: vec![AuthorizedAdmin::new(
                Admin {
                    member_id: m1,
                    generation: 1,
                    signed_at: t_after,
                    appointed_at: None,
                    can_edit_news: false,
                },
                &new_owner,
            )],
            revoked: vec![AuthorizedAdminRevocation::new_at(
                m1, 9, t_before, &owner,
            )],
        };
        conflicting.resolve_conflicts_with_ownership(&ownership);
        assert_eq!(conflicting.admins.len(), 1);
        assert!(conflicting.revoked.is_empty());
    }
}
