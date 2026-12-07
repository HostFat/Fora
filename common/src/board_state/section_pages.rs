//! Unified compact topic-entry pages (`page == 0` and `page > 0`) for sectioned boards.
//!
//! Every page of a section uses [`SectionPageStateV1`]:
//! - No board configuration, full member list, bans, suspensions, activity,
//!   reports, or legacy message fields, and no authority sync fan-out.
//! - Page 0 is the section manifest page: in addition to page 0's topic entries
//!   and header, it holds the owner/admin-signed extra page list (`topic_pages`)
//!   and section-wide topic flags (`flags`, covering topics on any page).
//! - Pages `page > 0` hold only their signed header, topic entries, optional
//!   seal, and (while unsealed) deduplicated author certificates.
//! - Once full, the owner or an active admin seals any page (`page >= 0`) with
//!   [`AuthorizedSectionPageSealV1`]: all duplicated author/invite/role records
//!   are dropped, entries become immutable, and new subscribers verify the
//!   entries with a single Ed25519 signature and a BLAKE3 digest over `entries`.
//!   On page 0, `topic_pages` and `flags` remain updatable even after sealing.
//! - Authors can still edit titles/previews of topics on a sealed page via
//!   `entry_edits`, verified directly against the sealed entry's key.

use crate::sort::CompactSort;
use crate::board_state::admin::AdminsV1;
use crate::board_state::configuration::AuthorizedConfigurationV1;
use crate::board_state::invites::AuthorizedInviteToken;
use crate::board_state::member::{AuthorizedMember, MemberId, MembersV1};
use crate::board_state::member_shards::{
    merge_owner_keys, merge_ownership_transfers, verify_owner_keys_binding,
};
use crate::board_state::ownership::{OwnershipV1, MAX_SUCCESSION_VOTES};
use crate::board_state::pages::{
    AuthorizedTopicPageListV1, TopicPageListV1, MAX_TOPICS_PER_PAGE, MAX_TOPIC_PAGE_SIZE,
};
use crate::board_state::rate_limit::{
    exceeding_member, system_time_from_ms, MAX_TOPICS_PER_WINDOW, TOPIC_RATE_WINDOW_MS,
};
use crate::board_state::roles::{
    is_board_admin, resolve_signer_key, verify_admin_authority, verify_moderation_authority,
    AuthorityProof, AuthorizedRole, AuthorizedRoleAssignment, ModerationPower, RoleId, RolesV1,
};
use crate::board_state::sections::{SectionId, SectionParametersV1};
use crate::board_state::topics::{
    verify_flag_destination_sections, AuthorizedTopicEntryV1, AuthorizedTopicFlagV1, TopicFlagKind,
    TopicId, MAX_NON_MODERATOR_PART_FLAGS, MAX_TOPIC_PARTS,
};
use crate::board_state::{ChatBoardParametersV1, OwnerKeysV1};
use crate::crypto::{
    identity_key_set_id, sig_tie_hash, sig_tie_u64, ForaSigningKey, KeySetId, SignatureSet,
    VerifyingKeySet,
};
use crate::util::{sign_struct, verify_struct};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Hard cap on section-wide topic flags stored on page 0.
pub const MAX_SECTION_FLAGS: usize = 250;

fn is_empty_ownership(ownership: &OwnershipV1) -> bool {
    ownership.is_empty()
}

fn is_empty_admins(admin: &AdminsV1) -> bool {
    admin.admins.is_empty() && admin.revoked.is_empty()
}

fn merge_ownership_into(
    owner_keys: &VerifyingKeySet,
    target: &mut OwnershipV1,
    incoming: &OwnershipV1,
) -> Result<bool, String> {
    use crate::board_state::rate_limit::system_time_ms;

    let before = target.clone();
    merge_ownership_transfers(owner_keys, &mut target.transfers, &incoming.transfers)?;

    for deactivation in &incoming.deactivations {
        match target
            .deactivations
            .iter_mut()
            .find(|d| d.deactivation.member == deactivation.deactivation.member)
        {
            Some(existing) => {
                let take = deactivation.deactivation.generation > existing.deactivation.generation
                    || (deactivation.deactivation.generation == existing.deactivation.generation
                        && sig_tie_hash(&deactivation.signature)
                            < sig_tie_hash(&existing.signature));
                if take {
                    *existing = deactivation.clone();
                }
            }
            None => target.deactivations.push(deactivation.clone()),
        }
    }
    target
        .deactivations
        .compact_sort_by_key(|d| (d.deactivation.member.0 .0, d.deactivation.generation));

    let next_generation = target.transfers.len() as u64 + 1;
    for vote in &incoming.succession_votes {
        match target.succession_votes.iter_mut().find(|v| {
            v.vote.generation == vote.vote.generation && v.vote.voter == vote.vote.voter
        }) {
            Some(existing) => {
                let incoming_rank = (
                    system_time_ms(vote.vote.signed_at),
                    Reverse(vote.vote.digest()),
                    Reverse(sig_tie_hash(&vote.signature)),
                );
                let existing_rank = (
                    system_time_ms(existing.vote.signed_at),
                    Reverse(existing.vote.digest()),
                    Reverse(sig_tie_hash(&existing.signature)),
                );
                if incoming_rank > existing_rank {
                    *existing = vote.clone();
                }
            }
            None => target.succession_votes.push(vote.clone()),
        }
    }
    if !target.transfers.is_empty() {
        target
            .succession_votes
            .retain(|v| v.vote.generation == next_generation);
    }
    if target.succession_votes.len() > MAX_SUCCESSION_VOTES {
        target
            .succession_votes
            .compact_sort_by_key(|v| (Reverse(v.vote.generation), v.vote.voter.0 .0));
        target.succession_votes.truncate(MAX_SUCCESSION_VOTES);
    }
    target
        .succession_votes
        .compact_sort_by_key(|v| (v.vote.generation, v.vote.voter.0 .0));

    Ok(*target != before)
}

fn merge_admins_into(
    target: &mut AdminsV1,
    incoming: &AdminsV1,
    ownership: &OwnershipV1,
) -> bool {
    use crate::board_state::admin::{AuthorizedAdmin, AuthorizedAdminRevocation};
    use std::cmp::Reverse;

    enum AdminEntry {
        Admin(AuthorizedAdmin),
        Revoked(AuthorizedAdminRevocation),
    }

    impl AdminEntry {
        fn member_id(&self) -> MemberId {
            match self {
                Self::Admin(a) => a.admin.id(),
                Self::Revoked(r) => r.id(),
            }
        }

        fn rank(&self, ownership: &OwnershipV1) -> (usize, u64, bool, Reverse<[u8; 32]>) {
            match self {
                Self::Admin(a) => (
                    ownership.epoch_at(a.admin.signed_at),
                    a.admin.generation,
                    false,
                    Reverse(sig_tie_hash(&a.signature)),
                ),
                Self::Revoked(r) => (
                    ownership.epoch_at(r.revocation.signed_at),
                    r.revocation.generation,
                    true,
                    Reverse(sig_tie_hash(&r.signature)),
                ),
            }
        }
    }

    let before = target.clone();
    let mut best: BTreeMap<MemberId, AdminEntry> = BTreeMap::new();
    let all_entries = target
        .admins
        .iter()
        .cloned()
        .map(AdminEntry::Admin)
        .chain(target.revoked.iter().cloned().map(AdminEntry::Revoked))
        .chain(incoming.admins.iter().cloned().map(AdminEntry::Admin))
        .chain(incoming.revoked.iter().cloned().map(AdminEntry::Revoked));

    for entry in all_entries {
        let id = entry.member_id();
        match best.get(&id) {
            Some(existing) if existing.rank(ownership) >= entry.rank(ownership) => {}
            _ => {
                best.insert(id, entry);
            }
        }
    }

    target.admins.clear();
    target.revoked.clear();
    for entry in best.into_values() {
        match entry {
            AdminEntry::Admin(a) => target.admins.push(a),
            AdminEntry::Revoked(r) => target.revoked.push(r),
        }
    }
    target.admins.compact_sort_by_key(|a| a.admin.id().0 .0);
    target.revoked.compact_sort_by_key(|r| r.id().0 .0);
    *target != before
}

/// Owner-signed metadata binding an extra section page (`page > 0`) to its
/// board, section, section chain, page number, page size, and optional ACL.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SectionPageHeaderV1 {
    /// Founding board owner [`KeySetId`] (prevents cross-board replay).
    pub board: KeySetId,
    pub section: SectionId,
    pub section_chain: Vec<SectionId>,
    pub page: u32,
    pub page_size: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_roles: Vec<RoleId>,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedSectionPageHeaderV1 {
    pub header: SectionPageHeaderV1,
    pub signer: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedSectionPageHeaderV1 {
    pub fn new(header: SectionPageHeaderV1, owner: &ForaSigningKey) -> Self {
        Self::new_with_authority(header, owner, None)
    }

    /// Sign an extra section page header as either the current owner or an
    /// active board admin.
    pub fn new_with_authority(
        header: SectionPageHeaderV1,
        signer_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        Self {
            signature: sign_struct(&header, signer_key),
            header,
            signer: signer_key.member_id(),
            signer_key: Some(signer_key.verifying_key()),
            authority: authority.map(Box::new),
        }
    }

    pub fn verify(
        &self,
        params: &SectionParametersV1,
        owner_keys: &VerifyingKeySet,
        ownership: &OwnershipV1,
    ) -> Result<(), String> {
        self.verify_with_admins(params, owner_keys, ownership, &AdminsV1::default())
    }

    pub fn verify_with_admins(
        &self,
        params: &SectionParametersV1,
        owner_keys: &VerifyingKeySet,
        ownership: &OwnershipV1,
        admin: &AdminsV1,
    ) -> Result<(), String> {
        verify_owner_keys_binding(owner_keys, &params.owner)?;
        if self.header.page != params.page {
            return Err("section page header number does not match parameters".to_string());
        }
        if self.header.section != params.section {
            return Err("section page header section does not match parameters".to_string());
        }
        if self.header.board != params.owner {
            return Err("section page header belongs to another board".to_string());
        }
        if self.header.page_size == 0 || self.header.page_size > MAX_TOPIC_PAGE_SIZE {
            return Err("section page size is out of range".to_string());
        }
        if self.header.section_chain.first() != Some(&params.section) {
            return Err("section page header chain does not start at its section".to_string());
        }
        if self.header.created_at < 0 || self.header.created_at == i64::MAX {
            return Err("section page header timestamp is out of range".to_string());
        }
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        let board = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_keys.clone()),
            ownership: ownership.clone(),
            admin: admin.clone(),
            ..Default::default()
        };
        let at = system_time_from_ms(self.header.created_at);
        if ownership.is_deactivated_at(&self.signer, at) {
            return Err("deactivated key cannot sign a section page header".to_string());
        }
        let owner_key = ownership.owner_key_at(&board, &board_params, at)?;
        if self.signer == MemberId::from(&owner_key) {
            if let Some(key) = &self.signer_key {
                if *key != owner_key {
                    return Err("section page header signer key does not match the owner".to_string());
                }
            }
            return verify_struct(&self.header, &self.signature, &owner_key)
                .map_err(|e| format!("invalid section page header signature: {e}"));
        }
        let key = resolve_signer_key(&board, &board_params, &self.signer, self.signer_key.as_ref())?;
        verify_struct(&self.header, &self.signature, &key)
            .map_err(|e| format!("invalid section page header signature: {e}"))?;
        verify_admin_authority(&board, &board_params, &self.signer, self.authority.as_deref(), 8, at)
            .map_err(|_| {
                "section page header must be signed by the board owner or an active admin"
                    .to_string()
            })
    }
}

/// Owner/admin-signed cryptographic seal over a finalized section page's entries.
/// Once sealed, duplicated author/invite/role records are dropped and peers
/// verify the page with 1 hybrid signature + 1 BLAKE3 digest.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SectionPageSealV1 {
    pub board: KeySetId,
    pub section: SectionId,
    pub page: u32,
    pub entry_count: u32,
    pub entries_digest: [u8; 32],
    pub sealed_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedSectionPageSealV1 {
    pub seal: SectionPageSealV1,
    pub signer: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedSectionPageSealV1 {
    pub fn new(
        params: &SectionParametersV1,
        entries: &[AuthorizedTopicEntryV1],
        owner: &ForaSigningKey,
        sealed_at: i64,
    ) -> Result<Self, String> {
        Self::new_with_authority(params, entries, owner, None, sealed_at)
    }

    pub fn new_with_authority(
        params: &SectionParametersV1,
        entries: &[AuthorizedTopicEntryV1],
        signer_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
        sealed_at: i64,
    ) -> Result<Self, String> {
        let mut sorted = entries.to_vec();
        sort_entries(&mut sorted);
        let seal = SectionPageSealV1 {
            board: params.owner,
            section: params.section,
            page: params.page,
            entry_count: sorted.len() as u32,
            entries_digest: entries_digest(&sorted)?,
            sealed_at,
        };
        Ok(Self {
            signature: sign_struct(&seal, signer_key),
            seal,
            signer: signer_key.member_id(),
            signer_key: Some(signer_key.verifying_key()),
            authority: authority.map(Box::new),
        })
    }

    pub fn verify(
        &self,
        params: &SectionParametersV1,
        owner_keys: &VerifyingKeySet,
        ownership: &OwnershipV1,
        entries: &[AuthorizedTopicEntryV1],
    ) -> Result<(), String> {
        self.verify_with_admins(params, owner_keys, ownership, &AdminsV1::default(), entries)
    }

    pub fn verify_with_admins(
        &self,
        params: &SectionParametersV1,
        owner_keys: &VerifyingKeySet,
        ownership: &OwnershipV1,
        admin: &AdminsV1,
        entries: &[AuthorizedTopicEntryV1],
    ) -> Result<(), String> {
        verify_owner_keys_binding(owner_keys, &params.owner)?;
        if self.seal.page != params.page {
            return Err("section page seal number does not match parameters".to_string());
        }
        if self.seal.section != params.section {
            return Err("section page seal section does not match parameters".to_string());
        }
        if self.seal.board != params.owner {
            return Err("section page seal belongs to another board".to_string());
        }
        if self.seal.sealed_at < 0 || self.seal.sealed_at == i64::MAX {
            return Err("section page seal timestamp is out of range".to_string());
        }
        if entries.len() > MAX_TOPICS_PER_PAGE {
            return Err("sealed section page has too many topics".to_string());
        }
        if self.seal.entry_count as usize != entries.len() {
            return Err("section page seal entry count does not match".to_string());
        }
        let digest = entries_digest(entries)?;
        if self.seal.entries_digest != digest {
            return Err("section page seal digest does not match entries".to_string());
        }
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        let board = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_keys.clone()),
            ownership: ownership.clone(),
            admin: admin.clone(),
            ..Default::default()
        };
        let at = system_time_from_ms(self.seal.sealed_at);
        if ownership.is_deactivated_at(&self.signer, at) {
            return Err("deactivated key cannot sign a section page seal".to_string());
        }
        let owner_key = ownership.owner_key_at(&board, &board_params, at)?;
        if self.signer == MemberId::from(&owner_key) {
            if let Some(key) = &self.signer_key {
                if *key != owner_key {
                    return Err("section page seal signer key does not match the owner".to_string());
                }
            }
            return verify_struct(&self.seal, &self.signature, &owner_key)
                .map_err(|e| format!("invalid section page seal signature: {e}"));
        }
        let key = resolve_signer_key(&board, &board_params, &self.signer, self.signer_key.as_ref())?;
        verify_struct(&self.seal, &self.signature, &key)
            .map_err(|e| format!("invalid section page seal signature: {e}"))?;
        verify_admin_authority(&board, &board_params, &self.signer, self.authority.as_deref(), 8, at)
            .map_err(|_| {
                "section page seal must be signed by the board owner or an active admin"
                    .to_string()
            })
    }
}

pub fn entries_digest(entries: &[AuthorizedTopicEntryV1]) -> Result<[u8; 32], String> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(entries, &mut bytes)
        .map_err(|e| format!("serialize section page entries for digest: {e}"))?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn sort_entries(entries: &mut [AuthorizedTopicEntryV1]) {
    entries.compact_sort_by_key(|entry| (entry.entry.topic_id.0 .0, entry.entry.generation));
}

fn is_active_section_signer(
    signer: &MemberId,
    params: &SectionParametersV1,
    ownership: &OwnershipV1,
    admin: &AdminsV1,
) -> bool {
    let board_params = ChatBoardParametersV1 {
        owner: params.owner,
    };
    !ownership.is_deactivated_now(signer)
        && (*signer == ownership.current_owner(&board_params)
            || admin.admins.iter().any(|a| a.admin.id() == *signer))
}

fn header_wins_in(
    incoming: &AuthorizedSectionPageHeaderV1,
    existing: &AuthorizedSectionPageHeaderV1,
    params: &SectionParametersV1,
    ownership: &OwnershipV1,
    admin: &AdminsV1,
) -> bool {
    let inc_key = (
        is_active_section_signer(&incoming.signer, params, ownership, admin),
        ownership.epoch_at(system_time_from_ms(incoming.header.created_at)),
        Reverse(incoming.header.created_at),
        Reverse(sig_tie_hash(&incoming.signature)),
    );
    let cur_key = (
        is_active_section_signer(&existing.signer, params, ownership, admin),
        ownership.epoch_at(system_time_from_ms(existing.header.created_at)),
        Reverse(existing.header.created_at),
        Reverse(sig_tie_hash(&existing.signature)),
    );
    inc_key > cur_key
}

fn seal_wins_in(
    incoming: &AuthorizedSectionPageSealV1,
    existing: &AuthorizedSectionPageSealV1,
    params: &SectionParametersV1,
    ownership: &OwnershipV1,
    admin: &AdminsV1,
) -> bool {
    let inc_key = (
        is_active_section_signer(&incoming.signer, params, ownership, admin),
        ownership.epoch_at(system_time_from_ms(incoming.seal.sealed_at)),
        incoming.seal.sealed_at,
        Reverse(sig_tie_hash(&incoming.signature)),
    );
    let cur_key = (
        is_active_section_signer(&existing.signer, params, ownership, admin),
        ownership.epoch_at(system_time_from_ms(existing.seal.sealed_at)),
        existing.seal.sealed_at,
        Reverse(sig_tie_hash(&existing.signature)),
    );
    inc_key > cur_key
}

fn entry_wins(incoming: &AuthorizedTopicEntryV1, existing: &AuthorizedTopicEntryV1) -> bool {
    if incoming.entry.generation != existing.entry.generation {
        return incoming.entry.generation > existing.entry.generation;
    }
    let inc_dig = incoming.digest();
    let cur_dig = existing.digest();
    inc_dig < cur_dig
        || (inc_dig == cur_dig
            && sig_tie_hash(&incoming.signature) < sig_tie_hash(&existing.signature))
}

fn topic_page_list_wins(
    incoming: &AuthorizedTopicPageListV1,
    existing: &AuthorizedTopicPageListV1,
) -> bool {
    incoming.data.updated_at > existing.data.updated_at
        || (incoming.data.updated_at == existing.data.updated_at
            && sig_tie_hash(&incoming.signature) < sig_tie_hash(&existing.signature))
}

fn flag_wins(incoming: &AuthorizedTopicFlagV1, existing: &AuthorizedTopicFlagV1) -> bool {
    if incoming.flag.generation != existing.flag.generation {
        return incoming.flag.generation > existing.flag.generation;
    }
    if incoming.flag.value != existing.flag.value {
        return !incoming.flag.value && existing.flag.value;
    }
    let inc_dig = incoming.digest();
    let cur_dig = existing.digest();
    inc_dig < cur_dig
        || (inc_dig == cur_dig
            && sig_tie_hash(&incoming.signature) < sig_tie_hash(&existing.signature))
}

fn sort_flags(flags: &mut [AuthorizedTopicFlagV1]) {
    flags.compact_sort_by_key(|f| (f.flag.topic_id.0 .0, f.flag.kind, f.flag.generation));
}

fn owner_at_from_founding(
    founding: MemberId,
    ownership: &OwnershipV1,
    at: std::time::SystemTime,
) -> MemberId {
    let mut current = founding;
    for transfer in &ownership.transfers {
        if transfer.transfer.transferred_at <= at {
            current = transfer.transfer.to;
        }
    }
    current
}

fn is_privileged_flag_parts(
    flag: &AuthorizedTopicFlagV1,
    founding_owner: Option<MemberId>,
    current_owner: Option<MemberId>,
    ownership: &OwnershipV1,
    admin: &AdminsV1,
    roles: &[AuthorizedRole],
    role_assignments: &[AuthorizedRoleAssignment],
) -> bool {
    if flag.flag.kind != TopicFlagKind::Part {
        return true;
    }
    let Some(signer) = flag.signer.or(founding_owner) else {
        return false;
    };
    if Some(signer) == current_owner {
        return true;
    }
    if let Some(founding) = founding_owner {
        let at = system_time_from_ms(flag.flag.created_at);
        if signer == owner_at_from_founding(founding, ownership, at)
            && !ownership.is_deactivated_at(&signer, at)
        {
            return true;
        }
    }
    if admin.admins.iter().any(|a| a.admin.id() == signer) {
        return true;
    }
    role_assignments.iter().any(|a| {
        a.assignment.member_id == signer
            && !a.assignment.revoked
            && roles.iter().any(|r| {
                r.role.id == a.assignment.role_id && !r.role.deleted && r.role.can_move_posts
            })
    })
}

fn enforce_part_flag_caps(
    flags: &mut Vec<AuthorizedTopicFlagV1>,
    founding_owner: Option<MemberId>,
    current_owner: Option<MemberId>,
    ownership: &OwnershipV1,
    admin: &AdminsV1,
    roles: &[AuthorizedRole],
    role_assignments: &[AuthorizedRoleAssignment],
) {
    let mut by_member: BTreeMap<MemberId, Vec<AuthorizedTopicFlagV1>> = BTreeMap::new();
    let mut kept = Vec::with_capacity(flags.len());
    for flag in std::mem::take(flags) {
        if is_privileged_flag_parts(
            &flag,
            founding_owner,
            current_owner,
            ownership,
            admin,
            roles,
            role_assignments,
        ) {
            kept.push(flag);
        } else if let Some(signer) = flag.signer.or(founding_owner) {
            by_member.entry(signer).or_default().push(flag);
        }
    }
    for mut list in by_member.into_values() {
        list.compact_sort_by_key(|f| (f.flag.created_at, f.flag.topic_id, f.flag.kind));
        let mut window_kept = Vec::with_capacity(list.len());
        let mut accepted_times: Vec<i64> = Vec::new();
        for flag in list {
            let t = flag.flag.created_at;
            let in_window = accepted_times
                .iter()
                .filter(|&&prev| t.saturating_sub(prev) < TOPIC_RATE_WINDOW_MS)
                .count();
            if in_window < MAX_TOPICS_PER_WINDOW {
                accepted_times.push(t);
                window_kept.push(flag);
            }
        }
        if window_kept.len() > MAX_NON_MODERATOR_PART_FLAGS {
            window_kept.compact_sort_by(|a, b| {
                (b.flag.created_at, b.flag.topic_id, b.flag.kind)
                    .cmp(&(a.flag.created_at, a.flag.topic_id, a.flag.kind))
            });
            window_kept.truncate(MAX_NON_MODERATOR_PART_FLAGS);
        }
        kept.extend(window_kept);
    }
    *flags = kept;
}

fn cap_flags(
    flags: &mut Vec<AuthorizedTopicFlagV1>,
    founding_owner: Option<MemberId>,
    current_owner: Option<MemberId>,
    ownership: &OwnershipV1,
    admin: &AdminsV1,
    roles: &[AuthorizedRole],
    role_assignments: &[AuthorizedRoleAssignment],
) {
    if flags.len() > MAX_SECTION_FLAGS {
        flags.compact_sort_by_cached_key(|f| {
            let priv_flag = is_privileged_flag_parts(
                f,
                founding_owner,
                current_owner,
                ownership,
                admin,
                roles,
                role_assignments,
            );
            (
                Reverse(priv_flag),
                Reverse(f.flag.created_at),
                Reverse(f.flag.topic_id),
                Reverse(f.flag.kind),
            )
        });
        flags.truncate(MAX_SECTION_FLAGS);
    }
}

/// Compact state for any section page (`page == 0` manifest or `page > 0` extra page).
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct SectionPageStateV1 {
    /// Founding board owner's full hybrid [`VerifyingKeySet`], bound to `params.owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    pub header: Option<AuthorizedSectionPageHeaderV1>,
    #[serde(default, skip_serializing_if = "is_empty_ownership")]
    pub ownership: OwnershipV1,
    #[serde(default, skip_serializing_if = "is_empty_admins")]
    pub admin: AdminsV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<AuthorizedSectionPageSealV1>,
    /// Owner/admin-signed list of extra topic pages (`page == 0` only).
    #[serde(default, skip_serializing_if = "TopicPageListV1::is_none")]
    pub topic_pages: TopicPageListV1,
    /// Section-wide topic moderation and continuation flags (`page == 0` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<AuthorizedTopicFlagV1>,
    #[serde(default)]
    pub entries: Vec<AuthorizedTopicEntryV1>,
    /// Title/preview updates for topics already sealed in `entries`. Verified
    /// directly against the original entry's author key without keeping the
    /// author certificate list on disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_edits: Vec<AuthorizedTopicEntryV1>,
    /// Deduplicated author verifying key sets keyed by `MemberId`, so topics
    /// on this page do not need to repeat 2 KiB PQ verifying keys per entry and
    /// sealed pages retain the keys needed for `entry_edits`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub author_keys: BTreeMap<MemberId, VerifyingKeySet>,
    /// Deduplicated author records (plus invite-chain ancestors) while the page
    /// is unsealed. Cleared on seal (except any member needed to verify an
    /// ownership transfer chain).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<AuthorizedMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<AuthorizedInviteToken>,
    /// Owner-signed board configuration snapshot required to verify self-signed
    /// `open_join` authors against `privacy_mode == Public`, `open_join_enabled`,
    /// PoW, and GhostKey policies while the page is unsealed. Cleared on seal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_config: Option<AuthorizedConfigurationV1>,
    /// Optional per-author BLAKE3 Merkle inclusion proofs for open-join authors
    /// grandfathered under `board_config.open_join_grandfathered_roots`. Cleared on seal.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grandfathered_proofs:
        BTreeMap<MemberId, crate::board_state::identity_proof::OpenJoinMerkleProofV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<AuthorizedRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_assignments: Vec<AuthorizedRoleAssignment>,
}

/// Incremental delta for [`SectionPageStateV1`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct SectionPageDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<AuthorizedSectionPageHeaderV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<OwnershipV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AdminsV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<AuthorizedSectionPageSealV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_pages: Option<AuthorizedTopicPageListV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<AuthorizedTopicFlagV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<AuthorizedTopicEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_edits: Vec<AuthorizedTopicEntryV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub author_keys: BTreeMap<MemberId, VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authors: Vec<AuthorizedMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invites: Vec<AuthorizedInviteToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_config: Option<AuthorizedConfigurationV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grandfathered_proofs:
        BTreeMap<MemberId, crate::board_state::identity_proof::OpenJoinMerkleProofV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<AuthorizedRole>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_assignments: Vec<AuthorizedRoleAssignment>,
}

impl SectionPageDeltaV1 {
    pub fn is_empty(&self) -> bool {
        self.owner_keys.is_none()
            && self.header.is_none()
            && self.ownership.is_none()
            && self.admin.is_none()
            && self.seal.is_none()
            && self.topic_pages.is_none()
            && self.flags.is_empty()
            && self.entries.is_empty()
            && self.entry_edits.is_empty()
            && self.author_keys.is_empty()
            && self.authors.is_empty()
            && self.invites.is_empty()
            && self.board_config.is_none()
            && self.grandfathered_proofs.is_empty()
            && self.roles.is_empty()
            && self.role_assignments.is_empty()
    }
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
}

/// Compact summary for incremental peer sync of [`SectionPageStateV1`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct SectionPageSummaryV1 {
    #[serde(default)]
    pub has_owner_keys: bool,
    /// `(header.created_at, sig_tie_hash(header.signature))` so concurrent valid
    /// headers converge directionally over delta sync.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<(i64, [u8; 32])>,
    pub ownership_transfers: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ownership_transfer_sigs: BTreeMap<u64, (u64, u64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ownership_deactivations: BTreeMap<MemberId, (u64, u64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub succession_votes: BTreeMap<(u64, MemberId), (i64, u64, u64)>,
    pub sealed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_sig_tie: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries_digest: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_pages: Option<(i64, [u8; 32])>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub flags: BTreeMap<(TopicId, TopicFlagKind), (u64, bool, i64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub flag_ties: BTreeMap<(TopicId, TopicFlagKind), u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag_retention_floor: Option<(bool, i64, TopicId, TopicFlagKind)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub part_flag_member_floors: BTreeMap<MemberId, (i64, TopicId, TopicFlagKind)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub part_flag_member_timestamps: BTreeMap<MemberId, Vec<i64>>,
    pub entries: BTreeMap<TopicId, (u64, i64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entry_ties: BTreeMap<TopicId, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entry_edits: BTreeMap<TopicId, (u64, i64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entry_edit_ties: BTreeMap<TopicId, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_retention_ceiling: Option<(i64, TopicId)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entry_author_timestamps: BTreeMap<MemberId, Vec<i64>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub author_keys: BTreeSet<MemberId>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub authors: BTreeSet<MemberId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub invites: BTreeMap<[u8; 16], (u64, bool, u64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub admins: BTreeMap<MemberId, (u32, u64, u64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revoked_admins: BTreeMap<MemberId, (u32, u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_config_version: Option<u32>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub grandfathered_proofs: BTreeSet<MemberId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<RoleId, (u64, bool, u64)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub role_assignments: BTreeMap<(RoleId, MemberId), (u64, bool, u64)>,
}

/// Member IDs referenced by an ownership transfer chain (successors and
/// succession voters). Used both when compacting sealed pages and when pruning
/// section manifest authority.
pub fn ownership_referenced_members(ownership: &OwnershipV1) -> HashSet<MemberId> {
    let mut ids = HashSet::new();
    for transfer in &ownership.transfers {
        ids.insert(transfer.transfer.to);
        for approval in &transfer.succession_approvals {
            ids.insert(approval.vote.voter);
        }
    }
    for deactivation in &ownership.deactivations {
        ids.insert(deactivation.deactivation.member);
    }
    for vote in &ownership.succession_votes {
        ids.insert(vote.vote.voter);
        ids.insert(vote.vote.to);
    }
    ids
}

impl SectionPageStateV1 {
    pub fn is_sealed(&self) -> bool {
        self.seal.is_some()
    }

    pub fn page_size(&self) -> Option<u32> {
        self.header.as_ref().map(|h| h.header.page_size)
    }

    /// Effective topic entries with any `entry_edits` overlaid on top of the
    /// base `entries`.
    pub fn effective_entries(&self) -> Vec<AuthorizedTopicEntryV1> {
        if self.entry_edits.is_empty() {
            return self.entries.clone();
        }
        let edits: HashMap<TopicId, &AuthorizedTopicEntryV1> = self
            .entry_edits
            .iter()
            .map(|entry| (entry.entry.topic_id, entry))
            .collect();
        self.entries
            .iter()
            .map(|entry| {
                edits
                    .get(&entry.entry.topic_id)
                    .copied()
                    .filter(|edit| entry_wins(edit, entry))
                    .cloned()
                    .unwrap_or_else(|| entry.clone())
            })
            .collect()
    }

    /// Ephemeral `ChatBoardStateV1` containing only the minimal authority
    /// fields stored on this page, so existing `MembersV1`, `InviteTokensV1`,
    /// `RolesV1`, `AdminsV1`, and `OwnershipV1` validators can be reused
    /// verbatim without duplicating cryptographic logic.
    fn verification_board(&self) -> ChatBoardStateV1 {
        ChatBoardStateV1 {
            owner_keys: OwnerKeysV1(self.owner_keys.clone()),
            ownership: self.ownership.clone(),
            admin: self.admin.clone(),
            members: MembersV1 {
                members: self.authors.clone(),
            },
            invites: crate::board_state::invites::InviteTokensV1 {
                tokens: self.invites.clone(),
            },
            roles: RolesV1 {
                roles: self.roles.clone(),
                assignments: self.role_assignments.clone(),
            },
            ..Default::default()
        }
    }

    /// Verify `self.ownership` against the minimal `verification_board`,
    /// rejecting emergency admin-quorum succession transfers because standalone
    /// section pages do not carry the full board admin roster or configuration
    /// timelock.
    fn verify_ownership(
        &self,
        board: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        if self.ownership.is_empty() {
            return Ok(());
        }
        if self
            .ownership
            .transfers
            .iter()
            .any(|entry| !entry.succession_approvals.is_empty())
        {
            return Err(
                "emergency succession transfers cannot be verified on standalone section pages without a full board authority commitment"
                    .to_string(),
            );
        }
        board.ownership.verify(board, board_params)
    }

    /// On page 0 when no extra pages exist (`!has_extra_pages`), drop any flags
    /// targeting topics not present in `self.entries` so persisted states always
    /// satisfy `validate_state` after entry truncation or seal adoption.
    fn prune_orphaned_page0_flags(&mut self, params: &SectionParametersV1) {
        if params.page != 0 || self.flags.is_empty() {
            return;
        }
        let has_extra_pages = self
            .topic_pages
            .0
            .as_ref()
            .is_some_and(|list| !list.data.pages.is_empty());
        if !has_extra_pages {
            let live_topics: HashSet<TopicId> =
                self.entries.iter().map(|e| e.entry.topic_id).collect();
            self.flags.retain(|f| live_topics.contains(&f.flag.topic_id));
        }
    }

    /// Non-owner admin signers referenced by `header`, `seal`, `topic_pages`, or
    /// `flags` (including embedded admin proofs / destination section records).
    fn retained_admin_signers(&self, params: &SectionParametersV1) -> HashSet<MemberId> {
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        let mut signers = HashSet::new();
        if let Some(header) = &self.header {
            let owner_id = self
                .ownership
                .owner_at(&board_params, system_time_from_ms(header.header.created_at));
            if header.signer != owner_id {
                signers.insert(header.signer);
            }
        }
        if let Some(seal) = &self.seal {
            let owner_id = self
                .ownership
                .owner_at(&board_params, system_time_from_ms(seal.seal.sealed_at));
            if seal.signer != owner_id {
                signers.insert(seal.signer);
            }
        }
        if let Some(list) = &self.topic_pages.0 {
            let owner_id = self
                .ownership
                .owner_at(&board_params, system_time_from_ms(list.data.updated_at));
            if list.signer != owner_id {
                signers.insert(list.signer);
            }
        }
        for flag in &self.flags {
            let owner_id = self
                .ownership
                .owner_at(&board_params, system_time_from_ms(flag.flag.created_at));
            if let Some(signer) = flag.signer {
                if signer != owner_id {
                    signers.insert(signer);
                }
            }
            if let Some(auth) = flag.authority.as_deref() {
                if let Some(admin) = &auth.admin {
                    signers.insert(admin.admin.id());
                }
                if let Some(grant) = &auth.grant {
                    if let Some(signer) = grant.role.signer {
                        if signer != owner_id {
                            signers.insert(signer);
                        }
                    }
                    if let Some(signer) = grant.assignment.signer {
                        if signer != owner_id {
                            signers.insert(signer);
                        }
                    }
                }
            }
            for sec in &flag.flag.destination_sections {
                if let Some(signer) = sec.signer {
                    if signer != owner_id {
                        signers.insert(signer);
                    }
                }
            }
        }
        signers
    }

    /// Drop duplicated author/invite/role records when sealing a page, keeping
    /// only the tiny subset required to verify `ownership` (if transfers exist)
    /// and any non-owner admin who signed the header, seal, topic_pages, or flags.
    pub fn compact_for_seal(&mut self, params: &SectionParametersV1) {
        // Preserve deduplicated author keys for entries that omit inline `signer_key`,
        // so authors can still submit verified `entry_edits` and `Part` flags after sealing.
        let authors_by_id: HashMap<MemberId, VerifyingKeySet> = self
            .authors
            .iter()
            .map(|m| (m.member.id(), m.member.member_vk.clone()))
            .collect();
        let entry_authors: HashSet<MemberId> =
            self.entries.iter().map(|e| e.entry.author).collect();
        for entry in &self.entries {
            if entry.signer_key.is_none() && !self.author_keys.contains_key(&entry.entry.author) {
                if let Some(vk) = authors_by_id.get(&entry.entry.author) {
                    self.author_keys.insert(entry.entry.author, vk.clone());
                }
            }
        }
        self.author_keys.retain(|id, _| entry_authors.contains(id));

        self.board_config = None;
        self.grandfathered_proofs.clear();
        self.roles.clear();
        self.role_assignments.clear();
        if self.ownership.is_empty() {
            self.authors.clear();
            self.invites.clear();
        } else {
            let needed_ids = self.ownership_closure_members(params);
            self.authors
                .retain(|member| needed_ids.contains(&member.member.id()));
            let needed_tokens: HashSet<[u8; 16]> = self
                .authors
                .iter()
                .filter_map(|member| member.member.join_proof.as_ref().map(|p| p.token_id))
                .collect();
            self.invites
                .retain(|token| needed_tokens.contains(&token.token.id));
        }

        // Prune any page-0 flags that can no longer verify or exceed caps once
        // duplicated `authors`/`roles`/`role_assignments` have been dropped.
        if params.page == 0 && !self.flags.is_empty() {
            if let (Some(header), Some(owner_keys)) = (self.header.clone(), self.owner_keys.clone())
            {
                let board = self.verification_board();
                let mut flags = std::mem::take(&mut self.flags);
                flags.retain(|flag| {
                    self.verify_flag_against(params, &owner_keys, &board, &header, flag)
                        .is_ok()
                });
                let (founding, current) = self.founding_and_current_owner();
                enforce_part_flag_caps(
                    &mut flags,
                    founding,
                    current,
                    &self.ownership,
                    &self.admin,
                    &self.roles,
                    &self.role_assignments,
                );
                cap_flags(
                    &mut flags,
                    founding,
                    current,
                    &self.ownership,
                    &self.admin,
                    &self.roles,
                    &self.role_assignments,
                );
                self.flags = flags;
            }
        }

        let admin_signers = self.retained_admin_signers(params);
        if self.ownership.is_empty() {
            if admin_signers.is_empty() {
                self.admin = AdminsV1::default();
            } else {
                self.admin
                    .admins
                    .retain(|a| admin_signers.contains(&a.admin.id()));
                self.admin
                    .revoked
                    .retain(|r| admin_signers.contains(&r.id()));
            }
            self.sort();
            return;
        }
        // Keep only admin/revocation records needed for transfer targets,
        // succession voters, retained admin signers, and retained invite tokens.
        let mut needed_admins = ownership_referenced_members(&self.ownership);
        needed_admins.extend(admin_signers);
        for token in &self.invites {
            if let Some(signer) = token.signer {
                needed_admins.insert(signer);
            }
        }
        // Succession quorum checks count all active admins at transfer time, so
        // if any transfer used succession approvals keep the full admin list.
        let has_succession = self
            .ownership
            .transfers
            .iter()
            .any(|t| !t.succession_approvals.is_empty());
        if !has_succession {
            self.admin
                .admins
                .retain(|a| needed_admins.contains(&a.admin.id()));
            self.admin
                .revoked
                .retain(|r| needed_admins.contains(&r.id()));
        }
        self.sort();
    }

    fn ownership_closure_members(&self, params: &SectionParametersV1) -> HashSet<MemberId> {
        self.ownership_closure_members_for_owner(MemberId::from(&params.owner))
    }

    fn ownership_closure_members_for_owner(&self, owner_id: MemberId) -> HashSet<MemberId> {
        let by_id: HashMap<MemberId, &AuthorizedMember> = self
            .authors
            .iter()
            .map(|m| (m.member.id(), m))
            .collect();
        let mut needed = HashSet::new();
        let mut stack: Vec<MemberId> = ownership_referenced_members(&self.ownership)
            .into_iter()
            .collect();
        while let Some(id) = stack.pop() {
            if id == owner_id || !needed.insert(id) {
                continue;
            }
            if let Some(member) = by_id.get(&id) {
                if member.member.join_proof.is_none()
                    && member.member.invited_by != owner_id
                    && member.member.invited_by != id
                {
                    stack.push(member.member.invited_by);
                }
            }
        }
        needed
    }

    pub fn sort(&mut self) {
        sort_entries(&mut self.entries);
        sort_entries(&mut self.entry_edits);
        sort_flags(&mut self.flags);
        self.authors.compact_sort_by_key(|m| m.member.id().0 .0);
        self.invites.compact_sort_by_key(|t| t.token.id);
        self.admin.admins.compact_sort_by_key(|a| a.admin.id().0 .0);
        self.admin.revoked.compact_sort_by_key(|r| r.id().0 .0);
        self.roles.compact_sort_by_key(|r| (r.role.id, r.role.generation));
        self.role_assignments.compact_sort_by_key(|a| {
            (
                a.assignment.role_id,
                a.assignment.member_id.0 .0,
                a.assignment.generation,
            )
        });
    }

    fn verify_topic_pages(
        &self,
        params: &SectionParametersV1,
        board: &ChatBoardStateV1,
    ) -> Result<(), String> {
        let Some(list) = &self.topic_pages.0 else {
            return Ok(());
        };
        if params.page > 0 {
            return Err("only page 0 can carry topic_pages".to_string());
        }
        if list.data.section != params.section {
            return Err("topic_pages belongs to another section".to_string());
        }
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        list.verify_against(board, &board_params)
    }

    fn verify_flag_against(
        &self,
        params: &SectionParametersV1,
        owner_keys: &VerifyingKeySet,
        board: &ChatBoardStateV1,
        header: &AuthorizedSectionPageHeaderV1,
        entry: &AuthorizedTopicFlagV1,
    ) -> Result<(), String> {
        if params.page > 0 {
            return Err("only page 0 can carry topic flags".to_string());
        }
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        let value = &entry.flag;
        if value.generation == 0 || value.generation == u64::MAX {
            return Err("topic flag generation is out of range".to_string());
        }
        let chain = match self
            .entries
            .iter()
            .find(|topic| topic.entry.topic_id == value.topic_id)
        {
            Some(topic) => topic.entry.section_chain.clone(),
            None => {
                let has_extra_pages = self
                    .topic_pages
                    .0
                    .as_ref()
                    .is_some_and(|list| !list.data.pages.is_empty());
                if !has_extra_pages {
                    return Err("topic flag targets a missing topic".to_string());
                }
                header.header.section_chain.clone()
            }
        };
        let verify_dest = |section: SectionId| -> Result<(), String> {
            if value.destination_sections.is_empty() {
                if section == params.section && value.section_chain == header.header.section_chain {
                    return Ok(());
                }
                return Err("destination section proof is required".to_string());
            }
            verify_flag_destination_sections(
                board,
                &board_params,
                &value.destination_sections,
                &value.section_chain,
                section,
                false,
            )
        };

        if value.kind == TopicFlagKind::Merged {
            if value.part.is_some() {
                return Err("a merge flag cannot carry a part".to_string());
            }
            if !value.value {
                if value.destination.is_some()
                    || value.section.is_some()
                    || !value.section_chain.is_empty()
                    || !value.destination_sections.is_empty()
                {
                    return Err(
                        "an inactive merge flag cannot carry destination fields".to_string()
                    );
                }
            } else {
                let destination = value
                    .destination
                    .ok_or("a merged topic needs a destination")?;
                if destination == value.topic_id {
                    return Err("a topic cannot merge into itself".to_string());
                }
                if self
                    .entries
                    .iter()
                    .any(|topic| topic.entry.topic_id == destination)
                {
                    if value.section.is_some()
                        || !value.section_chain.is_empty()
                        || !value.destination_sections.is_empty()
                    {
                        return Err("a local merge flag cannot move the section".to_string());
                    }
                } else {
                    let section = value
                        .section
                        .ok_or("a cross-section merge needs the destination section")?;
                    verify_dest(section)?;
                }
            }
        } else if value.kind == TopicFlagKind::Section {
            if !value.value {
                return Err("a section move flag must be active".to_string());
            }
            if value.destination.is_some() || value.part.is_some() {
                return Err(
                    "a section move cannot carry a topic destination or part".to_string(),
                );
            }
            let section = value
                .section
                .ok_or("a section move needs a destination section")?;
            verify_dest(section)?;
            if value.scope_chain != chain {
                return Err("a section move must name the current section chain".to_string());
            }
        } else if value.kind == TopicFlagKind::Part {
            if !value.value {
                return Err("a continuation flag must be active".to_string());
            }
            let part = value.part.ok_or("a continuation flag needs a part")?;
            if part == 0 || part > MAX_TOPIC_PARTS {
                return Err(format!(
                    "a continuation part must be between 1 and {MAX_TOPIC_PARTS}"
                ));
            }
            if value.destination.is_some()
                || value.section.is_some()
                || !value.section_chain.is_empty()
                || !value.destination_sections.is_empty()
            {
                return Err("a continuation flag only carries a part".to_string());
            }
            if value.scope_chain.len() > crate::board_state::sections::MAX_SECTION_CHAIN {
                return Err("continuation flag scope chain is too deep".to_string());
            }
            let signer = entry.signer.unwrap_or(board_params.owner_id());
            let at = system_time_from_ms(value.created_at);
            let owner_at = self.ownership.owner_at(&board_params, at);
            let current_owner = self.ownership.current_owner(&board_params);
            let key = if signer == current_owner
                || (signer == owner_at && !self.ownership.is_deactivated_at(&signer, at))
            {
                resolve_signer_key(board, &board_params, &signer, entry.signer_key.as_ref())?
            } else if let Some(proof) = entry.proof.as_deref() {
                let vk = entry
                    .signer_key
                    .clone()
                    .or_else(|| {
                        proof
                            .membership
                            .as_deref()
                            .map(|m| m.member.member.member_vk.clone())
                    })
                    .ok_or("continuation flag is missing signer key")?;
                crate::board_state::member_shards::verify_member_proof(
                    owner_keys,
                    &signer,
                    &vk,
                    Some(proof),
                )?;
                vk
            } else if let Some(member) = board
                .members
                .members
                .iter()
                .find(|m| m.member.id() == signer)
            {
                let vk = member.member.member_vk.clone();
                if let Some(embedded) = &entry.signer_key {
                    if *embedded != vk {
                        return Err("continuation flag signer key mismatch".to_string());
                    }
                }
                vk
            } else if self.seal.is_some() {
                // Sealed pages drop `authors` to stay compact; authors of sealed
                // entries retain their verified keys in `author_keys` or on the
                // sealed entry itself, so their `Part` flags remain verifiable.
                let sealed_vk = self
                    .author_keys
                    .get(&signer)
                    .or_else(|| {
                        self.entries
                            .iter()
                            .find(|e| e.entry.author == signer)
                            .and_then(|e| e.signer_key.as_ref())
                    })
                    .cloned()
                    .ok_or("only a board member can continue a topic")?;
                if MemberId::from(&sealed_vk) != signer {
                    return Err("continuation flag signer key mismatch".to_string());
                }
                if let Some(embedded) = &entry.signer_key {
                    if *embedded != sealed_vk {
                        return Err("continuation flag signer key mismatch".to_string());
                    }
                }
                sealed_vk
            } else {
                return Err("only a board member can continue a topic".to_string());
            };
            verify_struct(value, &entry.signature, &key)
                .map_err(|error| format!("invalid continuation flag signature: {error}"))?;
            return Ok(());
        } else if value.destination.is_some()
            || value.section.is_some()
            || !value.section_chain.is_empty()
            || !value.destination_sections.is_empty()
            || value.part.is_some()
        {
            return Err("only a merge, section or part flag carries a destination".to_string());
        }

        if !value.scope_chain.is_empty() && value.scope_chain != chain {
            return Err("the flag scope chain does not match the topic".to_string());
        }
        let signer = entry.signer.unwrap_or(board_params.owner_id());
        let key = resolve_signer_key(board, &board_params, &signer, entry.signer_key.as_ref())?;
        verify_struct(value, &entry.signature, &key)
            .map_err(|error| format!("invalid topic flag signature: {error}"))?;
        let power = match value.kind {
            TopicFlagKind::Pinned | TopicFlagKind::Announced => ModerationPower::Pin,
            TopicFlagKind::Closed => ModerationPower::Close,
            TopicFlagKind::Merged | TopicFlagKind::Section => ModerationPower::Move,
            TopicFlagKind::Hidden | TopicFlagKind::Approved => ModerationPower::Delete,
            TopicFlagKind::Part => unreachable!("part flags are handled above"),
        };
        verify_moderation_authority(
            board,
            &board_params,
            &signer,
            power,
            &chain,
            entry.authority.as_deref(),
            system_time_from_ms(value.created_at),
        )
    }

    fn founding_and_current_owner(&self) -> (Option<MemberId>, Option<MemberId>) {
        let founding = self
            .owner_keys
            .as_ref()
            .map(MemberId::from)
            .or_else(|| self.header.as_ref().map(|h| MemberId::from(&h.header.board)));
        let current = self
            .ownership
            .transfers
            .last()
            .map(|t| t.transfer.to)
            .or(founding);
        (founding, current)
    }

    fn verify_part_flag_caps(
        &self,
        params: &SectionParametersV1,
        board: &ChatBoardStateV1,
    ) -> Result<(), String> {
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        let founding_owner = board_params.owner_id();
        let current_owner = self.ownership.current_owner(&board_params);
        let mut counts: HashMap<MemberId, usize> = HashMap::new();
        let mut non_mod_events = Vec::new();
        for flag in &self.flags {
            if flag.flag.kind != TopicFlagKind::Part {
                continue;
            }
            let signer = flag.signer.unwrap_or(founding_owner);
            let at = system_time_from_ms(flag.flag.created_at);
            let owner_at = self.ownership.owner_at(&board_params, at);
            let is_privileged = signer == current_owner
                || (signer == owner_at && !self.ownership.is_deactivated_at(&signer, at))
                || is_board_admin(board, &signer)
                || board
                    .roles
                    .active_roles_of(&signer)
                    .iter()
                    .any(|r| r.can_move_posts);
            if is_privileged {
                continue;
            }
            let count = counts.entry(signer).or_insert(0);
            *count += 1;
            if *count > MAX_NON_MODERATOR_PART_FLAGS {
                return Err(format!(
                    "member {signer} exceeded non-moderator continuation flag cap ({MAX_NON_MODERATOR_PART_FLAGS})"
                ));
            }
            non_mod_events.push((signer, flag.flag.created_at));
        }
        if let Some(member) = exceeding_member(
            non_mod_events.into_iter(),
            TOPIC_RATE_WINDOW_MS,
            MAX_TOPICS_PER_WINDOW,
        ) {
            return Err(format!(
                "too many continuation flags from {member} in the window"
            ));
        }
        Ok(())
    }

    /// Full verification of the page state.
    ///
    /// When `self.seal` is `Some`, entry verification takes O(1) hybrid sig + O(N)
    /// BLAKE3 instead of verifying every author and topic signature.
    pub fn verify(&self, params: &SectionParametersV1) -> Result<(), String> {
        if let Some(keys) = &self.owner_keys {
            verify_owner_keys_binding(keys, &params.owner)?;
        }
        if params.page > 0 && (!self.topic_pages.is_none() || !self.flags.is_empty()) {
            return Err("only page 0 can carry topic_pages or flags".to_string());
        }
        let Some(header) = &self.header else {
            if !self.ownership.is_empty()
                || !is_empty_admins(&self.admin)
                || self.seal.is_some()
                || !self.topic_pages.is_none()
                || !self.flags.is_empty()
                || !self.entries.is_empty()
                || !self.entry_edits.is_empty()
                || !self.author_keys.is_empty()
                || !self.authors.is_empty()
                || !self.invites.is_empty()
                || !self.roles.is_empty()
                || !self.role_assignments.is_empty()
            {
                return Err("uninitialized section page cannot carry records".to_string());
            }
            return Ok(());
        };

        let owner_keys = self
            .owner_keys
            .as_ref()
            .ok_or_else(|| "section page state is missing founding owner_keys".to_string())?;

        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };

        // Check sorted uniqueness of topic entries and flags.
        let mut seen_topics = HashSet::with_capacity(self.entries.len());
        let mut entry_authors = HashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            if !seen_topics.insert(entry.entry.topic_id) {
                return Err("duplicate topic entry in section page".to_string());
            }
            entry_authors.insert(entry.entry.author);
        }
        for (author_id, vk) in &self.author_keys {
            if MemberId::from(vk) != *author_id {
                return Err("author_keys entry does not match its member id".to_string());
            }
            if !entry_authors.contains(author_id) {
                return Err("author_keys contains unreferenced member".to_string());
            }
        }
        let max_entries = (header.header.page_size as usize).min(MAX_TOPICS_PER_PAGE);
        if self.entries.len() > max_entries {
            return Err("section page exceeds its signed page size".to_string());
        }
        if self.flags.len() > MAX_SECTION_FLAGS {
            return Err("section page exceeds maximum flag count".to_string());
        }
        let mut seen_flags = HashSet::with_capacity(self.flags.len());
        for flag in &self.flags {
            if !seen_flags.insert((flag.flag.topic_id, flag.flag.kind)) {
                return Err("duplicate topic flag in section page".to_string());
            }
        }

        if let Some(seal) = &self.seal {
            let admin_signers = self.retained_admin_signers(params);
            // Verify ownership state (transfers, deactivations, succession_votes)
            // and/or retained admin signer records whenever present.
            if !self.ownership.is_empty() {
                let board = self.verification_board();
                board.admin.verify(&board, &board_params)?;
                board.invites.verify(&board, &board_params)?;
                board.members.verify(&board, &board_params)?;
                self.verify_ownership(&board, &board_params)?;
                if !self.roles.is_empty() || !self.role_assignments.is_empty() {
                    return Err("sealed section page cannot retain roles".to_string());
                }
                let allowed_authors = self.ownership_closure_members(params);
                if self
                    .authors
                    .iter()
                    .any(|m| !allowed_authors.contains(&m.member.id()))
                {
                    return Err(
                        "sealed section page retains unreferenced author records".to_string()
                    );
                }
            } else if !self.authors.is_empty()
                || !self.invites.is_empty()
                || !self.roles.is_empty()
                || !self.role_assignments.is_empty()
                || (!is_empty_admins(&self.admin) && admin_signers.is_empty())
            {
                return Err(
                    "sealed section page must not carry duplicated authority records".to_string(),
                );
            } else if !is_empty_admins(&self.admin) {
                let board = self.verification_board();
                board.admin.verify(&board, &board_params)?;
            }

            header.verify_with_admins(params, owner_keys, &self.ownership, &self.admin)?;
            seal.verify_with_admins(
                params,
                owner_keys,
                &self.ownership,
                &self.admin,
                &self.entries,
            )?;

            if !self.topic_pages.is_none() || !self.flags.is_empty() {
                let board = self.verification_board();
                self.verify_topic_pages(params, &board)?;
                for flag in &self.flags {
                    self.verify_flag_against(params, owner_keys, &board, header, flag)?;
                }
                self.verify_part_flag_caps(params, &board)?;
            }

            // Verify any edits against the sealed original entries.
            let mut seen_edits = HashSet::with_capacity(self.entry_edits.len());
            for edit in &self.entry_edits {
                if !seen_edits.insert(edit.entry.topic_id) {
                    return Err("duplicate topic edit in sealed section page".to_string());
                }
                self.verify_sealed_edit(params, owner_keys, edit)?;
            }
            return Ok(());
        }

        // Unsealed path: no entry_edits allowed (edits update `entries` directly).
        if !self.entry_edits.is_empty() {
            return Err("unsealed section page must apply edits directly to entries".to_string());
        }

        let board = self.verification_board();
        board.admin.verify(&board, &board_params)?;
        if !self.ownership.is_empty() {
            self.verify_ownership(&board, &board_params)?;
        }
        if let Some(cfg) = &self.board_config {
            cfg.verify(&board, &board_params)?;
        }
        board.roles.verify(&board, &board_params)?;
        board.invites.verify(&board, &board_params)?;
        board.members.verify(&board, &board_params)?;
        for member in &self.authors {
            if member.member.invited_by == member.member.id() && member.member.join_proof.is_none() {
                if let Some(cred) = &member.member.open_join {
                    Self::verify_open_join_policy(
                        params,
                        member,
                        cred,
                        self.board_config.as_ref(),
                        self.grandfathered_proofs.get(&member.member.id()),
                    )?;
                }
            }
        }

        header.verify_with_admins(params, owner_keys, &self.ownership, &self.admin)?;
        self.verify_topic_pages(params, &board)?;

        for entry in &self.entries {
            self.verify_entry_against(params, owner_keys, &board, header, entry)?;
        }
        for flag in &self.flags {
            self.verify_flag_against(params, owner_keys, &board, header, flag)?;
        }
        self.verify_part_flag_caps(params, &board)?;
        if exceeding_member(
            self.entries
                .iter()
                .map(|entry| (entry.entry.author, entry.entry.created_at)),
            TOPIC_RATE_WINDOW_MS,
            MAX_TOPICS_PER_WINDOW,
        )
        .is_some()
        {
            return Err("topic creation rate limit exceeded".to_string());
        }
        Ok(())
    }

    fn verify_open_join_policy(
        params: &SectionParametersV1,
        member: &AuthorizedMember,
        cred: &crate::board_state::identity_proof::OpenJoinCredentialV1,
        board_config: Option<&AuthorizedConfigurationV1>,
        grandfathered_proof: Option<&crate::board_state::identity_proof::OpenJoinMerkleProofV1>,
    ) -> Result<(), String> {
        let cfg = &board_config
            .ok_or_else(|| {
                "open-join author on section page requires an owner-signed board_config snapshot"
                    .to_string()
            })?
            .configuration;
        let id = member.member.id();
        cred.verify_open_join_admission(&params.owner, &id, cfg, grandfathered_proof)?;
        Ok(())
    }

    fn verify_entry_against(
        &self,
        params: &SectionParametersV1,
        _owner_keys: &VerifyingKeySet,
        board: &ChatBoardStateV1,
        header: &AuthorizedSectionPageHeaderV1,
        entry: &AuthorizedTopicEntryV1,
    ) -> Result<(), String> {
        let value = &entry.entry;
        value.verify_basics()?;
        if value.created_at < 0 {
            return Err("topic entry timestamp cannot be negative".to_string());
        }
        if value.section != Some(params.section) {
            return Err("topic entry belongs to another section".to_string());
        }
        if value.section_chain != header.header.section_chain {
            return Err("topic entry section chain does not match page header".to_string());
        }
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        let at = system_time_from_ms(value.created_at);
        let current_owner_id = self.ownership.current_owner(&board_params);
        let owner_at = self.ownership.owner_at(&board_params, at);
        let is_owner_at = value.author == owner_at
            && !self.ownership.is_deactivated_at(&value.author, at);
        let author_key = if is_owner_at {
            self.ownership.owner_key_at(board, &board_params, at)?
        } else if value.author == current_owner_id {
            self.ownership.current_owner_key(board, &board_params)?
        } else {
            board
                .members
                .members
                .iter()
                .find(|m| m.member.id() == value.author)
                .map(|m| m.member.member_vk.clone())
                .ok_or("topic author is not a board member")?
        };
        if let Some(signer_key) = &entry.signer_key {
            if MemberId::from(signer_key) != value.author || *signer_key != author_key {
                return Err("topic entry signer key does not match the author".to_string());
            }
        }
        if let Some(signer) = entry.signer {
            if signer != value.author {
                return Err("topic entry signer is not the author".to_string());
            }
        }
        verify_struct(value, &entry.signature, &author_key)
            .map_err(|e| format!("invalid topic entry signature: {e}"))?;

        if !header.header.allowed_roles.is_empty()
            && value.author != current_owner_id
            && !is_owner_at
            && !is_board_admin(board, &value.author)
        {
            let allowed = board
                .roles
                .active_roles_of(&value.author)
                .iter()
                .any(|role| header.header.allowed_roles.contains(&role.id));
            if !allowed {
                return Err("topic author cannot post in this section".to_string());
            }
        }
        Ok(())
    }

    fn verify_sealed_edit(
        &self,
        params: &SectionParametersV1,
        owner_keys: &VerifyingKeySet,
        edit: &AuthorizedTopicEntryV1,
    ) -> Result<(), String> {
        edit.entry.verify_basics()?;
        let original = self
            .entries
            .iter()
            .find(|e| e.entry.topic_id == edit.entry.topic_id)
            .ok_or("topic edit targets a topic not on this sealed page")?;
        if edit.entry.author != original.entry.author {
            return Err("topic edit cannot change author".to_string());
        }
        if edit.entry.section != original.entry.section
            || edit.entry.section_chain != original.entry.section_chain
            || edit.entry.created_at != original.entry.created_at
            || edit.entry.header_hash != original.entry.header_hash
            || edit.entry.part != original.entry.part
        {
            return Err("topic edit cannot change immutable topic metadata".to_string());
        }
        if edit.entry.generation <= original.entry.generation {
            return Err("topic edit generation must exceed the sealed entry".to_string());
        }
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };
        let author_key = if let Some(vk) = &original.signer_key {
            if MemberId::from(vk) != original.entry.author {
                return Err("sealed entry signer key mismatch".to_string());
            }
            vk.clone()
        } else if let Some(vk) = self.author_keys.get(&original.entry.author) {
            if MemberId::from(vk) != original.entry.author {
                return Err("sealed entry author_keys mismatch".to_string());
            }
            vk.clone()
        } else if original.entry.author == board_params.owner_id() {
            owner_keys.clone()
        } else {
            let board = self.verification_board();
            let owner_at = self.ownership.owner_key_at(
                &board,
                &board_params,
                system_time_from_ms(original.entry.created_at),
            )?;
            if MemberId::from(&owner_at) == original.entry.author {
                owner_at
            } else {
                return Err("sealed entry lacks author key for edits".to_string());
            }
        };
        if let Some(signer_key) = &edit.signer_key {
            if *signer_key != author_key {
                return Err("topic edit signer key does not match original author".to_string());
            }
        }
        if let Some(signer) = edit.signer {
            if signer != original.entry.author {
                return Err("topic edit signer does not match original author".to_string());
            }
        }
        verify_struct(&edit.entry, &edit.signature, &author_key)
            .map_err(|e| format!("invalid topic edit signature: {e}"))
    }

    /// Apply an incremental delta atomically, verifying only newly arriving
    /// records on the unsealed hot path and compacting automatically on seal.
    pub fn apply_delta(
        &mut self,
        params: &SectionParametersV1,
        delta: &SectionPageDeltaV1,
    ) -> Result<(), String> {
        if params.page > 0 && (delta.topic_pages.is_some() || !delta.flags.is_empty()) {
            return Err("only page 0 can carry topic_pages or flags".to_string());
        }
        if delta.is_empty() {
            return Ok(());
        }

        let mut next = self.clone();
        let board_params = ChatBoardParametersV1 {
            owner: params.owner,
        };

        // 0. Merge founding owner_keys (immutable once set).
        merge_owner_keys(&mut next.owner_keys, &delta.owner_keys, &params.owner)?;
        let owner_keys = next
            .owner_keys
            .clone()
            .ok_or("section page delta requires founding owner_keys")?;

        // Merge any deduplicated author keys supplied in the delta.
        for (author_id, vk) in &delta.author_keys {
            if MemberId::from(vk) != *author_id {
                return Err("delta author_keys entry does not match its member id".to_string());
            }
            next.author_keys
                .entry(*author_id)
                .or_insert_with(|| vk.clone());
        }

        // 1. Merge ownership & admin if supplied (epoch-aware, deterministic).
        let mut ownership_or_admin_changed = false;
        if let Some(incoming_ownership) = &delta.ownership {
            if merge_ownership_into(&owner_keys, &mut next.ownership, incoming_ownership)? {
                ownership_or_admin_changed = true;
            }
        }
        if let Some(incoming_admin) = &delta.admin {
            if merge_admins_into(&mut next.admin, incoming_admin, &next.ownership) {
                ownership_or_admin_changed = true;
            }
        }

        if let Some(incoming_cfg) = &delta.board_config {
            let take = next.board_config.as_ref().is_none_or(|cur| {
                incoming_cfg.configuration.configuration_version
                    > cur.configuration.configuration_version
            });
            if take {
                let board = next.verification_board();
                incoming_cfg.verify(&board, &board_params)?;
                next.board_config = Some(incoming_cfg.clone());
            }
        }
        for (member_id, proof) in &delta.grandfathered_proofs {
            next.grandfathered_proofs
                .entry(*member_id)
                .or_insert_with(|| proof.clone());
        }

        // 2. Initialize or deterministically tie-break concurrent valid headers
        // (active signer + owner epoch + earliest `created_at` + lowest `sig_tie_hash`)
        // so concurrent page-creation merges converge while revoked/former signers
        // cannot replace or brick an existing page header.
        let mut header_changed = false;
        if let Some(incoming_header) = &delta.header {
            match &next.header {
                None => {
                    next.header = Some(incoming_header.clone());
                    header_changed = true;
                }
                Some(existing) if existing == incoming_header => {}
                Some(existing) => {
                    incoming_header.verify_with_admins(
                        params,
                        &owner_keys,
                        &next.ownership,
                        &next.admin,
                    )?;
                    if !is_active_section_signer(
                        &incoming_header.signer,
                        params,
                        &next.ownership,
                        &next.admin,
                    ) {
                        return Err(
                            "revoked admin or former owner cannot replace section page header"
                                .to_string(),
                        );
                    }
                    if next.seal.is_some()
                        && next.entries.len()
                            > (incoming_header.header.page_size as usize).min(MAX_TOPICS_PER_PAGE)
                    {
                        return Err(
                            "cannot replace sealed section page header with a smaller page_size"
                                .to_string(),
                        );
                    }
                    if header_wins_in(
                        incoming_header,
                        existing,
                        params,
                        &next.ownership,
                        &next.admin,
                    ) {
                        next.header = Some(incoming_header.clone());
                        header_changed = true;
                    }
                }
            }
        }
        let header = next
            .header
            .clone()
            .ok_or("section page delta requires an initialized header")?;

        // 3. Handle seal transition or already-sealed page.
        if let Some(incoming_seal) = &delta.seal {
            if !is_active_section_signer(
                &incoming_seal.signer,
                params,
                &next.ownership,
                &next.admin,
            ) {
                return Err(
                    "revoked admin or former owner cannot seal a section page".to_string(),
                );
            }
            let take_seal = match &next.seal {
                None => true,
                Some(existing) => {
                    seal_wins_in(incoming_seal, existing, params, &next.ownership, &next.admin)
                }
            };
            if take_seal {
                let local_entries = next.entries.clone();
                // Merge any entries carried with the seal delta (fast path when
                // local entries are a clean subset of the sealed snapshot).
                for entry in &delta.entries {
                    match next
                        .entries
                        .iter_mut()
                        .find(|e| e.entry.topic_id == entry.entry.topic_id)
                    {
                        Some(existing) => {
                            if entry_wins(entry, existing) {
                                *existing = entry.clone();
                            }
                        }
                        None => next.entries.push(entry.clone()),
                    }
                }
                sort_entries(&mut next.entries);

                // If the local unsealed peer (or losing concurrent seal) held
                // extra topics or higher-generation edits that diverge from the
                // winning seal's digest, adopt the exact sealed snapshot carried
                // by `delta.entries` and preserve any valid higher-gen local
                // edits as `entry_edits` after sealing.
                let merged_matches_seal = incoming_seal.seal.entry_count as usize
                    == next.entries.len()
                    && entries_digest(&next.entries).ok()
                        == Some(incoming_seal.seal.entries_digest);
                if !merged_matches_seal {
                    if incoming_seal.seal.entry_count == 0
                        && entries_digest(&[]).ok() == Some(incoming_seal.seal.entries_digest)
                    {
                        next.entries.clear();
                    } else if !delta.entries.is_empty() {
                        let mut sealed_snapshot: Vec<AuthorizedTopicEntryV1> = Vec::new();
                        for entry in &delta.entries {
                            match sealed_snapshot
                                .iter_mut()
                                .find(|e| e.entry.topic_id == entry.entry.topic_id)
                            {
                                Some(existing) => {
                                    if entry_wins(entry, existing) {
                                        *existing = entry.clone();
                                    }
                                }
                                None => sealed_snapshot.push(entry.clone()),
                            }
                        }
                        sort_entries(&mut sealed_snapshot);
                        if incoming_seal.seal.entry_count as usize == sealed_snapshot.len()
                            && entries_digest(&sealed_snapshot).ok()
                                == Some(incoming_seal.seal.entries_digest)
                        {
                            next.entries = sealed_snapshot;
                        }
                    }
                }

                // Merge any authors/invites needed for ownership verification if
                // ownership has records.
                for author in &delta.authors {
                    if !next
                        .authors
                        .iter()
                        .any(|m| m.member.id() == author.member.id())
                    {
                        next.authors.push(author.clone());
                    }
                }
                for token in &delta.invites {
                    if !next.invites.iter().any(|t| t.token.id == token.token.id) {
                        next.invites.push(token.clone());
                    }
                }
                let board = next.verification_board();
                if !next.admin.admins.is_empty()
                    || !next.admin.revoked.is_empty()
                    || !next.ownership.is_empty()
                {
                    board.admin.verify(&board, &board_params)?;
                    if !next.ownership.is_empty() {
                        board.invites.verify(&board, &board_params)?;
                        board.members.verify(&board, &board_params)?;
                        next.verify_ownership(&board, &board_params)?;
                    }
                }
                header.verify_with_admins(params, &owner_keys, &next.ownership, &next.admin)?;
                incoming_seal.verify_with_admins(
                    params,
                    &owner_keys,
                    &next.ownership,
                    &next.admin,
                    &next.entries,
                )?;
                next.apply_page0_manifest_delta(params, &owner_keys, &board, &header, delta, None)?;
                next.prune_orphaned_page0_flags(params);
                next.seal = Some(incoming_seal.clone());
                next.compact_for_seal(params);
                // Any higher-generation edit to a sealed entry survives sealing
                // as an `entry_edit` (matching `merge()`).
                for local_entry in &local_entries {
                    if next
                        .verify_sealed_edit(params, &owner_keys, local_entry)
                        .is_ok()
                    {
                        next.upsert_sealed_edit(local_entry.clone());
                    }
                }
            } else if ownership_or_admin_changed
                || header_changed
                || delta.topic_pages.is_some()
                || !delta.flags.is_empty()
            {
                if ownership_or_admin_changed && !next.ownership.is_empty() {
                    for author in &delta.authors {
                        if !next
                            .authors
                            .iter()
                            .any(|m| m.member.id() == author.member.id())
                        {
                            next.authors.push(author.clone());
                        }
                    }
                    for token in &delta.invites {
                        if !next.invites.iter().any(|t| t.token.id == token.token.id) {
                            next.invites.push(token.clone());
                        }
                    }
                }
                let board = next.verification_board();
                if ownership_or_admin_changed || header_changed {
                    board.admin.verify(&board, &board_params)?;
                    if !next.ownership.is_empty() {
                        board.invites.verify(&board, &board_params)?;
                        board.members.verify(&board, &board_params)?;
                        next.verify_ownership(&board, &board_params)?;
                    }
                    header.verify_with_admins(
                        params,
                        &owner_keys,
                        &next.ownership,
                        &next.admin,
                    )?;
                    if let Some(seal) = &next.seal {
                        seal.verify_with_admins(
                            params,
                            &owner_keys,
                            &next.ownership,
                            &next.admin,
                            &next.entries,
                        )?;
                    }
                    if params.page == 0 && next.verify_topic_pages(params, &board).is_err() {
                        next.topic_pages.0 = None;
                    }
                }
                if delta.topic_pages.is_some() || !delta.flags.is_empty() {
                    next.apply_page0_manifest_delta(
                        params,
                        &owner_keys,
                        &board,
                        &header,
                        delta,
                        None,
                    )?;
                    next.prune_orphaned_page0_flags(params);
                }
                next.compact_for_seal(params);
            }
            // Apply any edits included alongside or on top of the seal.
            for edit in &delta.entry_edits {
                next.verify_sealed_edit(params, &owner_keys, edit)?;
                next.upsert_sealed_edit(edit.clone());
            }
            let live_authors: HashSet<MemberId> =
                next.entries.iter().map(|e| e.entry.author).collect();
            next.author_keys.retain(|id, _| live_authors.contains(id));
            next.sort();
            *self = next;
            return Ok(());
        }

        if next.seal.is_some() {
            // Already sealed: entries are immutable, while `entry_edits`,
            // `ownership`/`admin`, `header` tie-breaks, and (on page 0)
            // `topic_pages`/`flags` remain updatable.
            let page0_meta_incoming = delta.topic_pages.is_some() || !delta.flags.is_empty();
            if ownership_or_admin_changed || page0_meta_incoming || header_changed {
                if !next.ownership.is_empty() {
                    for author in &delta.authors {
                        if !next
                            .authors
                            .iter()
                            .any(|m| m.member.id() == author.member.id())
                        {
                            next.authors.push(author.clone());
                        }
                    }
                    for token in &delta.invites {
                        if !next.invites.iter().any(|t| t.token.id == token.token.id) {
                            next.invites.push(token.clone());
                        }
                    }
                }
                let board = next.verification_board();
                if ownership_or_admin_changed || header_changed {
                    board.admin.verify(&board, &board_params)?;
                    if !next.ownership.is_empty() {
                        board.invites.verify(&board, &board_params)?;
                        board.members.verify(&board, &board_params)?;
                        next.verify_ownership(&board, &board_params)?;
                    }
                    header.verify_with_admins(params, &owner_keys, &next.ownership, &next.admin)?;
                    if let Some(seal) = &next.seal {
                        seal.verify_with_admins(
                            params,
                            &owner_keys,
                            &next.ownership,
                            &next.admin,
                            &next.entries,
                        )?;
                    }
                    if params.page == 0 && next.verify_topic_pages(params, &board).is_err() {
                        next.topic_pages.0 = None;
                    }
                }
                if page0_meta_incoming {
                    next.apply_page0_manifest_delta(
                        params,
                        &owner_keys,
                        &board,
                        &header,
                        delta,
                        None,
                    )?;
                    next.prune_orphaned_page0_flags(params);
                }
                next.compact_for_seal(params);
            }
            for entry in &delta.entries {
                let already_exact = next.entries.iter().any(|e| e == entry);
                if !already_exact {
                    return Err("cannot add or modify entries on a sealed section page".to_string());
                }
            }
            for edit in &delta.entry_edits {
                next.verify_sealed_edit(params, &owner_keys, edit)?;
                next.upsert_sealed_edit(edit.clone());
            }
            let live_authors: HashSet<MemberId> =
                next.entries.iter().map(|e| e.entry.author).collect();
            next.author_keys.retain(|id, _| live_authors.contains(id));
            next.sort();
            *self = next;
            return Ok(());
        }

        // 4. Unsealed hot path: merge and verify ONLY incoming records!
        if !delta.entry_edits.is_empty() {
            return Err("entry_edits are only valid on a sealed section page".to_string());
        }

        let mut new_invites = Vec::new();
        for token in &delta.invites {
            match next
                .invites
                .iter_mut()
                .find(|t| t.token.id == token.token.id)
            {
                Some(existing) => {
                    let take = token.token.generation > existing.token.generation
                        || (token.token.generation == existing.token.generation
                            && ((token.token.deleted && !existing.token.deleted)
                                || (token.token.deleted == existing.token.deleted
                                    && sig_tie_hash(&token.signature)
                                        < sig_tie_hash(&existing.signature))));
                    if take {
                        *existing = token.clone();
                        new_invites.push(token.clone());
                    }
                }
                None => {
                    next.invites.push(token.clone());
                    new_invites.push(token.clone());
                }
            }
        }
        let mut roles_changed = false;
        for role in &delta.roles {
            match next
                .roles
                .iter_mut()
                .find(|r| r.role.id == role.role.id)
            {
                Some(existing) => {
                    let take = role.role.generation > existing.role.generation
                        || (role.role.generation == existing.role.generation
                            && ((role.role.deleted && !existing.role.deleted)
                                || (role.role.deleted == existing.role.deleted
                                    && sig_tie_hash(&role.signature)
                                        < sig_tie_hash(&existing.signature))));
                    if take {
                        *existing = role.clone();
                        roles_changed = true;
                    }
                }
                None => {
                    next.roles.push(role.clone());
                    roles_changed = true;
                }
            }
        }
        for assignment in &delta.role_assignments {
            match next.role_assignments.iter_mut().find(|a| {
                a.assignment.role_id == assignment.assignment.role_id
                    && a.assignment.member_id == assignment.assignment.member_id
            }) {
                Some(existing) => {
                    let take = assignment.assignment.generation > existing.assignment.generation
                        || (assignment.assignment.generation == existing.assignment.generation
                            && ((assignment.assignment.revoked && !existing.assignment.revoked)
                                || (assignment.assignment.revoked == existing.assignment.revoked
                                    && sig_tie_hash(&assignment.signature)
                                        < sig_tie_hash(&existing.signature))));
                    if take {
                        *existing = assignment.clone();
                        roles_changed = true;
                    }
                }
                None => {
                    next.role_assignments.push(assignment.clone());
                    roles_changed = true;
                }
            }
        }

        let mut new_authors = Vec::new();
        for author in &delta.authors {
            if !next
                .authors
                .iter()
                .any(|m| m.member.id() == author.member.id())
            {
                next.authors.push(author.clone());
                new_authors.push(author.clone());
            }
        }

        let board = next.verification_board();

        if ownership_or_admin_changed || delta.header.is_some() {
            board.admin.verify(&board, &board_params)?;
            if !next.ownership.is_empty() {
                next.verify_ownership(&board, &board_params)?;
            }
            header.verify_with_admins(params, &owner_keys, &next.ownership, &next.admin)?;
        }
        if roles_changed || ownership_or_admin_changed {
            board.roles.verify(&board, &board_params)?;
        }
        if !new_invites.is_empty() || ownership_or_admin_changed || roles_changed {
            board.invites.verify(&board, &board_params)?;
        }
        if ownership_or_admin_changed {
            board.members.verify(&board, &board_params)?;
        }
        if !new_authors.is_empty() {
            let members_by_id = board.members.members_by_member_id();
            let owner_id = board_params.owner_id();
            let has_transferred = !board.ownership.transfers.is_empty();
            for member in &new_authors {
                if member.member.owner_member_id != owner_id {
                    return Err("Author belongs to a different board".to_string());
                }
                if member.member.id() == owner_id && !has_transferred {
                    return Err("Owner should not be included in the members list".to_string());
                }
                if identity_key_set_id(&member.member.member_vk) == board_params.owner
                    && !has_transferred
                {
                    return Err(
                        "Member cannot have the same verifying key as the board owner".to_string(),
                    );
                }
                if let Some(proof) = &member.member.join_proof {
                    MembersV1::verify_existing_token_join(member, proof, &board, &board_params)?;
                } else if member.member.invited_by == member.member.id() {
                    if let Some(open_join) = &member.member.open_join {
                        MembersV1::verify_existing_open_join(
                            member,
                            open_join,
                            &board,
                            &board_params,
                        )?;
                        Self::verify_open_join_policy(
                            params,
                            member,
                            open_join,
                            next.board_config.as_ref(),
                            next.grandfathered_proofs.get(&member.member.id()),
                        )?;
                    } else {
                        if !board.ownership.was_owner(&member.member.id()) {
                            return Err("Self-invitation detected".to_string());
                        }
                        member
                            .verify_signature(&member.member.member_vk)
                            .map_err(|e| format!("Invalid self-registration signature: {e}"))?;
                    }
                } else {
                    board.members.get_invite_chain_with_lookup(
                        member,
                        &board,
                        &board_params,
                        &members_by_id,
                    )?;
                    if let Some(cred) = &member.member.open_join {
                        MembersV1::verify_attached_credential_integrity(member, cred, &board)?;
                    }
                }
            }
            MembersV1::verify_unique_external_credentials(board.members.members.iter())?;
        }

        let mut pre_eviction_topics: HashSet<TopicId> =
            next.entries.iter().map(|e| e.entry.topic_id).collect();
        // If roles, ownership/admins, or header changed, prune any previously
        // stored entries/topic_pages/flags invalidated by the new authority/ACL
        // so persisted unsealed states always pass `verify()`.
        if roles_changed || ownership_or_admin_changed || header_changed {
            let mut existing_entries = std::mem::take(&mut next.entries);
            existing_entries.retain(|entry| {
                next.verify_entry_against(params, &owner_keys, &board, &header, entry)
                    .is_ok()
            });
            next.entries = existing_entries;
            if params.page == 0 {
                if next.verify_topic_pages(params, &board).is_err() {
                    next.topic_pages.0 = None;
                }
                let mut existing_flags = std::mem::take(&mut next.flags);
                existing_flags.retain(|flag| {
                    next.verify_flag_against(params, &owner_keys, &board, &header, flag)
                        .is_ok()
                });
                next.flags = existing_flags;
            }
        }

        let max_entries = (header.header.page_size as usize).min(MAX_TOPICS_PER_PAGE);
        let mut touched_authors = HashSet::new();
        for entry in &delta.entries {
            next.verify_entry_against(params, &owner_keys, &board, &header, entry)?;
            pre_eviction_topics.insert(entry.entry.topic_id);
            match next
                .entries
                .iter_mut()
                .find(|e| e.entry.topic_id == entry.entry.topic_id)
            {
                Some(existing) => {
                    if existing.entry.author != entry.entry.author {
                        return Err("topic entry update cannot change author".to_string());
                    }
                    if existing.entry.section != entry.entry.section
                        || existing.entry.section_chain != entry.entry.section_chain
                        || existing.entry.created_at != entry.entry.created_at
                        || existing.entry.header_hash != entry.entry.header_hash
                        || existing.entry.part != entry.entry.part
                    {
                        return Err(
                            "topic entry update cannot change immutable topic metadata".to_string(),
                        );
                    }
                    if entry_wins(entry, existing) {
                        *existing = entry.clone();
                        touched_authors.insert(entry.entry.author);
                    }
                }
                None => {
                    next.entries.push(entry.clone());
                    touched_authors.insert(entry.entry.author);
                }
            }
        }

        // Union-then-choose: deterministically enforce per-author rate limit and
        // page capacity instead of rejecting valid concurrent merges.
        if !touched_authors.is_empty() {
            let mut by_author: BTreeMap<MemberId, Vec<AuthorizedTopicEntryV1>> = BTreeMap::new();
            let mut kept_entries = Vec::with_capacity(next.entries.len());
            for entry in std::mem::take(&mut next.entries) {
                if touched_authors.contains(&entry.entry.author) {
                    by_author.entry(entry.entry.author).or_default().push(entry);
                } else {
                    kept_entries.push(entry);
                }
            }
            for mut list in by_author.into_values() {
                list.compact_sort_by_key(|entry| (entry.entry.created_at, entry.entry.topic_id));
                let mut accepted_times: Vec<i64> = Vec::new();
                for entry in list {
                    let t = entry.entry.created_at;
                    let in_window = accepted_times
                        .iter()
                        .filter(|&&prev| t.saturating_sub(prev) < TOPIC_RATE_WINDOW_MS)
                        .count();
                    if in_window < MAX_TOPICS_PER_WINDOW {
                        accepted_times.push(t);
                        kept_entries.push(entry);
                    }
                }
            }
            next.entries = kept_entries;
        }
        if next.entries.len() > max_entries {
            // Protect active owner/admin entries from eviction by non-privileged spam.
            next.entries.compact_sort_by_key(|entry| {
                let priv_author = is_active_section_signer(
                    &entry.entry.author,
                    params,
                    &next.ownership,
                    &next.admin,
                );
                (
                    Reverse(priv_author),
                    entry.entry.created_at,
                    entry.entry.topic_id,
                )
            });
            next.entries.truncate(max_entries);
        }
        let live_topics: HashSet<TopicId> =
            next.entries.iter().map(|e| e.entry.topic_id).collect();
        let evicted_topics: HashSet<TopicId> = pre_eviction_topics
            .difference(&live_topics)
            .copied()
            .collect();
        let live_authors: HashSet<MemberId> =
            next.entries.iter().map(|e| e.entry.author).collect();
        next.author_keys.retain(|id, _| live_authors.contains(id));

        // Apply page-0-only manifest updates (`topic_pages` and `flags`) after
        // entries are in place so flags targeting newly added entries verify,
        // and prune any flags targeting topics evicted by rate-limit/cap truncation
        // when no extra pages exist so persisted state always passes `validate_state`.
        next.apply_page0_manifest_delta(
            params,
            &owner_keys,
            &board,
            &header,
            delta,
            (!evicted_topics.is_empty()).then_some(&evicted_topics),
        )?;
        next.prune_orphaned_page0_flags(params);

        next.sort();
        *self = next;
        Ok(())
    }

    fn apply_page0_manifest_delta(
        &mut self,
        params: &SectionParametersV1,
        owner_keys: &VerifyingKeySet,
        board: &ChatBoardStateV1,
        header: &AuthorizedSectionPageHeaderV1,
        delta: &SectionPageDeltaV1,
        evicted_topics: Option<&HashSet<TopicId>>,
    ) -> Result<(), String> {
        if let Some(incoming_list) = &delta.topic_pages {
            if params.page > 0 {
                return Err("only page 0 can carry topic_pages".to_string());
            }
            if incoming_list.data.section != params.section {
                return Err("topic_pages belongs to another section".to_string());
            }
            let board_params = ChatBoardParametersV1 {
                owner: params.owner,
            };
            incoming_list.verify_against(board, &board_params)?;
            let take = match &self.topic_pages.0 {
                None => true,
                Some(existing) => topic_page_list_wins(incoming_list, existing),
            };
            if take {
                self.topic_pages.0 = Some(incoming_list.clone());
            }
        }
        let has_extra_pages = self
            .topic_pages
            .0
            .as_ref()
            .is_some_and(|list| !list.data.pages.is_empty());
        for flag in &delta.flags {
            if !has_extra_pages
                && evicted_topics.is_some_and(|evicted| evicted.contains(&flag.flag.topic_id))
            {
                // Flag targeted a valid topic that was deterministically evicted
                // during concurrent page truncation/rate-limiting: drop cleanly.
                continue;
            }
            self.verify_flag_against(params, owner_keys, board, header, flag)?;
            self.upsert_flag(flag.clone());
        }
        let (founding, current) = self.founding_and_current_owner();
        enforce_part_flag_caps(
            &mut self.flags,
            founding,
            current,
            &self.ownership,
            &self.admin,
            &self.roles,
            &self.role_assignments,
        );
        cap_flags(
            &mut self.flags,
            founding,
            current,
            &self.ownership,
            &self.admin,
            &self.roles,
            &self.role_assignments,
        );
        Ok(())
    }

    fn upsert_flag(&mut self, flag: AuthorizedTopicFlagV1) {
        match self.flags.iter_mut().find(|existing| {
            existing.flag.topic_id == flag.flag.topic_id && existing.flag.kind == flag.flag.kind
        }) {
            Some(existing) => {
                if flag_wins(&flag, existing) {
                    *existing = flag;
                }
            }
            None => self.flags.push(flag),
        }
    }

    fn upsert_sealed_edit(&mut self, edit: AuthorizedTopicEntryV1) {
        match self
            .entry_edits
            .iter_mut()
            .find(|e| e.entry.topic_id == edit.entry.topic_id)
        {
            Some(existing) => {
                if entry_wins(&edit, existing) {
                    *existing = edit;
                }
            }
            None => self.entry_edits.push(edit),
        }
    }

    /// Commutative, associative, idempotent merge of two verified states.
    pub fn merge(&mut self, params: &SectionParametersV1, other: &Self) -> Result<(), String> {
        if other.header.is_none() {
            return Ok(());
        }
        if self.header.is_none() {
            other.verify(params)?;
            *self = other.clone();
            self.sort();
            return Ok(());
        }

        let merge_page0_meta = |target: &mut Self, source: &Self| {
            if params.page != 0 {
                return;
            }
            let Some(header) = target.header.clone() else {
                return;
            };
            let Some(owner_keys) = target.owner_keys.clone() else {
                return;
            };
            let board = target.verification_board();
            let board_params = ChatBoardParametersV1 {
                owner: params.owner,
            };
            if let Some(incoming_list) = &source.topic_pages.0 {
                if incoming_list.data.section == params.section
                    && incoming_list.verify_against(&board, &board_params).is_ok()
                {
                    let take = match &target.topic_pages.0 {
                        None => true,
                        Some(existing) => topic_page_list_wins(incoming_list, existing),
                    };
                    if take {
                        target.topic_pages.0 = Some(incoming_list.clone());
                    }
                }
            }
            for flag in &source.flags {
                if target
                    .verify_flag_against(params, &owner_keys, &board, &header, flag)
                    .is_ok()
                {
                    target.upsert_flag(flag.clone());
                }
            }
            let (founding, current) = target.founding_and_current_owner();
            enforce_part_flag_caps(
                &mut target.flags,
                founding,
                current,
                &target.ownership,
                &target.admin,
                &target.roles,
                &target.role_assignments,
            );
            cap_flags(
                &mut target.flags,
                founding,
                current,
                &target.ownership,
                &target.admin,
                &target.roles,
                &target.role_assignments,
            );
            target.prune_orphaned_page0_flags(params);
        };

        let copy_ownership_closure = |candidate: &mut Self, source: &Self| {
            if !candidate.ownership.is_empty() {
                for author in &source.authors {
                    if !candidate
                        .authors
                        .iter()
                        .any(|m| m.member.id() == author.member.id())
                    {
                        candidate.authors.push(author.clone());
                    }
                }
                for token in &source.invites {
                    if !candidate
                        .invites
                        .iter()
                        .any(|t| t.token.id == token.token.id)
                    {
                        candidate.invites.push(token.clone());
                    }
                }
            }
        };

        let merge_sealed_metadata = |target: &mut Self, source: &Self| {
            let mut candidate = target.clone();
            let mut changed = candidate
                .owner_keys
                .clone()
                .and_then(|ok| {
                    merge_ownership_into(&ok, &mut candidate.ownership, &source.ownership).ok()
                })
                .unwrap_or(false);
            if merge_admins_into(&mut candidate.admin, &source.admin, &candidate.ownership) {
                changed = true;
            }
            if let (Some(our_h), Some(their_h)) = (&candidate.header, &source.header) {
                if their_h != our_h
                    && candidate.entries.len()
                        <= (their_h.header.page_size as usize).min(MAX_TOPICS_PER_PAGE)
                    && header_wins_in(
                        their_h,
                        our_h,
                        params,
                        &candidate.ownership,
                        &candidate.admin,
                    )
                {
                    candidate.header = Some(their_h.clone());
                    changed = true;
                }
            }
            if changed {
                copy_ownership_closure(&mut candidate, source);
                merge_page0_meta(&mut candidate, source);
                candidate.compact_for_seal(params);
                if candidate.verify(params).is_ok() {
                    *target = candidate;
                    return;
                }
            }
            merge_page0_meta(target, source);
            target.compact_for_seal(params);
        };

        match (&self.seal, &other.seal) {
            (Some(our_seal), Some(their_seal)) => {
                other.verify(params)?;
                let (mut winner, loser) = if seal_wins_in(
                    their_seal,
                    our_seal,
                    params,
                    &self.ownership,
                    &self.admin,
                ) {
                    (other.clone(), self.clone())
                } else {
                    (self.clone(), other.clone())
                };
                merge_sealed_metadata(&mut winner, &loser);
                if let Some(owner_keys) = winner.owner_keys.clone() {
                    for edit in &loser.entry_edits {
                        if winner.verify_sealed_edit(params, &owner_keys, edit).is_ok() {
                            winner.upsert_sealed_edit(edit.clone());
                        }
                    }
                }
                winner.sort();
                *self = winner;
                Ok(())
            }
            (None, Some(_)) => {
                other.verify(params)?;
                let mut merged = other.clone();
                merge_sealed_metadata(&mut merged, self);
                // Any higher-generation edit to a sealed entry survives sealing
                // as an entry_edit.
                if let Some(owner_keys) = merged.owner_keys.clone() {
                    for local_entry in &self.entries {
                        if merged
                            .verify_sealed_edit(params, &owner_keys, local_entry)
                            .is_ok()
                        {
                            merged.upsert_sealed_edit(local_entry.clone());
                        }
                    }
                }
                merged.sort();
                *self = merged;
                Ok(())
            }
            (Some(_), None) => {
                // Keep our canonical sealed state; preserve any valid edit,
                // newer admin/ownership, and page-0 topic_pages/flags.
                merge_sealed_metadata(self, other);
                if let Some(owner_keys) = self.owner_keys.clone() {
                    for their_entry in &other.entries {
                        if self
                            .verify_sealed_edit(params, &owner_keys, their_entry)
                            .is_ok()
                        {
                            self.upsert_sealed_edit(their_entry.clone());
                        }
                    }
                }
                self.sort();
                Ok(())
            }
            (None, None) => {
                let delta = SectionPageDeltaV1 {
                    owner_keys: other.owner_keys.clone(),
                    header: other.header.clone(),
                    ownership: (!other.ownership.is_empty()).then(|| other.ownership.clone()),
                    admin: (!is_empty_admins(&other.admin)).then(|| other.admin.clone()),
                    seal: None,
                    topic_pages: other.topic_pages.0.clone(),
                    flags: other.flags.clone(),
                    entries: other.entries.clone(),
                    entry_edits: Vec::new(),
                    author_keys: other.author_keys.clone(),
                    authors: other.authors.clone(),
                    invites: other.invites.clone(),
                    board_config: other.board_config.clone(),
                    grandfathered_proofs: other.grandfathered_proofs.clone(),
                    roles: other.roles.clone(),
                    role_assignments: other.role_assignments.clone(),
                };
                self.apply_delta(params, &delta)
            }
        }
    }

    pub fn summarize(&self) -> SectionPageSummaryV1 {
        use crate::board_state::rate_limit::system_time_ms;

        let entry_retention_ceiling = if self.seal.is_none() {
            self.header.as_ref().and_then(|header| {
                let max_entries = (header.header.page_size as usize).min(MAX_TOPICS_PER_PAGE);
                if max_entries > 0 && self.entries.len() >= max_entries {
                    self.entries
                        .iter()
                        .map(|e| (e.entry.created_at, e.entry.topic_id))
                        .max()
                } else {
                    None
                }
            })
        } else {
            None
        };
        let mut entry_author_timestamps = BTreeMap::new();
        if self.seal.is_none() {
            let mut by_author: BTreeMap<MemberId, Vec<i64>> = BTreeMap::new();
            for e in &self.entries {
                by_author
                    .entry(e.entry.author)
                    .or_default()
                    .push(e.entry.created_at);
            }
            for (author, mut times) in by_author {
                if times.len() >= MAX_TOPICS_PER_WINDOW {
                    times.compact_sort();
                    entry_author_timestamps.insert(author, times);
                }
            }
        }
        let (founding, current) = self.founding_and_current_owner();
        let flag_retention_floor = if self.flags.len() >= MAX_SECTION_FLAGS {
            self.flags
                .iter()
                .map(|f| {
                    let is_priv = is_privileged_flag_parts(
                        f,
                        founding,
                        current,
                        &self.ownership,
                        &self.admin,
                        &self.roles,
                        &self.role_assignments,
                    );
                    (is_priv, f.flag.created_at, f.flag.topic_id, f.flag.kind)
                })
                .min()
        } else {
            None
        };
        let mut part_by_member: BTreeMap<MemberId, Vec<&AuthorizedTopicFlagV1>> = BTreeMap::new();
        for f in &self.flags {
            if !is_privileged_flag_parts(
                f,
                founding,
                current,
                &self.ownership,
                &self.admin,
                &self.roles,
                &self.role_assignments,
            ) {
                if let Some(signer) = f.signer.or(founding) {
                    part_by_member.entry(signer).or_default().push(f);
                }
            }
        }
        let mut part_flag_member_floors = BTreeMap::new();
        let mut part_flag_member_timestamps = BTreeMap::new();
        for (member, list) in part_by_member {
            if list.len() >= MAX_NON_MODERATOR_PART_FLAGS {
                if let Some(floor) = list
                    .iter()
                    .map(|f| (f.flag.created_at, f.flag.topic_id, f.flag.kind))
                    .min()
                {
                    part_flag_member_floors.insert(member, floor);
                }
            }
            if list.len() >= MAX_TOPICS_PER_WINDOW {
                let mut times: Vec<i64> = list.iter().map(|f| f.flag.created_at).collect();
                times.compact_sort();
                part_flag_member_timestamps.insert(member, times);
            }
        }
        SectionPageSummaryV1 {
            has_owner_keys: self.owner_keys.is_some(),
            header: self
                .header
                .as_ref()
                .map(|h| (h.header.created_at, sig_tie_hash(&h.signature))),
            ownership_transfers: self.ownership.transfers.len(),
            ownership_transfer_sigs: self
                .ownership
                .transfers
                .iter()
                .map(|t| (t.transfer.generation, (t.transfer.digest(), sig_tie(&t.signature))))
                .collect(),
            ownership_deactivations: self
                .ownership
                .deactivations
                .iter()
                .map(|d| {
                    (
                        d.deactivation.member,
                        (d.deactivation.generation, sig_tie(&d.signature)),
                    )
                })
                .collect(),
            succession_votes: self
                .ownership
                .succession_votes
                .iter()
                .map(|v| {
                    (
                        (v.vote.generation, v.vote.voter),
                        (
                            system_time_ms(v.vote.signed_at),
                            v.vote.digest(),
                            sig_tie(&v.signature),
                        ),
                    )
                })
                .collect(),
            sealed_at: self.seal.as_ref().map(|s| s.seal.sealed_at),
            seal_sig_tie: self.seal.as_ref().map(|s| sig_tie(&s.signature)),
            entries_digest: entries_digest(&self.entries).ok(),
            topic_pages: self
                .topic_pages
                .0
                .as_ref()
                .map(|list| (list.data.updated_at, sig_tie_hash(&list.signature))),
            flags: self
                .flags
                .iter()
                .map(|f| {
                    (
                        (f.flag.topic_id, f.flag.kind),
                        (f.flag.generation, f.flag.value, f.digest()),
                    )
                })
                .collect(),
            flag_ties: self
                .flags
                .iter()
                .map(|f| ((f.flag.topic_id, f.flag.kind), sig_tie(&f.signature)))
                .collect(),
            flag_retention_floor,
            part_flag_member_floors,
            part_flag_member_timestamps,
            entries: self
                .entries
                .iter()
                .map(|e| (e.entry.topic_id, (e.entry.generation, e.digest())))
                .collect(),
            entry_ties: self
                .entries
                .iter()
                .map(|e| (e.entry.topic_id, sig_tie(&e.signature)))
                .collect(),
            entry_edits: self
                .entry_edits
                .iter()
                .map(|e| (e.entry.topic_id, (e.entry.generation, e.digest())))
                .collect(),
            entry_edit_ties: self
                .entry_edits
                .iter()
                .map(|e| (e.entry.topic_id, sig_tie(&e.signature)))
                .collect(),
            entry_retention_ceiling,
            entry_author_timestamps,
            author_keys: self.author_keys.keys().copied().collect(),
            authors: self.authors.iter().map(|m| m.member.id()).collect(),
            invites: self
                .invites
                .iter()
                .map(|t| {
                    (
                        t.token.id,
                        (t.token.generation, t.token.deleted, sig_tie(&t.signature)),
                    )
                })
                .collect(),
            admins: self
                .admin
                .admins
                .iter()
                .map(|a| {
                    (
                        a.admin.id(),
                        (
                            self.ownership.epoch_at(a.admin.signed_at) as u32,
                            a.admin.generation,
                            sig_tie(&a.signature),
                        ),
                    )
                })
                .collect(),
            revoked_admins: self
                .admin
                .revoked
                .iter()
                .map(|r| {
                    (
                        r.id(),
                        (
                            self.ownership.epoch_at(r.revocation.signed_at) as u32,
                            r.revocation.generation,
                            sig_tie(&r.signature),
                        ),
                    )
                })
                .collect(),
            board_config_version: self
                .board_config
                .as_ref()
                .map(|c| c.configuration.configuration_version),
            grandfathered_proofs: self.grandfathered_proofs.keys().copied().collect(),
            roles: self
                .roles
                .iter()
                .map(|r| {
                    (
                        r.role.id,
                        (r.role.generation, r.role.deleted, sig_tie(&r.signature)),
                    )
                })
                .collect(),
            role_assignments: self
                .role_assignments
                .iter()
                .map(|a| {
                    (
                        (a.assignment.role_id, a.assignment.member_id),
                        (
                            a.assignment.generation,
                            a.assignment.revoked,
                            sig_tie(&a.signature),
                        ),
                    )
                })
                .collect(),
        }
    }

    pub fn delta(&self, summary: &SectionPageSummaryV1) -> Option<SectionPageDeltaV1> {
        use crate::board_state::rate_limit::system_time_ms;

        let mut delta = SectionPageDeltaV1::default();
        if !summary.has_owner_keys {
            delta.owner_keys = self.owner_keys.clone();
        }
        if let Some(cfg) = &self.board_config {
            if summary
                .board_config_version
                .is_none_or(|peer_ver| cfg.configuration.configuration_version > peer_ver)
            {
                delta.board_config = Some(cfg.clone());
            }
        }
        for (id, proof) in &self.grandfathered_proofs {
            if !summary.grandfathered_proofs.contains(id) {
                delta.grandfathered_proofs.insert(*id, proof.clone());
            }
        }
        if let Some(header) = &self.header {
            let my_key = (header.header.created_at, sig_tie_hash(&header.signature));
            if summary.header.is_none_or(|peer_key| my_key < peer_key) {
                delta.header = Some(header.clone());
            }
        }
        let need_ownership = self.ownership.transfers.iter().any(|t| {
            summary
                .ownership_transfer_sigs
                .get(&t.transfer.generation)
                .is_none_or(|&(peer_dig, peer_tie)| {
                    (t.transfer.digest(), sig_tie(&t.signature)) < (peer_dig, peer_tie)
                })
        }) || self.ownership.transfers.len() > summary.ownership_transfers
            || self.ownership.deactivations.iter().any(|d| {
                let my_rank = (d.deactivation.generation, Reverse(sig_tie(&d.signature)));
                summary
                    .ownership_deactivations
                    .get(&d.deactivation.member)
                    .copied()
                    .is_none_or(|(peer_gen, peer_tie)| my_rank > (peer_gen, Reverse(peer_tie)))
            })
            || self.ownership.succession_votes.iter().any(|v| {
                let my_rank = (
                    system_time_ms(v.vote.signed_at),
                    Reverse(v.vote.digest()),
                    Reverse(sig_tie(&v.signature)),
                );
                summary
                    .succession_votes
                    .get(&(v.vote.generation, v.vote.voter))
                    .copied()
                    .is_none_or(|(peer_at, peer_dig, peer_tie)| {
                        my_rank > (peer_at, Reverse(peer_dig), Reverse(peer_tie))
                    })
            });
        if need_ownership && !self.ownership.is_empty() {
            delta.ownership = Some(self.ownership.clone());
        }

        if let Some(seal) = &self.seal {
            let my_tie = sig_tie(&seal.signature);
            let peer_wins_or_eq = summary.sealed_at.is_some_and(|ts| {
                ts > seal.seal.sealed_at
                    || (ts == seal.seal.sealed_at
                        && summary.seal_sig_tie.is_some_and(|tie| tie <= my_tie))
            });
            if !peer_wins_or_eq {
                delta.seal = Some(seal.clone());
            }
        }
        // True when the peer is already sealed and our delta will NOT replace its seal.
        let peer_stays_sealed = summary.sealed_at.is_some() && delta.seal.is_none();

        if let Some(list) = &self.topic_pages.0 {
            let my_tie = sig_tie_hash(&list.signature);
            let peer_up_to_date = matches!(
                summary.topic_pages,
                Some((prev_at, prev_tie))
                    if prev_at > list.data.updated_at
                        || (prev_at == list.data.updated_at && prev_tie <= my_tie)
            );
            if !peer_up_to_date {
                delta.topic_pages = Some(list.clone());
            }
        }

        // Compute entries & entry_edits BEFORE flags/admins so sealed peers never
        // receive entries or orphaned flags that would cause rejection or sync spin.
        if delta.seal.is_some() {
            let my_entries: HashMap<TopicId, (u64, i64, u64)> = self
                .entries
                .iter()
                .map(|e| {
                    (
                        e.entry.topic_id,
                        (e.entry.generation, e.digest(), sig_tie(&e.signature)),
                    )
                })
                .collect();
            let peer_has_extra_or_conflicting = summary.entries.iter().any(|(tid, &(gen, dig))| {
                let peer_tie = summary.entry_ties.get(tid).copied();
                match my_entries.get(tid).copied() {
                    None => true,
                    Some((my_gen, my_dig, my_tie)) => {
                        my_gen != gen || my_dig != dig || peer_tie.is_some_and(|t| t != my_tie)
                    }
                }
            });
            let peer_same_keys_different_digest = summary.entries.len() == self.entries.len()
                && !peer_has_extra_or_conflicting
                && summary
                    .entries_digest
                    .is_some_and(|peer_dig| entries_digest(&self.entries).ok() != Some(peer_dig));
            if peer_has_extra_or_conflicting || peer_same_keys_different_digest {
                // Peer has extra concurrent topics, a conflicting version, or a
                // byte-level digest mismatch: send the complete sealed snapshot so
                // `apply_delta` can replace entries and verify `entries_digest`.
                delta.entries = self.entries.clone();
            } else {
                // Peer holds an exact subset of our sealed entries: send only the
                // missing entries incrementally.
                delta.entries = self
                    .entries
                    .iter()
                    .filter(|e| !summary.entries.contains_key(&e.entry.topic_id))
                    .cloned()
                    .collect();
            }
        } else if !peer_stays_sealed {
            delta.entries = self
                .entries
                .iter()
                .filter(|e| match summary.entries.get(&e.entry.topic_id) {
                    None => {
                        if let Some((ceil_at, ceil_id)) = summary.entry_retention_ceiling {
                            if (e.entry.created_at, e.entry.topic_id) > (ceil_at, ceil_id) {
                                return false;
                            }
                        }
                        if let Some(times) = summary.entry_author_timestamps.get(&e.entry.author) {
                            let t = e.entry.created_at;
                            let prior_in_window = times
                                .iter()
                                .filter(|&&prev| {
                                    prev <= t && t.saturating_sub(prev) < TOPIC_RATE_WINDOW_MS
                                })
                                .count();
                            if prior_in_window >= MAX_TOPICS_PER_WINDOW {
                                return false;
                            }
                        }
                        true
                    }
                    Some(&(gen, digest)) => {
                        let my_dig = e.digest();
                        e.entry.generation > gen
                            || (e.entry.generation == gen
                                && (my_dig < digest
                                    || (my_dig == digest
                                        && summary
                                            .entry_ties
                                            .get(&e.entry.topic_id)
                                            .is_some_and(|&tie| sig_tie(&e.signature) < tie))))
                    }
                })
                .cloned()
                .collect();
        }

        delta.entry_edits = self
            .entry_edits
            .iter()
            .filter(|e| {
                if peer_stays_sealed && !summary.entries.contains_key(&e.entry.topic_id) {
                    return false;
                }
                match summary.entry_edits.get(&e.entry.topic_id) {
                    None => true,
                    Some(&(gen, digest)) => {
                        let my_dig = e.digest();
                        e.entry.generation > gen
                            || (e.entry.generation == gen
                                && (my_dig < digest
                                    || (my_dig == digest
                                        && summary
                                            .entry_edit_ties
                                            .get(&e.entry.topic_id)
                                            .is_some_and(|&tie| sig_tie(&e.signature) < tie))))
                    }
                }
            })
            .cloned()
            .collect();
        // When an unsealed peer syncs to an already-sealed peer, promote any
        // local higher-generation edits of sealed topics into `entry_edits`.
        if self.seal.is_none() && peer_stays_sealed {
            for e in &self.entries {
                if let Some(&(sealed_gen, _)) = summary.entries.get(&e.entry.topic_id) {
                    if e.entry.generation > sealed_gen {
                        let beats_existing_edit = match summary.entry_edits.get(&e.entry.topic_id) {
                            None => true,
                            Some(&(gen, digest)) => {
                                let my_dig = e.digest();
                                e.entry.generation > gen
                                    || (e.entry.generation == gen
                                        && (my_dig < digest
                                            || (my_dig == digest
                                                && summary
                                                    .entry_edit_ties
                                                    .get(&e.entry.topic_id)
                                                    .is_some_and(|&tie| {
                                                        sig_tie(&e.signature) < tie
                                                    }))))
                            }
                        };
                        if beats_existing_edit
                            && !delta
                                .entry_edits
                                .iter()
                                .any(|existing| existing.entry.topic_id == e.entry.topic_id)
                        {
                            delta.entry_edits.push(e.clone());
                        }
                    }
                }
            }
        }

        let (founding, current) = self.founding_and_current_owner();
        let peer_has_extra_pages =
            summary.topic_pages.is_some() || delta.topic_pages.is_some();
        let sent_entry_ids: HashSet<TopicId> =
            delta.entries.iter().map(|e| e.entry.topic_id).collect();
        delta.flags = self
            .flags
            .iter()
            .filter(|f| {
                if !peer_has_extra_pages
                    && !summary.entries.contains_key(&f.flag.topic_id)
                    && !sent_entry_ids.contains(&f.flag.topic_id)
                {
                    return false;
                }
                match summary.flags.get(&(f.flag.topic_id, f.flag.kind)) {
                    None => {
                        let is_priv = is_privileged_flag_parts(
                            f,
                            founding,
                            current,
                            &self.ownership,
                            &self.admin,
                            &self.roles,
                            &self.role_assignments,
                        );
                        if let Some(floor) = summary.flag_retention_floor {
                            let rank = (is_priv, f.flag.created_at, f.flag.topic_id, f.flag.kind);
                            if rank < floor {
                                return false;
                            }
                        }
                        if !is_priv {
                            if let Some(signer) = f.signer.or(founding) {
                                if let Some(&floor) = summary.part_flag_member_floors.get(&signer) {
                                    if (f.flag.created_at, f.flag.topic_id, f.flag.kind) < floor {
                                        return false;
                                    }
                                }
                                if let Some(times) =
                                    summary.part_flag_member_timestamps.get(&signer)
                                {
                                    let t = f.flag.created_at;
                                    let prior_in_window = times
                                        .iter()
                                        .filter(|&&prev| {
                                            prev <= t
                                                && t.saturating_sub(prev) < TOPIC_RATE_WINDOW_MS
                                        })
                                        .count();
                                    if prior_in_window >= MAX_TOPICS_PER_WINDOW {
                                        return false;
                                    }
                                }
                            }
                        }
                        true
                    }
                    Some(&(gen, val, digest)) => {
                        let my_dig = f.digest();
                        f.flag.generation > gen
                            || (f.flag.generation == gen && !f.flag.value && val)
                            || (f.flag.generation == gen
                                && f.flag.value == val
                                && (my_dig < digest
                                    || (my_dig == digest
                                        && summary
                                            .flag_ties
                                            .get(&(f.flag.topic_id, f.flag.kind))
                                            .is_some_and(|&tie| sig_tie(&f.signature) < tie))))
                    }
                }
            })
            .cloned()
            .collect();

        // Compute sealed ownership closure authors/invites BEFORE computing
        // `sealed_needed_admins` so admin signers of invite tokens are included.
        let mut sealed_invite_signers: HashSet<MemberId> = HashSet::new();
        if peer_stays_sealed {
            // Sealed peers drop unreferenced authors/invites/roles and only retain
            // ownership-closure records plus `author_keys` for their sealed entries.
            let sealed_authors: HashSet<MemberId> = self
                .entries
                .iter()
                .filter(|e| summary.entries.contains_key(&e.entry.topic_id))
                .map(|e| e.entry.author)
                .collect();
            delta.author_keys = self
                .author_keys
                .iter()
                .filter(|(id, _)| {
                    !summary.author_keys.contains(*id) && sealed_authors.contains(*id)
                })
                .map(|(id, vk)| (*id, vk.clone()))
                .collect();
            if delta.ownership.is_some() && !self.ownership.is_empty() {
                let needed_members = founding
                    .map(|owner_id| self.ownership_closure_members_for_owner(owner_id))
                    .unwrap_or_else(|| ownership_referenced_members(&self.ownership));
                let closure_authors: Vec<&AuthorizedMember> = self
                    .authors
                    .iter()
                    .filter(|m| needed_members.contains(&m.member.id()))
                    .collect();
                delta.authors = closure_authors
                    .iter()
                    .filter(|m| !summary.authors.contains(&m.member.id()))
                    .copied()
                    .cloned()
                    .collect();
                let needed_tokens: HashSet<[u8; 16]> = closure_authors
                    .iter()
                    .filter_map(|m| m.member.join_proof.as_ref().map(|p| p.token_id))
                    .collect();
                for token in &self.invites {
                    if needed_tokens.contains(&token.token.id) {
                        if let Some(signer) = token.signer {
                            sealed_invite_signers.insert(signer);
                        }
                        if !summary.invites.contains_key(&token.token.id) {
                            delta.invites.push(token.clone());
                        }
                    }
                }
            }
        } else {
            delta.author_keys = self
                .author_keys
                .iter()
                .filter(|(id, _)| !summary.author_keys.contains(*id))
                .map(|(id, vk)| (*id, vk.clone()))
                .collect();
            delta.authors = self
                .authors
                .iter()
                .filter(|m| !summary.authors.contains(&m.member.id()))
                .cloned()
                .collect();
            delta.invites = self
                .invites
                .iter()
                .filter(|t| match summary.invites.get(&t.token.id).copied() {
                    None => true,
                    Some((gen, deleted, tie)) => {
                        t.token.generation > gen
                            || (t.token.generation == gen
                                && ((t.token.deleted && !deleted)
                                    || (t.token.deleted == deleted
                                        && sig_tie(&t.signature) < tie)))
                    }
                })
                .cloned()
                .collect();
            delta.roles = self
                .roles
                .iter()
                .filter(|r| match summary.roles.get(&r.role.id).copied() {
                    None => true,
                    Some((gen, deleted, tie)) => {
                        r.role.generation > gen
                            || (r.role.generation == gen
                                && ((r.role.deleted && !deleted)
                                    || (r.role.deleted == deleted
                                        && sig_tie(&r.signature) < tie)))
                    }
                })
                .cloned()
                .collect();
            delta.role_assignments = self
                .role_assignments
                .iter()
                .filter(|a| {
                    match summary
                        .role_assignments
                        .get(&(a.assignment.role_id, a.assignment.member_id))
                        .copied()
                    {
                        None => true,
                        Some((gen, revoked, tie)) => {
                            a.assignment.generation > gen
                                || (a.assignment.generation == gen
                                    && ((a.assignment.revoked && !revoked)
                                        || (a.assignment.revoked == revoked
                                            && sig_tie(&a.signature) < tie)))
                        }
                    }
                })
                .cloned()
                .collect();
        }

        // Unified directional rank across BOTH `summary.admins` and `summary.revoked_admins`
        // so revocations and re-appointments never spin against each other.
        let peer_admin_rank = |id: &MemberId| -> Option<(u32, u64, bool, Reverse<u64>)> {
            let active = summary
                .admins
                .get(id)
                .copied()
                .map(|(epoch, gen, tie)| (epoch, gen, false, Reverse(tie)));
            let revoked = summary
                .revoked_admins
                .get(id)
                .copied()
                .map(|(epoch, gen, tie)| (epoch, gen, true, Reverse(tie)));
            match (active, revoked) {
                (Some(a), Some(r)) => Some(a.max(r)),
                (Some(a), None) => Some(a),
                (None, Some(r)) => Some(r),
                (None, None) => None,
            }
        };
        let sealed_needed_admins: HashSet<MemberId> = if peer_stays_sealed {
            let mut needed = sealed_invite_signers;
            if let Some(own) = &delta.ownership {
                needed.extend(ownership_referenced_members(own));
            }
            if let Some(h) = &delta.header {
                needed.insert(h.signer);
            }
            if let Some(list) = &delta.topic_pages {
                needed.insert(list.signer);
            }
            for f in &delta.flags {
                if let Some(s) = f.signer {
                    needed.insert(s);
                }
                if let Some(auth) = f.authority.as_deref() {
                    if let Some(a) = &auth.admin {
                        needed.insert(a.admin.id());
                    }
                    if let Some(grant) = &auth.grant {
                        if let Some(s) = grant.role.signer {
                            needed.insert(s);
                        }
                        if let Some(s) = grant.assignment.signer {
                            needed.insert(s);
                        }
                    }
                }
                for sec in &f.flag.destination_sections {
                    if let Some(s) = sec.signer {
                        needed.insert(s);
                    }
                }
            }
            needed
        } else {
            HashSet::new()
        };
        let missing_admins: Vec<_> = self
            .admin
            .admins
            .iter()
            .filter(|a| {
                let id = a.admin.id();
                let peer_rank = peer_admin_rank(&id);
                if peer_stays_sealed && peer_rank.is_none() && !sealed_needed_admins.contains(&id) {
                    return false;
                }
                let my_epoch = self.ownership.epoch_at(a.admin.signed_at) as u32;
                let my_rank = (my_epoch, a.admin.generation, false, Reverse(sig_tie(&a.signature)));
                peer_rank.is_none_or(|pr| my_rank > pr)
            })
            .cloned()
            .collect();
        let missing_revoked: Vec<_> = self
            .admin
            .revoked
            .iter()
            .filter(|r| {
                let id = r.id();
                let peer_rank = peer_admin_rank(&id);
                if peer_stays_sealed && peer_rank.is_none() && !sealed_needed_admins.contains(&id) {
                    return false;
                }
                let my_epoch = self.ownership.epoch_at(r.revocation.signed_at) as u32;
                let my_rank = (
                    my_epoch,
                    r.revocation.generation,
                    true,
                    Reverse(sig_tie(&r.signature)),
                );
                peer_rank.is_none_or(|pr| my_rank > pr)
            })
            .cloned()
            .collect();
        if !missing_admins.is_empty() || !missing_revoked.is_empty() {
            delta.admin = Some(AdminsV1 {
                admins: missing_admins,
                revoked: missing_revoked,
            });
        }

        if delta.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::privacy::PrivacyMode;
    use crate::board_state::member::Member;
    use crate::board_state::message::MessageId;
    use crate::board_state::privacy::SealedBytes;
    use crate::board_state::topics::TopicEntryV1;

    fn owner() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[1u8; 32])
    }

    fn member_sk(seed: u8) -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[seed; 32])
    }

    fn section_id() -> SectionId {
        MessageId::from_bytes([0x33u8; 32])
    }

    fn page_params(page: u32) -> SectionParametersV1 {
        SectionParametersV1 {
            owner: owner().key_set_id(),
            section: section_id(),
            page,
        }
    }

    fn make_member(sk: &ForaSigningKey) -> AuthorizedMember {
        let owner_sk = owner();
        let owner_id = owner_sk.member_id();
        AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        )
    }

    fn make_entry(
        author: &ForaSigningKey,
        topic_byte: u8,
        created_at: i64,
        generation: u64,
        title: &str,
    ) -> AuthorizedTopicEntryV1 {
        let mut id = [0u8; 32];
        id[0] = topic_byte;
        AuthorizedTopicEntryV1::new(
            TopicEntryV1 {
                topic_id: MessageId::from_bytes(id),
                part: 0,
                protocol_version: 1,
                author: author.member_id(),
                section: Some(section_id()),
                section_chain: vec![section_id()],
                title: SealedBytes::public(title.as_bytes().to_vec()),
                preview: SealedBytes::public(b"Preview".to_vec()),
                header_hash: [topic_byte.max(1); 32],
                created_at,
                generation,
            },
            author,
        )
    }

    fn make_open_page(page: u32, page_size: u32) -> SectionPageStateV1 {
        let owner_sk = owner();
        let header = AuthorizedSectionPageHeaderV1::new(
            SectionPageHeaderV1 {
                board: owner_sk.key_set_id(),
                section: section_id(),
                section_chain: vec![section_id()],
                page,
                page_size,
                allowed_roles: Vec::new(),
                created_at: 1_000,
            },
            &owner_sk,
        );
        SectionPageStateV1 {
            owner_keys: Some(owner_sk.verifying_key()),
            header: Some(header),
            ..Default::default()
        }
    }

    #[test]
    fn open_page_accepts_member_entries_and_rejects_outsider() {
        let params = page_params(1);
        let mut state = make_open_page(1, 2);
        state.verify(&params).unwrap();

        let alice = member_sk(2);
        let alice_member = make_member(&alice);
        let topic1 = make_entry(&alice, 1, 2_000, 1, "First");
        state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![alice_member],
                    entries: vec![topic1],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.authors.len(), 1);
        state.verify(&params).unwrap();

        // Outsider without a valid member record is rejected atomically.
        let outsider = member_sk(9);
        let bad = make_entry(&outsider, 2, 3_000, 1, "Spam");
        assert!(state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    entries: vec![bad],
                    ..Default::default()
                },
            )
            .is_err());
        assert_eq!(state.entries.len(), 1);
    }

    #[test]
    fn sealing_drops_authors_enforces_immutability_and_allows_author_edits() {
        let params = page_params(1);
        let mut state = make_open_page(1, 2);
        let alice = member_sk(2);
        let bob = member_sk(3);

        state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice), make_member(&bob)],
                    entries: vec![
                        make_entry(&alice, 1, 2_000, 1, "Alice topic"),
                        make_entry(&bob, 2, 3_000, 1, "Bob topic"),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.authors.len(), 2);

        // Seal page 1 as the owner.
        let seal =
            AuthorizedSectionPageSealV1::new(&params, &state.entries, &owner(), 5_000).unwrap();
        state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(state.is_sealed());
        assert!(state.authors.is_empty());
        assert!(state.invites.is_empty());
        assert!(state.roles.is_empty());
        state.verify(&params).unwrap();

        // Adding a new entry to a sealed page is rejected.
        let charlie = member_sk(4);
        assert!(state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    entries: vec![make_entry(&charlie, 3, 6_000, 1, "Too late")],
                    ..Default::default()
                },
            )
            .is_err());

        // Alice can still edit her sealed topic's title via `entry_edits`!
        let edited = make_entry(&alice, 1, 2_000, 2, "Alice edited");
        state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    entry_edits: vec![edited.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
        let effective = state.effective_entries();
        let found = effective
            .iter()
            .find(|e| e.entry.topic_id == edited.entry.topic_id)
            .unwrap();
        assert_eq!(found.entry.generation, 2);

        // Bob cannot spoof an edit to Alice's topic.
        let spoof = make_entry(&bob, 1, 2_000, 3, "Spoofed");
        assert!(state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    entry_edits: vec![spoof],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn incremental_summary_and_delta_sync_open_and_sealed_pages() {
        let params = page_params(1);
        let mut peer_a = make_open_page(1, 3);
        let mut peer_b = peer_a.clone();
        let alice = member_sk(2);
        let bob = member_sk(3);

        peer_a
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice)],
                    entries: vec![make_entry(&alice, 1, 2_000, 1, "T1")],
                    ..Default::default()
                },
            )
            .unwrap();

        // Peer B syncs incrementally from Peer A.
        let delta1 = peer_a.delta(&peer_b.summarize()).expect("delta expected");
        assert_eq!(delta1.entries.len(), 1);
        assert_eq!(delta1.authors.len(), 1);
        assert!(delta1.header.is_none());
        peer_b.apply_delta(&params, &delta1).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_a.delta(&peer_b.summarize()).is_none());

        // Peer A adds topic 2 and seals the page.
        peer_a
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&bob)],
                    entries: vec![make_entry(&bob, 2, 3_000, 1, "T2")],
                    ..Default::default()
                },
            )
            .unwrap();
        let seal =
            AuthorizedSectionPageSealV1::new(&params, &peer_a.entries, &owner(), 9_000).unwrap();
        peer_a
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                },
            )
            .unwrap();

        // Peer B receives only topic 2 + the seal, and compacts itself!
        let delta2 = peer_a.delta(&peer_b.summarize()).expect("seal delta");
        assert!(delta2.seal.is_some());
        assert_eq!(delta2.entries.len(), 1);
        assert!(delta2.authors.is_empty());
        peer_b.apply_delta(&params, &delta2).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_b.is_sealed());
        assert!(peer_b.authors.is_empty());
        assert!(peer_a.delta(&peer_b.summarize()).is_none());
    }

    #[test]
    fn an_active_admin_can_create_and_seal_a_compact_section_page() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};

        let admin_sk = ForaSigningKey::from_bytes(&[42u8; 32]);
        let alice = ForaSigningKey::from_bytes(&[2u8; 32]);
        let params = page_params(1);
        let admin_record = AuthorizedAdmin::new(
            Admin {
                member_id: admin_sk.member_id(),
                signed_at: system_time_from_ms(1),
                generation: 1,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner(),
        );
        let auth = AuthorityProof {
            admin: Some(admin_record.clone()),
            grant: None,
        };
        let header = AuthorizedSectionPageHeaderV1::new_with_authority(
            SectionPageHeaderV1 {
                board: owner().key_set_id(),
                section: params.section,
                section_chain: vec![params.section],
                page: 1,
                page_size: 80,
                allowed_roles: Vec::new(),
                created_at: 1_000,
            },
            &admin_sk,
            Some(auth.clone()),
        );
        let mut page = SectionPageStateV1 {
            owner_keys: Some(owner().verifying_key()),
            header: Some(header),
            admin: AdminsV1 {
                admins: vec![admin_record],
                revoked: Vec::new(),
            },
            ..Default::default()
        };
        page.verify(&params)
            .expect("active admin can open a compact section page");

        page.apply_delta(
            &params,
            &SectionPageDeltaV1 {
                authors: vec![make_member(&alice)],
                entries: vec![make_entry(&alice, 1, 2_000, 1, "Topic 1")],
                ..Default::default()
            },
        )
        .unwrap();

        let seal = AuthorizedSectionPageSealV1::new_with_authority(
            &params,
            &page.entries,
            &admin_sk,
            Some(auth),
            5_000,
        )
        .unwrap();
        page.apply_delta(
            &params,
            &SectionPageDeltaV1 {
                seal: Some(seal),
                ..Default::default()
            },
        )
        .expect("active admin can seal a compact section page");
        assert!(page.is_sealed());
        assert!(page.authors.is_empty());
        assert_eq!(page.admin.admins.len(), 1);
        page.verify(&params).unwrap();
    }

    #[test]
    fn section_page_total_merge_when_union_crosses_page_size_and_propagates_ownership_updates() {
        use crate::board_state::ownership::{
            AuthorizedKeyDeactivation, AuthorizedSuccessionVoteV1, KeyDeactivationV1,
            SuccessionVoteV1,
        };

        let params = page_params(1);
        let alice = ForaSigningKey::from_bytes(&[2u8; 32]);
        let bob = ForaSigningKey::from_bytes(&[3u8; 32]);

        let header = AuthorizedSectionPageHeaderV1::new(
            SectionPageHeaderV1 {
                board: owner().key_set_id(),
                section: params.section,
                section_chain: vec![params.section],
                page: 1,
                page_size: 2,
                allowed_roles: Vec::new(),
                created_at: 1_000,
            },
            &owner(),
        );
        let base = SectionPageStateV1 {
            owner_keys: Some(owner().verifying_key()),
            header: Some(header),
            ..Default::default()
        };

        let mut peer_a = base.clone();
        peer_a
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice)],
                    entries: vec![
                        make_entry(&alice, 1, 2_000, 1, "A1"),
                        make_entry(&alice, 2, 4_000, 1, "A2"),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();

        let mut peer_b = base.clone();
        peer_b
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&bob)],
                    entries: vec![
                        make_entry(&bob, 3, 3_000, 1, "B1"),
                        make_entry(&bob, 4, 5_000, 1, "B2"),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();

        // Both peers are valid and at page_size=2; union has 4 topics.
        // Total merge must deterministically keep the 2 earliest topics and converge!
        let mut ab = peer_a.clone();
        ab.merge(&params, &peer_b).unwrap();
        let mut ba = peer_b.clone();
        ba.merge(&params, &peer_a).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.entries.len(), 2);
        assert_eq!(ab.entries[0].entry.created_at, 2_000);
        assert_eq!(ab.entries[1].entry.created_at, 3_000);
        ab.verify(&params).unwrap();

        // Retention ceiling in summary stops peer_b from re-sending its evicted 5_000 topic.
        let sum_ab = ab.summarize();
        assert_eq!(
            sum_ab.entry_retention_ceiling.map(|(ts, _)| ts),
            Some(3_000)
        );
        assert!(peer_b.delta(&sum_ab).is_none());

        // Ownership deactivations & succession votes propagate via SectionPageSummaryV1 + delta!
        let mut with_deact = ab.clone();
        let deact = AuthorizedKeyDeactivation::new(
            KeyDeactivationV1 {
                member: MemberId::from(&owner().verifying_key()),
                key: owner().verifying_key(),
                generation: 1,
                deactivated_at: system_time_from_ms(9_000),
            },
            &owner(),
        );
        let vote = AuthorizedSuccessionVoteV1::new(
            SuccessionVoteV1 {
                from: MemberId::from(&owner().verifying_key()),
                to: MemberId::from(&alice.verifying_key()),
                to_key: alice.verifying_key(),
                generation: 1,
                voter: MemberId::from(&owner().verifying_key()),
                voter_key: owner().verifying_key(),
                signed_at: system_time_from_ms(8_000),
            },
            &owner(),
        );
        with_deact.ownership.deactivations.push(deact);
        with_deact.ownership.succession_votes.push(vote);
        let sum_with = with_deact.summarize();
        assert_eq!(sum_with.ownership_deactivations.len(), 1);
        assert_eq!(sum_with.succession_votes.len(), 1);
        let delta_own = with_deact
            .delta(&ab.summarize())
            .expect("deactivation and succession vote must be included in delta");
        let own = delta_own.ownership.expect("ownership delta");
        assert_eq!(own.deactivations.len(), 1);
        assert_eq!(own.succession_votes.len(), 1);
    }

    #[test]
    fn extra_section_page_accepts_open_join_author() {
        use crate::board_state::identity_proof::{grind_identity_pow_sync, OpenJoinCredentialV1};
        use crate::board_state::member::Member;
        use crate::board_state::message::MessageId;
        use crate::board_state::privacy::SealedBytes;
        use crate::board_state::topics::{AuthorizedTopicEntryV1, TopicEntryV1};

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let alice_sk = ForaSigningKey::from_bytes(&[7u8; 32]);
        let owner_id = owner_sk.member_id();
        let alice_id = alice_sk.member_id();
        let section = MessageId::from_bytes([0x44u8; 32]);
        let params = SectionParametersV1 {
            owner: owner_sk.key_set_id(),
            section,
            page: 1,
        };

        let mut page = SectionPageStateV1 {
            owner_keys: Some(owner_sk.verifying_key()),
            header: Some(AuthorizedSectionPageHeaderV1::new(
                SectionPageHeaderV1 {
                    board: owner_sk.key_set_id(),
                    section,
                    section_chain: vec![section],
                    page: 1,
                    page_size: 10,
                    allowed_roles: Vec::new(),
                    created_at: 1_000,
                },
                &owner_sk,
            )),
            ..Default::default()
        };
        page.verify(&params).unwrap();

        let open_join_alice = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: alice_id,
                member_vk: alice_sk.verifying_key(),
                join_proof: None,
                open_join: Some(OpenJoinCredentialV1 {
                    pow: Some(grind_identity_pow_sync(&alice_id, 4)),
                    viso: None,
                    ghostkey: None,
                    joined_at: 1_500,
                    ..Default::default()
                }),
            },
            &alice_sk,
        );
        let topic = AuthorizedTopicEntryV1::new(
            TopicEntryV1 {
                topic_id: MessageId::from_bytes([0x55u8; 32]),
                part: 0,
                protocol_version: 1,
                author: alice_id,
                section: Some(section),
                section_chain: vec![section],
                title: SealedBytes::public(b"Open join post".to_vec()),
                preview: SealedBytes::public(b"Hello".to_vec()),
                header_hash: [0x66u8; 32],
                created_at: 2_000,
                generation: 1,
            },
            &alice_sk,
        );

        // Without an owner-signed board_config proving open_join_enabled, open-join
        // authors must be rejected (prevents unauthenticated posts on private boards).
        assert!(
            page.apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![open_join_alice.clone()],
                    entries: vec![topic.clone()],
                    ..Default::default()
                },
            )
            .is_err(),
            "open-join author without board_config must be rejected"
        );

        let open_cfg = crate::board_state::configuration::Configuration {
            owner_member_id: MemberId::from(&owner_sk.verifying_key()),
            privacy_mode: PrivacyMode::Public,
            open_join_enabled: true,
            min_identity_pow_bits: 0,
            configuration_version: 1,
            ..Default::default()
        };
        let auth_cfg = AuthorizedConfigurationV1::new(open_cfg, &owner_sk);

        page.apply_delta(
            &params,
            &SectionPageDeltaV1 {
                board_config: Some(auth_cfg),
                authors: vec![open_join_alice],
                entries: vec![topic],
                ..Default::default()
            },
        )
        .expect("extra section page accepts open-join author delta with board_config");
        assert_eq!(page.entries.len(), 1);
        page.verify(&params)
            .expect("extra section page verifies with open-join author");
    }

    #[test]
    fn page_zero_supports_entries_topic_pages_flags_and_post_seal_updates() {
        use crate::board_state::member_shards::MemberProofV1;
        use crate::board_state::topics::TopicFlagV1;

        let owner_sk = owner();
        let alice = member_sk(2);
        let owner_id = MemberId::from(&owner_sk.verifying_key());
        let alice_id = MemberId::from(&alice.verifying_key());
        let params = page_params(0);
        let mut page0 = make_open_page(0, 2);
        page0.verify(&params).expect("empty page 0 verifies");

        let alice_member = make_member(&alice);
        let topic1 = make_entry(&alice, 1, 2_000, 1, "Page 0 Topic 1");
        let topic1_id = topic1.entry.topic_id;
        let pin_flag_val = TopicFlagV1 {
            topic_id: topic1_id,
            kind: TopicFlagKind::Pinned,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section_id()],
            generation: 1,
            created_at: 3_000,
        };
        let pin_flag = AuthorizedTopicFlagV1 {
            signature: sign_struct(&pin_flag_val, &owner_sk),
            flag: pin_flag_val,
            signer: Some(owner_id),
            signer_key: Some(owner_sk.verifying_key()),
            authority: None,
            proof: None,
        };
        let pages_v1 = AuthorizedTopicPageListV1::new(section_id(), vec![1], 2, &owner_sk, 4_000);

        page0
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![alice_member.clone()],
                    entries: vec![topic1.clone()],
                    topic_pages: Some(pages_v1.clone()),
                    flags: vec![pin_flag.clone()],
                    ..Default::default()
                },
            )
            .expect("page 0 accepts entries, topic_pages, and flags");
        page0.verify(&params).expect("populated page 0 verifies");
        assert_eq!(page0.entries.len(), 1);
        assert_eq!(page0.flags.len(), 1);
        assert_eq!(page0.topic_pages.pages(), vec![0, 1]);

        // Seal page 0: entries become immutable and authors are compacted away,
        // while topic_pages and flags remain intact and updatable!
        let seal =
            AuthorizedSectionPageSealV1::new(&params, &page0.entries, &owner_sk, 5_000).unwrap();
        page0
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                },
            )
            .expect("page 0 seals cleanly");
        assert!(page0.is_sealed());
        assert!(page0.authors.is_empty());
        assert_eq!(page0.flags.len(), 1);
        assert_eq!(page0.topic_pages.pages(), vec![0, 1]);
        page0.verify(&params).expect("sealed page 0 verifies");

        // After sealing page 0, owner can still add page 2 to topic_pages AND
        // pin a topic living on page 2, and a non-owner member can post a Part
        // continuation flag using a standalone MemberProofV1!
        let pages_v2 =
            AuthorizedTopicPageListV1::new(section_id(), vec![1, 2], 2, &owner_sk, 6_000);
        let remote_topic = MessageId::from_bytes([0x88u8; 32]);
        let remote_pin_val = TopicFlagV1 {
            topic_id: remote_topic,
            kind: TopicFlagKind::Pinned,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section_id()],
            generation: 1,
            created_at: 6_500,
        };
        let remote_pin = AuthorizedTopicFlagV1 {
            signature: sign_struct(&remote_pin_val, &owner_sk),
            flag: remote_pin_val,
            signer: Some(owner_id),
            signer_key: Some(owner_sk.verifying_key()),
            authority: None,
            proof: None,
        };
        let part_val = TopicFlagV1 {
            topic_id: topic1_id,
            kind: TopicFlagKind::Part,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: Some(1),
            scope_chain: vec![section_id()],
            generation: 1,
            created_at: 7_000,
        };
        let alice_proof = MemberProofV1 {
            ownership_transfers: Vec::new(),
            membership: Some(Box::new(
                crate::board_state::member_shards::MemberShardEntryV1 {
                    member: alice_member,
                    invite_chain: Vec::new(),
                    invite_token: None,
                    ownership_transfers: Vec::new(),
                    board_config: None,
                grandfathered_proof: None,
                },
            )),
        };
        let part_flag = AuthorizedTopicFlagV1 {
            signature: sign_struct(&part_val, &alice),
            flag: part_val,
            signer: Some(alice_id),
            signer_key: Some(alice.verifying_key()),
            authority: None,
            proof: Some(Box::new(alice_proof)),
        };

        page0
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    topic_pages: Some(pages_v2),
                    flags: vec![remote_pin, part_flag],
                    ..Default::default()
                },
            )
            .expect("sealed page 0 accepts topic_pages and flags updates");
        page0.verify(&params).expect("updated sealed page 0 verifies");
        assert_eq!(page0.topic_pages.pages(), vec![0, 1, 2]);
        assert_eq!(page0.flags.len(), 3);

        // Incremental sync from empty peer converges identically.
        let mut peer = SectionPageStateV1::default();
        let sync_delta = page0.delta(&peer.summarize()).expect("sync delta");
        peer.apply_delta(&params, &sync_delta).unwrap();
        assert_eq!(peer, page0);
        assert!(page0.delta(&peer.summarize()).is_none());
    }

    #[test]
    fn extra_page_rejects_topic_pages_and_flags() {
        use crate::board_state::topics::TopicFlagV1;

        let owner_sk = owner();
        let owner_id = MemberId::from(&owner_sk.verifying_key());
        let params = page_params(1);
        let mut page1 = make_open_page(1, 2);

        let pages = AuthorizedTopicPageListV1::new(section_id(), vec![1], 2, &owner_sk, 4_000);
        assert!(page1
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    topic_pages: Some(pages.clone()),
                    ..Default::default()
                },
            )
            .is_err());

        let flag_val = TopicFlagV1 {
            topic_id: MessageId::from_bytes([0x11u8; 32]),
            kind: TopicFlagKind::Pinned,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section_id()],
            generation: 1,
            created_at: 5_000,
        };
        let flag = AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag_val, &owner_sk),
            flag: flag_val,
            signer: Some(owner_id),
            signer_key: Some(owner_sk.verifying_key()),
            authority: None,
            proof: None,
        };
        assert!(page1
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    flags: vec![flag.clone()],
                    ..Default::default()
                },
            )
            .is_err());

        page1.topic_pages = TopicPageListV1(Some(pages));
        assert!(page1.verify(&params).is_err());
        page1.topic_pages = TopicPageListV1::default();
        page1.flags.push(flag);
        assert!(page1.verify(&params).is_err());
    }

    #[test]
    fn forged_deactivation_or_succession_vote_without_transfers_is_rejected() {
        use crate::board_state::ownership::{
            AuthorizedKeyDeactivation, AuthorizedSuccessionVoteV1, KeyDeactivationV1,
            SuccessionVoteV1,
        };

        let owner_sk = owner();
        let attacker = member_sk(9);
        let params = page_params(1);
        let mut page = make_open_page(1, 2);

        let forged_deact = AuthorizedKeyDeactivation {
            deactivation: KeyDeactivationV1 {
                member: owner_sk.member_id(),
                key: owner_sk.verifying_key(),
                generation: 1,
                deactivated_at: system_time_from_ms(2_000),
            },
            signature: attacker.sign_governance_cbor(
                crate::crypto::SIGNING_DOMAIN_GOVERNANCE,
                &KeyDeactivationV1 {
                    member: owner_sk.member_id(),
                    key: owner_sk.verifying_key(),
                    generation: 1,
                    deactivated_at: system_time_from_ms(2_000),
                },
            ),
        };
        let forged_vote = AuthorizedSuccessionVoteV1::new(
            SuccessionVoteV1 {
                from: owner_sk.member_id(),
                to: attacker.member_id(),
                to_key: attacker.verifying_key(),
                generation: 1,
                voter: attacker.member_id(),
                voter_key: attacker.verifying_key(),
                signed_at: system_time_from_ms(2_000),
            },
            &attacker,
        );

        // Unsealed apply_delta & verify must reject forged deactivation/vote even with no transfers.
        assert!(page
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    ownership: Some(OwnershipV1 {
                        transfers: Vec::new(),
                        deactivations: vec![forged_deact.clone()],
                        succession_votes: Vec::new(),
                    }),
                    ..Default::default()
                },
            )
            .is_err());
        assert!(page
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    ownership: Some(OwnershipV1 {
                        transfers: Vec::new(),
                        deactivations: Vec::new(),
                        succession_votes: vec![forged_vote.clone()],
                    }),
                    ..Default::default()
                },
            )
            .is_err());

        let mut bad_unsealed = page.clone();
        bad_unsealed.ownership.deactivations.push(forged_deact.clone());
        assert!(bad_unsealed.verify(&params).is_err());

        let mut bad_unsealed_vote = page.clone();
        bad_unsealed_vote.ownership.succession_votes.push(forged_vote.clone());
        assert!(bad_unsealed_vote.verify(&params).is_err());

        // Sealed verify & apply_delta must also reject forged deactivation/vote with no transfers.
        let seal = AuthorizedSectionPageSealV1::new(&params, &page.entries, &owner_sk, 5_000).unwrap();
        page.apply_delta(
            &params,
            &SectionPageDeltaV1 {
                seal: Some(seal),
                ..Default::default()
            },
        )
        .unwrap();
        let mut bad_sealed = page.clone();
        bad_sealed.ownership.deactivations.push(forged_deact);
        assert!(bad_sealed.verify(&params).is_err());

        let mut bad_sealed_vote = page;
        bad_sealed_vote.ownership.succession_votes.push(forged_vote);
        assert!(bad_sealed_vote.verify(&params).is_err());
    }

    #[test]
    fn part_flags_are_capped_and_moderator_flags_win_priority() {
        use crate::board_state::topics::TopicFlagV1;

        let owner_sk = owner();
        let alice = member_sk(2);
        let owner_id = owner_sk.member_id();
        let alice_id = alice.member_id();
        let params = page_params(0);
        let mut page0 = make_open_page(0, 10);

        // Give page0 an extra page so flags targeting remote topics verify.
        let pages = AuthorizedTopicPageListV1::new(section_id(), vec![1], 10, &owner_sk, 2_000);
        page0
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice)],
                    topic_pages: Some(pages),
                    ..Default::default()
                },
            )
            .unwrap();

        // Owner pins an older topic (created_at = 100); Alice submits > MAX_NON_MODERATOR_PART_FLAGS
        // continuation flags spaced across rate windows.
        let pin_val = TopicFlagV1 {
            topic_id: MessageId::from_bytes([0xFFu8; 32]),
            kind: TopicFlagKind::Pinned,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section_id()],
            generation: 1,
            created_at: 100,
        };
        let pin_flag = AuthorizedTopicFlagV1 {
            signature: sign_struct(&pin_val, &owner_sk),
            flag: pin_val,
            signer: Some(owner_id),
            signer_key: Some(owner_sk.verifying_key()),
            authority: None,
            proof: None,
        };
        let mut flags = vec![pin_flag.clone()];
        for i in 0..(MAX_NON_MODERATOR_PART_FLAGS + 5) {
            let mut tid = [0u8; 32];
            tid[0] = (i & 0xff) as u8;
            tid[1] = 1;
            let val = TopicFlagV1 {
                topic_id: MessageId::from_bytes(tid),
                kind: TopicFlagKind::Part,
                value: true,
                destination: None,
                section: None,
                section_chain: Vec::new(),
                destination_sections: Vec::new(),
                part: Some(1),
                scope_chain: vec![section_id()],
                generation: 1,
                created_at: 10_000 + (i as i64) * (TOPIC_RATE_WINDOW_MS + 1_000),
            };
            flags.push(AuthorizedTopicFlagV1 {
                signature: sign_struct(&val, &alice),
                flag: val,
                signer: Some(alice_id),
                signer_key: Some(alice.verifying_key()),
                authority: None,
                proof: None,
            });
        }
        page0
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    flags,
                    ..Default::default()
                },
            )
            .unwrap();
        // 1 owner pin + at most MAX_NON_MODERATOR_PART_FLAGS from Alice.
        assert_eq!(page0.flags.len(), 1 + MAX_NON_MODERATOR_PART_FLAGS);
        assert!(page0.flags.iter().any(|f| f.flag.kind == TopicFlagKind::Pinned));
        page0.verify(&params).unwrap();

        // Raw over-cap non-mod Part flags must be rejected by verify().
        let extra_val = TopicFlagV1 {
            topic_id: MessageId::from_bytes([0xFEu8; 32]),
            kind: TopicFlagKind::Part,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: Some(1),
            scope_chain: vec![section_id()],
            generation: 1,
            created_at: 999_999_999,
        };
        let mut bad = page0.clone();
        bad.flags.push(AuthorizedTopicFlagV1 {
            signature: sign_struct(&extra_val, &alice),
            flag: extra_val,
            signer: Some(alice_id),
            signer_key: Some(alice.verifying_key()),
            authority: None,
            proof: None,
        });
        assert!(bad.verify(&params).is_err());

        // cap_flags preserves moderator flags even when older than newer Part flags.
        let mut mixed = vec![pin_flag];
        for i in 0..MAX_SECTION_FLAGS {
            let mut tid = [0u8; 32];
            tid[0] = (i & 0xff) as u8;
            tid[1] = ((i >> 8) & 0xff) as u8 + 2;
            let val = TopicFlagV1 {
                topic_id: MessageId::from_bytes(tid),
                kind: TopicFlagKind::Part,
                value: true,
                destination: None,
                section: None,
                section_chain: Vec::new(),
                destination_sections: Vec::new(),
                part: Some(1),
                scope_chain: vec![section_id()],
                generation: 1,
                created_at: 100_000 + i as i64,
            };
            mixed.push(AuthorizedTopicFlagV1 {
                signature: sign_struct(&val, &alice),
                flag: val,
                signer: Some(alice_id),
                signer_key: Some(alice.verifying_key()),
                authority: None,
                proof: None,
            });
        }
        let (founding, current) = page0.founding_and_current_owner();
        cap_flags(
            &mut mixed,
            founding,
            current,
            &page0.ownership,
            &page0.admin,
            &page0.roles,
            &page0.role_assignments,
        );
        assert_eq!(mixed.len(), MAX_SECTION_FLAGS);
        assert!(
            mixed.iter().any(|f| f.flag.kind == TopicFlagKind::Pinned),
            "moderator pin flag must not be evicted by newer non-moderator Part flags"
        );
    }

    #[test]
    fn concurrent_valid_headers_converge_commutatively() {
        let owner_sk = owner();
        let params = page_params(1);
        let h_early = AuthorizedSectionPageHeaderV1::new(
            SectionPageHeaderV1 {
                board: owner_sk.key_set_id(),
                section: params.section,
                section_chain: vec![params.section],
                page: 1,
                page_size: 80,
                allowed_roles: Vec::new(),
                created_at: 1_000,
            },
            &owner_sk,
        );
        let h_late = AuthorizedSectionPageHeaderV1::new(
            SectionPageHeaderV1 {
                board: owner_sk.key_set_id(),
                section: params.section,
                section_chain: vec![params.section],
                page: 1,
                page_size: 80,
                allowed_roles: Vec::new(),
                created_at: 2_000,
            },
            &owner_sk,
        );
        let a = SectionPageStateV1 {
            owner_keys: Some(owner_sk.verifying_key()),
            header: Some(h_early.clone()),
            ..Default::default()
        };
        let b = SectionPageStateV1 {
            owner_keys: Some(owner_sk.verifying_key()),
            header: Some(h_late),
            ..Default::default()
        };
        let mut ab = a.clone();
        ab.merge(&params, &b).expect("merge a <- b succeeds");
        let mut ba = b.clone();
        ba.merge(&params, &a).expect("merge b <- a succeeds");
        assert_eq!(ab, ba);
        assert_eq!(ab.header.as_ref().unwrap().header.created_at, h_early.header.created_at);
        ab.verify(&params).unwrap();

        // Delta sync must also converge concurrent headers directionally without spinning!
        let peer_a = a.clone();
        let mut peer_b = b.clone();
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
        let d_ab = peer_a
            .delta(&peer_b.summarize())
            .expect("earlier header must be sent over delta");
        peer_b.apply_delta(&params, &d_ab).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_a.delta(&peer_b.summarize()).is_none());
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn emergency_succession_transfers_are_rejected_on_section_page() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};
        use crate::board_state::ownership::{
            AuthorizedOwnerTransfer, AuthorizedSuccessionVoteV1, OutgoingOwnerAction,
            OwnerTransferV1, SuccessionVoteV1,
        };

        let owner_sk = owner();
        let admin1 = member_sk(10);
        let admin2 = member_sk(11);
        let params = page_params(1);
        let mut page = make_open_page(1, 5);

        let a1_rec = AuthorizedAdmin::new(
            Admin {
                member_id: admin1.member_id(),
                generation: 1,
                signed_at: system_time_from_ms(100),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_sk,
        );
        let a2_rec = AuthorizedAdmin::new(
            Admin {
                member_id: admin2.member_id(),
                generation: 1,
                signed_at: system_time_from_ms(100),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_sk,
        );
        let vote1 = AuthorizedSuccessionVoteV1::new(
            SuccessionVoteV1 {
                from: owner_sk.member_id(),
                to: admin2.member_id(),
                to_key: admin2.verifying_key(),
                generation: 1,
                voter: admin1.member_id(),
                voter_key: admin1.verifying_key(),
                signed_at: system_time_from_ms(2_000),
            },
            &admin1,
        );
        let vote2 = AuthorizedSuccessionVoteV1::new(
            SuccessionVoteV1 {
                from: owner_sk.member_id(),
                to: admin2.member_id(),
                to_key: admin2.verifying_key(),
                generation: 1,
                voter: admin2.member_id(),
                voter_key: admin2.verifying_key(),
                signed_at: system_time_from_ms(2_000),
            },
            &admin2,
        );
        let succ = AuthorizedOwnerTransfer::new_by_succession(
            OwnerTransferV1 {
                from: owner_sk.member_id(),
                to: admin2.member_id(),
                to_key: admin2.verifying_key(),
                generation: 1,
                transferred_at: system_time_from_ms(2_000),
                outgoing: OutgoingOwnerAction::Member,
            },
            vec![vote1, vote2],
            &admin2,
        );

        let delta = SectionPageDeltaV1 {
            authors: vec![make_member(&admin1), make_member(&admin2)],
            admin: Some(AdminsV1 {
                admins: vec![a1_rec.clone(), a2_rec.clone()],
                revoked: Vec::new(),
            }),
            ownership: Some(OwnershipV1 {
                transfers: vec![succ.clone()],
                deactivations: Vec::new(),
                succession_votes: Vec::new(),
            }),
            ..Default::default()
        };
        assert!(
            page.apply_delta(&params, &delta).is_err(),
            "section page apply_delta must reject emergency succession transfers"
        );

        // Direct verify() must also reject an unsealed or sealed page carrying succession.
        let mut forged_unsealed = page.clone();
        forged_unsealed.authors = vec![make_member(&admin1), make_member(&admin2)];
        forged_unsealed.admin.admins = vec![a1_rec.clone(), a2_rec.clone()];
        forged_unsealed.ownership.transfers.push(succ.clone());
        assert!(
            forged_unsealed.verify(&params).is_err(),
            "unsealed section page verify must reject emergency succession transfers"
        );

        let seal =
            AuthorizedSectionPageSealV1::new(&params, &page.entries, &owner_sk, 5_000).unwrap();
        let mut forged_sealed = forged_unsealed;
        forged_sealed.seal = Some(seal);
        assert!(
            forged_sealed.verify(&params).is_err(),
            "sealed section page verify must reject emergency succession transfers"
        );
    }

    #[test]
    fn seal_adoption_with_concurrent_extra_topics_and_higher_gen_edit_converges_without_spin() {
        let params = page_params(1);
        let alice = member_sk(20);
        let bob = member_sk(21);
        let charlie = member_sk(22);

        let base = make_open_page(1, 5);
        let t1_v1 = make_entry(&alice, 1, 2_000, 1, "T1 v1");
        let t1_v2 = make_entry(&alice, 1, 2_000, 2, "T1 v2 edited");
        let t2 = make_entry(&bob, 2, 3_000, 1, "T2");
        let t3 = make_entry(&charlie, 3, 4_000, 1, "T3 extra");

        // Peer A has [T1(v1), T2] and seals the page.
        let mut peer_a = base.clone();
        peer_a
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice), make_member(&bob)],
                    entries: vec![t1_v1.clone(), t2.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        let seal =
            AuthorizedSectionPageSealV1::new(&params, &peer_a.entries, &owner(), 9_000).unwrap();
        peer_a
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                },
            )
            .unwrap();

        // Peer B is still unsealed and concurrently received T1(v2) edit + extra topic T3!
        let mut peer_b = base;
        peer_b
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice), make_member(&charlie)],
                    entries: vec![t1_v2.clone(), t3],
                    ..Default::default()
                },
            )
            .unwrap();

        // Unsealed Peer B -> Sealed Peer A delta must NOT fail or send extra T3/authors/roles;
        // it promotes T1(v2) into `entry_edits`!
        let d_ba = peer_b
            .delta(&peer_a.summarize())
            .expect("unsealed peer B should send T1(v2) as entry_edit");
        assert!(d_ba.entries.is_empty(), "must not send raw entries to sealed peer");
        assert!(d_ba.authors.is_empty(), "must not send unreferenced authors to sealed peer");
        assert_eq!(d_ba.entry_edits, vec![t1_v2.clone()]);
        peer_a
            .apply_delta(&params, &d_ba)
            .expect("sealed peer A accepts promoted edit cleanly");
        assert!(
            peer_b.delta(&peer_a.summarize()).is_none(),
            "unsealed peer B must not spin against sealed peer A"
        );

        // Sealed Peer A -> Unsealed Peer B delta adopts the seal despite extra T3 & T1(v2),
        // preserving T1(v2) in `entry_edits`!
        let d_ab = peer_a
            .delta(&peer_b.summarize())
            .expect("sealed peer A sends seal + full sealed snapshot");
        assert!(d_ab.seal.is_some());
        peer_b
            .apply_delta(&params, &d_ab)
            .expect("unsealed peer B adopts seal cleanly");
        assert_eq!(peer_a, peer_b);
        peer_b.verify(&params).unwrap();
        assert!(peer_a.delta(&peer_b.summarize()).is_none());
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn unsealed_page_zero_prunes_flags_for_evicted_topics_after_truncation() {
        use crate::board_state::topics::TopicFlagV1;

        let owner_sk = owner();
        let alice = member_sk(30);
        let bob = member_sk(31);
        let params = page_params(0);
        let base = make_open_page(0, 2);

        let t1 = make_entry(&alice, 1, 1_500, 1, "T1 earliest");
        let t2 = make_entry(&alice, 2, 2_000, 1, "T2 middle");
        let t3 = make_entry(&bob, 3, 3_000, 1, "T3 latest (will be evicted)");

        let pin_t3_val = TopicFlagV1 {
            topic_id: t3.entry.topic_id,
            kind: TopicFlagKind::Pinned,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section_id()],
            generation: 1,
            created_at: 3_500,
        };
        let pin_t3 = AuthorizedTopicFlagV1 {
            signature: sign_struct(&pin_t3_val, &owner_sk),
            flag: pin_t3_val,
            signer: Some(owner_sk.member_id()),
            signer_key: Some(owner_sk.verifying_key()),
            authority: None,
            proof: None,
        };

        // Peer A has [T2, T3] and a pin flag on T3 (valid on its own, no extra pages).
        let mut peer_a = base.clone();
        peer_a
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice), make_member(&bob)],
                    entries: vec![t2.clone(), t3.clone()],
                    flags: vec![pin_t3],
                    ..Default::default()
                },
            )
            .unwrap();
        peer_a.verify(&params).unwrap();
        assert_eq!(peer_a.flags.len(), 1);

        // Peer B has [T1, T2] (full page_size=2).
        let mut peer_b = base;
        peer_b
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    authors: vec![make_member(&alice)],
                    entries: vec![t1.clone(), t2.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        peer_b.verify(&params).unwrap();

        // Merging in both directions evicts T3 and MUST prune the orphaned flag on T3
        // so persisted states always pass `verify` (`validate_state`)!
        let mut ab = peer_a.clone();
        ab.merge(&params, &peer_b).unwrap();
        ab.verify(&params)
            .expect("merged page 0 with evicted topic must prune orphaned flag and verify");
        assert!(ab.flags.is_empty());

        let mut ba = peer_b.clone();
        ba.merge(&params, &peer_a).unwrap();
        ba.verify(&params)
            .expect("reverse merged page 0 must also verify");
        assert_eq!(ab, ba);

        // Delta sync from Peer A (holding T3 + flag(T3)) to Peer B (full [T1, T2])
        // must not send evicted T3 or orphaned flag(T3), and must converge without spin.
        if let Some(d_ab) = peer_a.delta(&peer_b.summarize()) {
            assert!(d_ab.entries.is_empty(), "evicted T3 must not be sent");
            assert!(d_ab.flags.is_empty(), "orphaned flag(T3) must not be sent");
            peer_b.apply_delta(&params, &d_ab).unwrap();
            peer_b.verify(&params).unwrap();
        }
        assert!(peer_a.delta(&peer_b.summarize()).is_none());
    }

    #[test]
    fn losing_seal_delta_cannot_inject_forged_admin_on_sealed_page() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};

        let owner_sk = owner();
        let attacker = member_sk(82);
        let params = page_params(0);
        let mut state = make_open_page(0, 2);
        let winning_seal =
            AuthorizedSectionPageSealV1::new(&params, &state.entries, &owner_sk, 200).unwrap();
        state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    seal: Some(winning_seal),
                    ..Default::default()
                },
            )
            .unwrap();
        state.verify(&params).unwrap();

        // Attacker crafts a losing seal (higher sealed_at) alongside a forged
        // admin record signed by attacker (NOT the owner) with no topic_pages/flags.
        let losing_seal =
            AuthorizedSectionPageSealV1::new(&params, &state.entries, &attacker, 999_999).unwrap();
        let forged_admin = AuthorizedAdmin::new(
            Admin {
                member_id: attacker.member_id(),
                generation: 1,
                signed_at: system_time_from_ms(300),
                appointed_at: None,
                can_edit_news: true,
            },
            &attacker,
        );
        let err = state
            .apply_delta(
                &params,
                &SectionPageDeltaV1 {
                    seal: Some(losing_seal),
                    admin: Some(AdminsV1 {
                        admins: vec![forged_admin],
                        revoked: Vec::new(),
                    }),
                    ..Default::default()
                },
            )
            .expect_err("forged admin accompanying a losing seal must be rejected");
        assert!(
            !err.is_empty(),
            "expected verification error for forged admin"
        );
        assert!(state.admin.admins.is_empty());
        state.verify(&params).unwrap();
    }
}
