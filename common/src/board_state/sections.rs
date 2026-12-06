//! Sections (categories and groups) in the board index.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::message::MessageId;
use crate::board_state::privacy::SealedBytes;
use crate::board_state::roles::{
    resolve_signer_key, verify_admin_authority, AuthorityProof, RoleId,
};
use crate::board_state::ChatBoardParametersV1;
use crate::board_state::ChatBoardStateV1;
use crate::crypto::{
    ForaSigningKey, KeySetId, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct_with_algs};
use freenet_scaffold::ComposableState;
use freenet_stdlib::prelude::ContractInstanceId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::time::SystemTime;

pub const MAX_SECTIONS: usize = 150;
pub const MAX_SECTION_NAME: usize = 200;
pub const MAX_SECTION_DESCRIPTION: usize = 2_000;
pub const MAX_SECTION_ICON: usize = 64;
pub const MAX_SECTION_COLOR: usize = 32;
pub const MAX_SECTION_ALLOWED_ROLES: usize = 64;
pub const MAX_SECTION_SEALED_NAME_BYTES: usize = 512;
pub const MAX_SECTION_CHAIN: usize = 64;

pub type SectionId = MessageId;

/// Parameters of a section child board. The parent board keeps its existing
/// owner-only parameters.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SectionParametersV1 {
    pub owner: KeySetId,
    pub section: SectionId,
    /// Topic-entry page; 0 is the section manifest itself.
    #[serde(default)]
    pub page: u32,
}

impl SectionParametersV1 {
    pub fn owner_id(&self) -> MemberId {
        self.owner.to_member_id()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SectionV1 {
    pub id: SectionId,
    pub parent: Option<SectionId>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    pub color: String,
    #[serde(default)]
    pub allowed_roles: Vec<RoleId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_name: Option<SealedBytes>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub is_group: bool,
    /// Display order among sibling groups or sections (lower comes first).
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub sort_order: i32,
    #[serde(default = "default_true")]
    pub images_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_moderated_topics: Option<bool>,
    pub generation: u64,
    #[serde(default)]
    pub deleted: bool,
    /// Child board that owns this section's topic index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<ContractInstanceId>,
    #[serde(default = "epoch", skip_serializing_if = "is_epoch")]
    pub signed_at: SystemTime,
}

fn default_true() -> bool {
    true
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

fn epoch() -> SystemTime {
    SystemTime::UNIX_EPOCH
}

fn is_epoch(value: &SystemTime) -> bool {
    *value == SystemTime::UNIX_EPOCH
}

impl SectionV1 {
    /// Deterministic UI display sort key: `(sort_order, signed_at, id)`.
    pub fn display_order_key(&self) -> (i32, SystemTime, [u8; 32]) {
        (self.sort_order, self.signed_at, self.id.0 .0)
    }

    pub fn verify_basics(&self) -> Result<(), String> {
        if self.generation == 0 || self.generation == u64::MAX {
            return Err("section generation must be positive and below u64::MAX".to_string());
        }
        if self.name.chars().count() > MAX_SECTION_NAME {
            return Err("section name is too long".to_string());
        }
        if self
            .description
            .as_ref()
            .is_some_and(|value| value.chars().count() > MAX_SECTION_DESCRIPTION)
        {
            return Err("section description is too long".to_string());
        }
        if self
            .icon
            .as_ref()
            .is_some_and(|value| value.chars().count() > MAX_SECTION_ICON)
        {
            return Err("section icon is too long".to_string());
        }
        if self.color.chars().count() > MAX_SECTION_COLOR {
            return Err("section color is too long".to_string());
        }
        if self.allowed_roles.len() > MAX_SECTION_ALLOWED_ROLES {
            return Err("section allowed_roles exceeds limit".to_string());
        }
        if self
            .sealed_name
            .as_ref()
            .is_some_and(|value| value.declared_len() > MAX_SECTION_SEALED_NAME_BYTES)
        {
            return Err("section sealed_name is too long".to_string());
        }
        if self.parent == Some(self.id) {
            return Err("a section cannot be its own parent".to_string());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedSectionV1 {
    pub section: SectionV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedSectionV1 {
    pub fn new(
        section: SectionV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        let signer = signing_key.member_id();
        Self {
            signature: sign_struct(&section, signing_key),
            section,
            signer: Some(signer),
            signer_key: Some(signing_key.verifying_key()),
            authority: authority.map(Box::new),
        }
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn digest(&self) -> i64 {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(&self.section, &mut bytes);
        freenet_scaffold::util::fast_hash(&bytes).0
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct SectionsV1 {
    pub sections: Vec<AuthorizedSectionV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct SectionState {
    pub generation: u64,
    pub deleted: bool,
    pub digest: i64,
    #[serde(default)]
    pub sig_tie: [u8; 32],
    #[serde(default)]
    pub signer_active: bool,
    #[serde(default)]
    pub owner_epoch: u32,
}

fn section_epoch_u32(state: &ChatBoardStateV1, entry: &AuthorizedSectionV1) -> u32 {
    u32::try_from(state.ownership.epoch_at(entry.section.signed_at)).unwrap_or(u32::MAX)
}

fn section_rank(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    entry: &AuthorizedSectionV1,
) -> (
    bool,
    u32,
    u64,
    bool,
    std::cmp::Reverse<i64>,
    std::cmp::Reverse<[u8; 32]>,
) {
    let signer = entry.signer_id(parameters);
    let active = crate::board_state::roles::is_active_admin_signer(state, parameters, &signer);
    (
        active,
        section_epoch_u32(state, entry),
        entry.section.generation,
        entry.section.deleted,
        std::cmp::Reverse(entry.digest()),
        std::cmp::Reverse(crate::crypto::sig_tie_hash(&entry.signature)),
    )
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct SectionsSummary {
    pub sections: BTreeMap<SectionId, SectionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<(bool, SectionId)>,
}

fn section_retention_rank(entry: &AuthorizedSectionV1) -> (bool, std::cmp::Reverse<SectionId>) {
    (!entry.section.deleted, std::cmp::Reverse(entry.section.id))
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct SectionsDelta {
    pub sections: Vec<AuthorizedSectionV1>,
}

impl SectionsV1 {
    pub fn section(&self, id: &SectionId) -> Option<&SectionV1> {
        self.sections
            .iter()
            .find(|entry| entry.section.id == *id && !entry.section.deleted)
            .map(|entry| &entry.section)
    }

    pub fn section_including_deleted(&self, id: &SectionId) -> Option<&SectionV1> {
        self.sections
            .iter()
            .find(|entry| entry.section.id == *id)
            .map(|entry| &entry.section)
    }

    pub fn exists(&self, id: &SectionId) -> bool {
        self.section(id).is_some()
    }

    /// The section followed by its ancestors, stopping at a missing or
    /// deleted parent.
    pub fn chain(&self, id: &SectionId) -> Vec<SectionId> {
        let mut chain = Vec::new();
        let mut current = Some(*id);
        for _ in 0..MAX_SECTION_CHAIN {
            let Some(section_id) = current else {
                break;
            };
            if chain.contains(&section_id) {
                break;
            }
            let Some(section) = self.section(&section_id) else {
                break;
            };
            chain.push(section_id);
            current = section.parent;
        }
        chain
    }

    pub fn next_generation(&self, id: &SectionId) -> u64 {
        self.section_including_deleted(id)
            .map(|section| section.generation.checked_add(1).unwrap_or(u64::MAX - 1))
            .unwrap_or(1)
    }

    /// The section followed by its ancestors, with the signed records that
    /// prove the chain. A section child keeps only this small set instead of
    /// every sibling section.
    pub fn chain_only(&self, id: &SectionId) -> SectionsV1 {
        let chain = self.chain(id);
        SectionsV1 {
            sections: self
                .sections
                .iter()
                .filter(|entry| chain.contains(&entry.section.id))
                .cloned()
                .collect(),
        }
    }

    /// Verify one signed section record against a board state. Exposed so a
    /// move flag can carry a destination section proof without storing every
    /// section in the source child.
    pub fn verify_record(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedSectionV1,
    ) -> Result<(), String> {
        self.verify_entry(state, parameters, entry)
    }

    fn verify_entry(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedSectionV1,
    ) -> Result<(), String> {
        entry.section.verify_basics()?;
        let required = state.required_sig_algs()?;
        let signer = entry.signer_id(parameters);
        let key = resolve_signer_key(state, parameters, &signer, entry.signer_key.as_ref())?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &entry.section,
            &entry.signature,
            &key,
            &required,
        )
        .map_err(|error| format!("invalid section signature: {error}"))?;
        verify_admin_authority(
            state,
            parameters,
            &signer,
            entry.authority.as_deref(),
            8,
            entry.section.signed_at,
        )
    }

    fn sort(&mut self) {
        self.sections
            .compact_sort_by_key(|entry| (entry.section.id.0 .0, entry.section.generation));
    }

    fn enforce_cap_and_sort(&mut self) {
        if self.sections.len() > MAX_SECTIONS {
            self.sections
                .compact_sort_by_key(|entry| std::cmp::Reverse(section_retention_rank(entry)));
            self.sections.truncate(MAX_SECTIONS);
        }
        self.sort();
    }

    /// Deterministically break any parent-pointer cycles formed by concurrent
    /// edits by iteratively dropping the cycle participant with the largest
    /// `SectionId`. Order-independent so concurrent merges always converge.
    fn break_parent_cycles(&mut self) {
        loop {
            let mut cycle_nodes: Vec<SectionId> = Vec::new();
            for entry in &self.sections {
                let mut seen = HashSet::new();
                let mut current = entry.section.parent;
                for _ in 0..self.sections.len() {
                    let Some(id) = current else {
                        break;
                    };
                    if id == entry.section.id {
                        cycle_nodes.push(entry.section.id);
                        break;
                    }
                    if !seen.insert(id) {
                        break;
                    }
                    current = self
                        .section_including_deleted(&id)
                        .and_then(|section| section.parent);
                }
            }
            let Some(drop_id) = cycle_nodes.into_iter().max() else {
                break;
            };
            self.sections.retain(|entry| entry.section.id != drop_id);
        }
    }

    fn retain_valid(
        &mut self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) {
        let mut sections = std::mem::take(&mut self.sections);
        sections.retain(|entry| self.verify_entry(state, parameters, entry).is_ok());
        self.sections = sections;
        self.sections.compact_sort_by_cached_key(|entry| {
            (
                entry.section.id.0 .0,
                std::cmp::Reverse(section_rank(state, parameters, entry)),
            )
        });
        self.sections.dedup_by_key(|entry| entry.section.id);
        self.break_parent_cycles();
        self.enforce_cap_and_sort();
    }
}

impl ComposableState for SectionsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = SectionsSummary;
    type Delta = SectionsDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if self.sections.len() > MAX_SECTIONS {
            return Err("too many sections".to_string());
        }
        let mut ids = HashSet::new();
        for entry in &self.sections {
            if !ids.insert(entry.section.id) {
                return Err("duplicate section".to_string());
            }
            self.verify_entry(parent_state, parameters, entry)?;
        }
        // Parent links must not form a cycle (walk up to all sections so cycles
        // longer than MAX_SECTION_CHAIN cannot slip through).
        for entry in &self.sections {
            let mut seen = HashSet::new();
            let mut current = entry.section.parent;
            for _ in 0..self.sections.len() {
                let Some(id) = current else {
                    break;
                };
                if id == entry.section.id {
                    return Err("section parent cycle".to_string());
                }
                if !seen.insert(id) {
                    return Err("section parent cycle".to_string());
                }
                current = self
                    .section_including_deleted(&id)
                    .and_then(|section| section.parent);
            }
        }
        Ok(())
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Self::Summary {
        let retention_floor = if self.sections.len() >= MAX_SECTIONS {
            self.sections
                .iter()
                .min_by_key(|entry| section_retention_rank(entry))
                .map(|entry| (!entry.section.deleted, entry.section.id))
        } else {
            None
        };
        SectionsSummary {
            sections: self
                .sections
                .iter()
                .map(|entry| {
                    let signer = entry.signer_id(parameters);
                    (
                        entry.section.id,
                        SectionState {
                            generation: entry.section.generation,
                            deleted: entry.section.deleted,
                            digest: entry.digest(),
                            sig_tie: crate::crypto::sig_tie_hash(&entry.signature),
                            signer_active: crate::board_state::roles::is_active_admin_signer(
                                parent_state,
                                parameters,
                                &signer,
                            ),
                            owner_epoch: section_epoch_u32(parent_state, entry),
                        },
                    )
                })
                .collect(),
            retention_floor,
        }
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let sections: Vec<_> = self
            .sections
            .iter()
            .filter(|entry| {
                let my_rank = section_rank(parent_state, parameters, entry);
                match old_state_summary.sections.get(&entry.section.id) {
                    Some(known) => {
                        let known_rank = (
                            known.signer_active,
                            known.owner_epoch,
                            known.generation,
                            known.deleted,
                            std::cmp::Reverse(known.digest),
                            std::cmp::Reverse(known.sig_tie),
                        );
                        my_rank > known_rank
                    }
                    None => {
                        if let Some((floor_active, floor_id)) = old_state_summary.retention_floor {
                            if section_retention_rank(entry)
                                < (floor_active, std::cmp::Reverse(floor_id))
                            {
                                return false;
                            }
                        }
                        true
                    }
                }
            })
            .cloned()
            .collect();
        if sections.is_empty() {
            None
        } else {
            Some(SectionsDelta { sections })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            for entry in &delta.sections {
                self.verify_entry(parent_state, parameters, entry)?;
            }
            let mut combined = self.clone();
            for entry in &delta.sections {
                let incoming_rank = section_rank(parent_state, parameters, entry);
                match combined
                    .sections
                    .iter_mut()
                    .find(|existing| existing.section.id == entry.section.id)
                {
                    Some(existing) => {
                        if incoming_rank > section_rank(parent_state, parameters, existing) {
                            *existing = entry.clone();
                        }
                    }
                    None => combined.sections.push(entry.clone()),
                }
            }
            combined.sort();
            combined.sections.dedup_by_key(|entry| entry.section.id);
            combined.break_parent_cycles();
            combined.enforce_cap_and_sort();
            *self = combined;
        }
        Ok(())
    }
}

impl SectionsV1 {
    pub fn cleanup(
        &mut self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) {
        self.retain_valid(state, parameters);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::configuration::{
        AuthorizedConfigurationV1, Configuration,
    };
    use crate::board_state::member::{AuthorizedMember, Member};
    use crate::board_state::OwnerKeysV1;

    fn owner() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[1u8; 32])
    }

    fn member() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[2u8; 32])
    }

    fn params() -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: owner().key_set_id(),
        }
    }

    fn board() -> ChatBoardStateV1 {
        let owner = owner();
        let member = member();
        let owner_id = owner.member_id();
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(
                Configuration::default(),
                &owner,
            ),
            ..Default::default()
        };
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        ));
        state
    }

    fn section(id: u8, parent: Option<u8>) -> SectionV1 {
        SectionV1 {
            id: SectionId::from_bytes([id; 32]),
            parent: parent.map(|value| SectionId::from_bytes([value; 32])),
            name: format!("section {id}"),
            description: None,
            icon: None,
            color: "#6366f1".to_string(),
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            is_group: false,
            sort_order: 0,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            deleted: false,
            contract: None,
            signed_at: SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn the_owner_creates_a_section() {
        let state = board();
        let mut sections = SectionsV1::default();
        sections.sections.push(AuthorizedSectionV1::new(
            section(1, None),
            &owner(),
            None,
        ));
        sections.verify(&state, &params()).unwrap();
        assert!(sections.exists(&SectionId::from_bytes([1u8; 32])));
    }

    #[test]
    fn a_member_cannot_create_a_section() {
        let state = board();
        let mut sections = SectionsV1::default();
        sections.sections.push(AuthorizedSectionV1::new(
            section(1, None),
            &member(),
            None,
        ));
        assert!(sections.verify(&state, &params()).is_err());
    }

    #[test]
    fn a_parent_cycle_is_rejected() {
        let state = board();
        let mut sections = SectionsV1::default();
        sections.sections.push(AuthorizedSectionV1::new(
            section(1, Some(2)),
            &owner(),
            None,
        ));
        sections.sections.push(AuthorizedSectionV1::new(
            section(2, Some(1)),
            &owner(),
            None,
        ));
        assert!(sections.verify(&state, &params()).is_err());
    }

    #[test]
    fn a_newer_generation_wins() {
        let state = board();
        let mut sections = SectionsV1::default();
        sections.sections.push(AuthorizedSectionV1::new(
            section(1, None),
            &owner(),
            None,
        ));
        let mut renamed = section(1, None);
        renamed.name = "renamed".to_string();
        renamed.generation = 2;
        let delta = SectionsDelta {
            sections: vec![AuthorizedSectionV1::new(
                renamed,
                &owner(),
                None,
            )],
        };
        sections
            .apply_delta(&state, &params(), &Some(delta))
            .unwrap();
        assert_eq!(
            sections.section(&SectionId::from_bytes([1u8; 32])).unwrap().name,
            "renamed"
        );
    }

    #[test]
    fn the_chain_includes_ancestors() {
        let state = board();
        let mut sections = SectionsV1::default();
        sections.sections.push(AuthorizedSectionV1::new(
            section(1, None),
            &owner(),
            None,
        ));
        sections.sections.push(AuthorizedSectionV1::new(
            section(2, Some(1)),
            &owner(),
            None,
        ));
        sections.verify(&state, &params()).unwrap();
        let chain = sections.chain(&SectionId::from_bytes([2u8; 32]));
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1], SectionId::from_bytes([1u8; 32]));
    }

    #[test]
    fn sort_order_round_trips_and_orders_display_key() {
        let mut s1 = section(1, None);
        s1.sort_order = 200;
        let mut s2 = section(2, None);
        s2.sort_order = 100;
        let mut s3 = section(3, None);
        s3.sort_order = 0;

        // Round-trip CBOR for both non-zero and zero (omitted) sort_order.
        for s in [&s1, &s2, &s3] {
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(s, &mut bytes).unwrap();
            let decoded: SectionV1 = ciborium::de::from_reader(bytes.as_slice()).unwrap();
            assert_eq!(decoded.sort_order, s.sort_order);
        }

        let mut list = [s1.clone(), s2.clone(), s3.clone()];
        list.sort_by_key(|s| s.display_order_key());
        assert_eq!(list[0].id, s3.id);
        assert_eq!(list[1].id, s2.id);
        assert_eq!(list[2].id, s1.id);

        // Verify SectionsDelta with updated sort_order applies cleanly.
        let state = board();
        let mut sections = SectionsV1::default();
        sections
            .sections
            .push(AuthorizedSectionV1::new(s1.clone(), &owner(), None));
        let mut reordered = s1;
        reordered.sort_order = 50;
        reordered.generation = 2;
        let delta = SectionsDelta {
            sections: vec![AuthorizedSectionV1::new(reordered, &owner(), None)],
        };
        sections
            .apply_delta(&state, &params(), &Some(delta))
            .unwrap();
        assert_eq!(
            sections
                .section(&SectionId::from_bytes([1u8; 32]))
                .unwrap()
                .sort_order,
            50
        );
    }

    #[test]
    fn concurrent_parent_cycle_breaks_deterministically_and_delta_is_directional() {
        let state = board();
        let mut base = SectionsV1::default();
        base.sections
            .push(AuthorizedSectionV1::new(section(1, None), &owner(), None));
        base.sections
            .push(AuthorizedSectionV1::new(section(2, None), &owner(), None));

        // Peer A sets 1.parent = 2 (gen 2); Peer B concurrently sets 2.parent = 1 (gen 2).
        let mut s1_v2 = section(1, Some(2));
        s1_v2.generation = 2;
        let mut peer_a = base.clone();
        peer_a
            .apply_delta(
                &state,
                &params(),
                &Some(SectionsDelta {
                    sections: vec![AuthorizedSectionV1::new(s1_v2, &owner(), None)],
                }),
            )
            .unwrap();

        let mut s2_v2 = section(2, Some(1));
        s2_v2.generation = 2;
        let mut peer_b = base.clone();
        peer_b
            .apply_delta(
                &state,
                &params(),
                &Some(SectionsDelta {
                    sections: vec![AuthorizedSectionV1::new(s2_v2, &owner(), None)],
                }),
            )
            .unwrap();

        // Merging in either order breaks the cycle identically and verifies cleanly.
        let mut ab = peer_a.clone();
        let d_ba = peer_b
            .delta(&state, &params(), &ab.summarize(&state, &params()))
            .expect("peer B has gen-2 update for section 2");
        ab.apply_delta(&state, &params(), &Some(d_ba)).unwrap();

        let mut ba = peer_b.clone();
        let d_ab = peer_a
            .delta(&state, &params(), &ba.summarize(&state, &params()))
            .expect("peer A has gen-2 update for section 1");
        ba.apply_delta(&state, &params(), &Some(d_ab)).unwrap();

        assert_eq!(ab, ba);
        ab.verify(&state, &params())
            .expect("merged sections must be acyclic and verify");
        // Larger SectionId ([2;32]) was dropped to break the cycle.
        assert!(ab.exists(&SectionId::from_bytes([1u8; 32])));
        assert!(!ab.exists(&SectionId::from_bytes([2u8; 32])));

        // Directional delta: stale peer at `base` must NOT send gen-1 section 1 to peer A (gen-2).
        assert!(base
            .delta(&state, &params(), &peer_a.summarize(&state, &params()))
            .is_none());
    }
}
