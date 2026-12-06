//! Topic-entry pages of a section.
//!
//! A section manifest (page 0) keeps the authority and an owner-signed list of
//! extra page numbers. Each page is a separate section contract with
//! parameters `{ owner, section, page }`; new topics go to the active page and
//! an update touches one page instead of the whole section index.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::rate_limit::system_time_from_ms;
use crate::board_state::roles::{resolve_signer_key, verify_admin_authority, AuthorityProof};
use crate::board_state::sections::SectionId;
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    sig_tie_hash, ForaSigningKey, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};

pub const MAX_TOPIC_PAGES: usize = 1_000;
/// Default number of topics in a page. New sections sign this value.
pub const DEFAULT_TOPIC_PAGE_SIZE: u32 = 80;
/// Largest page size a section may sign. The page contract enforces the same
/// bound, so a client cannot grow a page past it.
pub const MAX_TOPIC_PAGE_SIZE: u32 = 150;
/// Hard cap on the entries of one section page, enforced by the contract.
pub const MAX_TOPICS_PER_PAGE: usize = MAX_TOPIC_PAGE_SIZE as usize;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicPageListDataV1 {
    pub section: SectionId,
    /// Number of topics a page holds before the owner creates the next one.
    /// Signed so every client agrees on where a page ends.
    #[serde(default = "default_topic_page_size")]
    pub page_size: u32,
    /// Extra pages; page 0 is the section manifest itself.
    pub pages: Vec<u32>,
    pub updated_at: i64,
}

fn default_topic_page_size() -> u32 {
    DEFAULT_TOPIC_PAGE_SIZE
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedTopicPageListV1 {
    pub data: TopicPageListDataV1,
    pub signer: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedTopicPageListV1 {
    pub fn new(
        section: SectionId,
        pages: Vec<u32>,
        page_size: u32,
        owner: &ForaSigningKey,
        updated_at: i64,
    ) -> Self {
        Self::new_with_authority(section, pages, page_size, owner, None, updated_at)
    }

    /// Sign a section page list as either the current board owner (`authority: None`)
    /// or an active board admin (`authority: Some(AuthorityProof { admin, grant: None })`).
    pub fn new_with_authority(
        section: SectionId,
        mut pages: Vec<u32>,
        page_size: u32,
        signer_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
        updated_at: i64,
    ) -> Self {
        pages.retain(|page| *page > 0);
        pages.compact_sort();
        pages.dedup();
        let data = TopicPageListDataV1 {
            section,
            page_size: page_size.clamp(1, MAX_TOPIC_PAGE_SIZE),
            pages,
            updated_at,
        };
        Self {
            signature: sign_struct(&data, signer_key),
            data,
            signer: signer_key.member_id(),
            signer_key: Some(signer_key.verifying_key()),
            authority: authority.map(Box::new),
        }
    }

    fn verify_structure(&self) -> Result<(), String> {
        if self.data.pages.len() > MAX_TOPIC_PAGES {
            return Err("too many topic pages".to_string());
        }
        if self.data.page_size == 0 || self.data.page_size > MAX_TOPIC_PAGE_SIZE {
            return Err("the topic page size is out of range".to_string());
        }
        if self.data.pages.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err("topic pages are not sorted and unique".to_string());
        }
        if self.data.pages.contains(&0) {
            return Err("page 0 is the section manifest".to_string());
        }
        Ok(())
    }

    pub fn verify(&self, owner_key: &VerifyingKeySet) -> Result<(), String> {
        if self.signer != MemberId::from(owner_key) {
            return Err("topic pages are signed by someone other than the owner".to_string());
        }
        self.verify_structure()?;
        verify_struct(&self.data, &self.signature, owner_key)
            .map_err(|error| format!("invalid topic page signature: {error}"))
    }

    /// Verify a page list signed by either the current board owner or an active
    /// board admin at `updated_at`.
    pub fn verify_against(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        self.verify_structure()?;
        let required = parent_state.required_sig_algs()?;
        let at = system_time_from_ms(self.data.updated_at);
        let owner_key = parent_state
            .ownership
            .owner_key_at(parent_state, parameters, at)?;
        if self.signer == MemberId::from(&owner_key) {
            if let Some(key) = &self.signer_key {
                if *key != owner_key {
                    return Err("topic page signer key does not match the owner".to_string());
                }
            }
            return verify_struct_with_algs(
                SIGNING_DOMAIN_BOARD,
                &self.data,
                &self.signature,
                &owner_key,
                &required,
            )
            .map_err(|error| format!("invalid topic page signature: {error}"));
        }
        let key = resolve_signer_key(
            parent_state,
            parameters,
            &self.signer,
            self.signer_key.as_ref(),
        )?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.data,
            &self.signature,
            &key,
            &required,
        )
        .map_err(|error| format!("invalid topic page signature: {error}"))?;
        verify_admin_authority(
            parent_state,
            parameters,
            &self.signer,
            self.authority.as_deref(),
            8,
            at,
        )
        .map_err(|_| "topic pages must be signed by the board owner or an active admin".to_string())
    }
    pub fn summary_digest(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct TopicPageListV1(pub Option<AuthorizedTopicPageListV1>);

impl TopicPageListV1 {
    /// Page 0 plus the owner-signed extra pages.
    pub fn pages(&self) -> Vec<u32> {
        let mut pages = vec![0u32];
        if let Some(list) = &self.0 {
            pages.extend(list.data.pages.iter().copied());
        }
        pages
    }

    pub fn section(&self) -> Option<SectionId> {
        self.0.as_ref().map(|list| list.data.section)
    }

    /// Signed page size, when the manifest carries a page list.
    pub fn page_size(&self) -> Option<u32> {
        self.0.as_ref().map(|list| list.data.page_size)
    }

    pub fn is_none(&self) -> bool {
        self.0.is_none()
    }
}

impl ComposableState for TopicPageListV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = Option<(i64, [u8; 32])>;
    type Delta = AuthorizedTopicPageListV1;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let Some(list) = &self.0 else {
            return Ok(());
        };
        list.verify_against(parent_state, parameters)
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        self.0
            .as_ref()
            .map(|list| (list.data.updated_at, list.summary_digest()))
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
            Some((prev_at, prev_digest))
                if *prev_at > current.data.updated_at
                    || (*prev_at == current.data.updated_at && *prev_digest == digest) =>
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
        if let Some(list) = delta {
            list.verify_against(parent_state, parameters)?;
            let take = match &self.0 {
                None => true,
                Some(current) => {
                    list.data.updated_at > current.data.updated_at
                        || (list.data.updated_at == current.data.updated_at
                            && sig_tie_hash(&list.signature) < sig_tie_hash(&current.signature))
                }
            };
            if take {
                self.0 = Some(list.clone());
            }
        }
        self.verify(parent_state, parameters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::OwnerKeysV1;
    use freenet_scaffold::ComposableState;

    fn params(owner: &ForaSigningKey) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        }
    }

    fn parent_for(owner: &ForaSigningKey) -> ChatBoardStateV1 {
        ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            ..Default::default()
        }
    }

    #[test]
    fn a_signed_page_list_verifies() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let section = SectionId::from_bytes([7u8; 32]);
        let list =
            AuthorizedTopicPageListV1::new(section, vec![2, 1, 2, 0], 50, &owner, 10);
        let state = TopicPageListV1(Some(list));
        let parent = parent_for(&owner);
        state.verify(&parent, &params(&owner)).unwrap();
        assert_eq!(state.pages(), vec![0, 1, 2]);
        assert_eq!(state.page_size(), Some(50));
    }

    #[test]
    fn a_page_size_out_of_range_is_rejected() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let section = SectionId::from_bytes([7u8; 32]);
        let mut state = TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
            section,
            vec![1],
            50,
            &owner,
            10,
        )));
        if let Some(list) = &mut state.0 {
            list.data.page_size = 0;
        }
        let parent = parent_for(&owner);
        assert!(state.verify(&parent, &params(&owner)).is_err());

        if let Some(list) = &mut state.0 {
            list.data.page_size = MAX_TOPIC_PAGE_SIZE + 1;
        }
        assert!(state.verify(&parent, &params(&owner)).is_err());
    }

    #[test]
    fn a_new_page_size_is_clamped_to_the_contract_bound() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let section = SectionId::from_bytes([7u8; 32]);
        let list =
            AuthorizedTopicPageListV1::new(section, vec![1], u32::MAX, &owner, 10);
        assert_eq!(list.data.page_size, MAX_TOPIC_PAGE_SIZE);
    }

    #[test]
    fn a_tampered_page_list_is_rejected() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let section = SectionId::from_bytes([7u8; 32]);
        let mut state = TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
            section,
            vec![1],
            50,
            &owner,
            10,
        )));
        if let Some(list) = &mut state.0 {
            list.data.pages.push(2);
        }
        let parent = parent_for(&owner);
        assert!(state.verify(&parent, &params(&owner)).is_err());
    }

    #[test]
    fn an_active_admin_can_sign_a_topic_page_list_and_non_admin_is_rejected() {
        use crate::board_state::admin::{Admin, AuthorizedAdmin};

        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let admin = ForaSigningKey::from_bytes(&[2u8; 32]);
        let stranger = ForaSigningKey::from_bytes(&[3u8; 32]);
        let section = SectionId::from_bytes([7u8; 32]);

        let admin_record = AuthorizedAdmin::new(
            Admin {
                member_id: admin.member_id(),
                signed_at: system_time_from_ms(1),
                generation: 1,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner,
        );
        let mut parent = parent_for(&owner);
        parent.admin.admins.push(admin_record.clone());

        let admin_list = AuthorizedTopicPageListV1::new_with_authority(
            section,
            vec![1, 2],
            80,
            &admin,
            Some(AuthorityProof {
                admin: Some(admin_record),
                grant: None,
            }),
            10,
        );
        TopicPageListV1(Some(admin_list))
            .verify(&parent, &params(&owner))
            .expect("active admin may open extra section pages");

        let stranger_list =
            AuthorizedTopicPageListV1::new(section, vec![1, 2], 80, &stranger, 10);
        assert!(TopicPageListV1(Some(stranger_list))
            .verify(&parent, &params(&owner))
            .is_err());
    }

    #[test]
    fn compact_summary_suppresses_stale_and_heals_equal_timestamp_ties() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let section = SectionId::from_bytes([7u8; 32]);
        let parent = parent_for(&owner);
        let p = params(&owner);

        let old = TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
            section,
            vec![1],
            50,
            &owner,
            10,
        )));
        let newer = TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
            section,
            vec![1, 2],
            50,
            &owner,
            20,
        )));
        let summary_newer: Option<(i64, [u8; 32])> = newer.summarize(&parent, &p);
        assert_eq!(summary_newer.map(|(ts, _)| ts), Some(20));
        assert!(old.delta(&parent, &p, &summary_newer).is_none());
        assert!(newer
            .delta(&parent, &p, &old.summarize(&parent, &p))
            .is_some());

        // Equal updated_at with different content/signatures heals deterministically.
        let mut tied_a = TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
            section,
            vec![1, 2],
            50,
            &owner,
            20,
        )));
        let mut tied_b = TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
            section,
            vec![1, 3],
            50,
            &owner,
            20,
        )));
        let d_ab = tied_a.delta(&parent, &p, &tied_b.summarize(&parent, &p));
        let d_ba = tied_b.delta(&parent, &p, &tied_a.summarize(&parent, &p));
        assert!(d_ab.is_some() && d_ba.is_some());
        tied_a.apply_delta(&parent, &p, &d_ba).unwrap();
        tied_b.apply_delta(&parent, &p, &d_ab).unwrap();
        assert_eq!(tied_a, tied_b);
    }
}
