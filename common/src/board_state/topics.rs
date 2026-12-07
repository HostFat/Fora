//! Topic index stored in the board: titles, activity hints and moderation
//! flags. The discussion itself lives in the topic contract.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::message::MessageId;
use crate::board_state::privacy::SealedBytes;
use crate::board_state::rate_limit::{
    exceeding_member, MAX_REPORTS_PER_WINDOW, MAX_TOPICS_PER_WINDOW, REPORT_RATE_WINDOW_MS,
    TOPIC_RATE_WINDOW_MS,
};
use crate::board_state::reports::ReportReason;
use crate::board_state::roles::{
    is_board_admin, resolve_signer_key, verify_moderation_authority, AuthorityProof,
    ModerationPower,
};
use crate::board_state::sections::{AuthorizedSectionV1, SectionId, SectionsV1};
use crate::board_state::ChatBoardParametersV1;
use crate::board_state::ChatBoardStateV1;
use crate::crypto::{
    sig_tie_hash, sig_tie_u64, ForaSigningKey, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct_with_algs};
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// The index travels in full with every board update, so it is kept small
/// enough to verify and broadcast. Larger boards use more sections or a new
/// board.
pub const MAX_TOPICS: usize = 2_000;
pub const MAX_TOPIC_ACTIVITY: usize = 2_000;
/// Eight flag kinds per topic.
pub const MAX_TOPIC_FLAGS: usize = 8 * MAX_TOPICS;
pub const MAX_TOPIC_REPORTS: usize = 2_000;
pub const MAX_TOPIC_REPORT_BYTES: usize = 2_000;
pub const MAX_TOPIC_TITLE_BYTES: usize = 512;
pub const MAX_TOPIC_PREVIEW_BYTES: usize = 512;
pub const MAX_TOPIC_PARTS: u32 = 512;
/// Maximum active `Part` continuation flags one non-moderator member may sign
/// in a single topic index, preventing unbounded flag-table spam.
pub const MAX_NON_MODERATOR_PART_FLAGS: usize = 32;
pub const TOPIC_PROTOCOL_VERSION: u16 = 1;

pub type TopicId = MessageId;

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicEntryV1 {
    pub topic_id: TopicId,
    pub part: u32,
    pub protocol_version: u16,
    pub author: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<SectionId>,
    #[serde(default)]
    pub section_chain: Vec<SectionId>,
    pub title: SealedBytes,
    pub preview: SealedBytes,
    pub header_hash: [u8; 32],
    pub created_at: i64,
    pub generation: u64,
}

impl TopicEntryV1 {
    pub fn verify_basics(&self) -> Result<(), String> {
        if self.generation == 0 || self.generation == u64::MAX {
            return Err("topic entry generation is out of range".to_string());
        }
        if self.protocol_version != TOPIC_PROTOCOL_VERSION {
            return Err("unsupported topic protocol version".to_string());
        }
        if self.part > MAX_TOPIC_PARTS {
            return Err("topic part is out of range".to_string());
        }
        if self.title.declared_len() > MAX_TOPIC_TITLE_BYTES {
            return Err("topic title is too large".to_string());
        }
        if self.preview.declared_len() > MAX_TOPIC_PREVIEW_BYTES {
            return Err("topic preview is too large".to_string());
        }
        if self.header_hash == [0u8; 32] {
            return Err("topic header hash is empty".to_string());
        }
        if self.section.is_none() && !self.section_chain.is_empty() {
            return Err("a root topic cannot carry a section chain".to_string());
        }
        if self.section_chain.len() > crate::board_state::sections::MAX_SECTION_CHAIN {
            return Err("topic section chain is too deep".to_string());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicEntryV1 {
    pub entry: TopicEntryV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    pub signature: SignatureSet,
}

impl AuthorizedTopicEntryV1 {
    pub fn new(entry: TopicEntryV1, author_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&entry, author_key),
            entry,
            signer: Some(author_key.member_id()),
            signer_key: Some(author_key.verifying_key()),
        }
    }

    pub fn digest(&self) -> i64 {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(&self.entry, &mut bytes);
        freenet_scaffold::util::fast_hash(&bytes).0
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicActivityV1 {
    pub topic_id: TopicId,
    #[serde(default)]
    pub part: u32,
    pub last_activity: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_post_id: Option<MessageId>,
    pub reply_count: u32,
    #[serde(default)]
    pub pending_approvals: u32,
    pub generation: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedTopicActivityV1 {
    pub activity: TopicActivityV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    pub signature: SignatureSet,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum TopicFlagKind {
    Pinned,
    Closed,
    Announced,
    Merged,
    Hidden,
    Approved,
    Section,
    Part,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicFlagV1 {
    pub topic_id: TopicId,
    pub kind: TopicFlagKind,
    pub value: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<TopicId>,
    /// New section for a `Section` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<SectionId>,
    #[serde(default)]
    pub section_chain: Vec<SectionId>,
    /// Signed destination section records for a cross-section move or merge.
    /// A section child stores only its own chain, so the flag carries the
    /// destination proof instead of the whole section list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_sections: Vec<AuthorizedSectionV1>,
    /// New part for a `Part` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<u32>,
    #[serde(default)]
    pub scope_chain: Vec<SectionId>,
    pub generation: u64,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicFlagV1 {
    pub flag: TopicFlagV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<crate::board_state::member_shards::MemberProofV1>>,
    pub signature: SignatureSet,
}

/// A member report about a topic or one of its posts. The report lives in the
/// board index so the moderation queue sees reports from every topic.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicReportV1 {
    pub topic_id: TopicId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_id: Option<MessageId>,
    pub reporter: MemberId,
    pub reason: ReportReason,
    pub body: SealedBytes,
    pub created_at: i64,
    pub generation: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicReportV1 {
    pub report: TopicReportV1,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<crate::board_state::member_shards::MemberProofV1>>,
}


#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicReportResolutionV1 {
    pub topic_id: TopicId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_id: Option<MessageId>,
    pub reporter: MemberId,
    pub resolved_by: MemberId,
    pub created_at: i64,
    pub generation: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicReportResolutionV1 {
    pub resolution: TopicReportResolutionV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<crate::board_state::ownership::AuthorizedOwnerTransfer>,
    pub signature: SignatureSet,
}

pub type TopicReportKey = (TopicId, Option<MessageId>, MemberId);

impl AuthorizedTopicFlagV1 {
    pub fn digest(&self) -> i64 {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(&self.flag, &mut bytes);
        freenet_scaffold::util::fast_hash(&bytes).0
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct TopicIndexV1 {
    pub entries: Vec<AuthorizedTopicEntryV1>,
    #[serde(default)]
    pub activity: Vec<AuthorizedTopicActivityV1>,
    #[serde(default)]
    pub flags: Vec<AuthorizedTopicFlagV1>,
    #[serde(default)]
    pub reports: Vec<AuthorizedTopicReportV1>,
    #[serde(default)]
    pub report_resolutions: Vec<AuthorizedTopicReportResolutionV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct TopicEntryState {
    pub generation: u64,
    pub digest: i64,
    #[serde(default)]
    pub sig_tie: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct TopicActivityState {
    pub generation: u64,
    #[serde(default)]
    pub sig_tie: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct TopicFlagState {
    pub generation: u64,
    #[serde(default)]
    pub value: bool,
    pub digest: i64,
    #[serde(default)]
    pub sig_tie: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct TopicIndexSummary {
    pub entries: BTreeMap<TopicId, TopicEntryState>,
    pub activity: BTreeMap<TopicId, TopicActivityState>,
    pub flags: BTreeMap<(TopicId, TopicFlagKind), TopicFlagState>,
    pub reports: BTreeMap<TopicReportKey, (u64, u64)>,
    pub report_resolutions: BTreeMap<TopicReportKey, (u64, u64)>,
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct TopicIndexDelta {
    pub entries: Vec<AuthorizedTopicEntryV1>,
    pub activity: Vec<AuthorizedTopicActivityV1>,
    pub flags: Vec<AuthorizedTopicFlagV1>,
    pub reports: Vec<AuthorizedTopicReportV1>,
    pub report_resolutions: Vec<AuthorizedTopicReportResolutionV1>,
}

impl TopicIndexV1 {
    pub fn entry(&self, topic_id: &TopicId) -> Option<&AuthorizedTopicEntryV1> {
        self.entries
            .iter()
            .find(|entry| entry.entry.topic_id == *topic_id)
    }

    pub fn activity_for(&self, topic_id: &TopicId) -> Option<&AuthorizedTopicActivityV1> {
        self.activity
            .iter()
            .find(|entry| entry.activity.topic_id == *topic_id)
    }

    pub fn flag(&self, topic_id: &TopicId, kind: TopicFlagKind) -> Option<&TopicFlagV1> {
        self.flags
            .iter()
            .filter(|entry| entry.flag.topic_id == *topic_id && entry.flag.kind == kind)
            .max_by_key(|entry| entry.flag.generation)
            .map(|entry| &entry.flag)
    }

    pub fn is_pinned(&self, topic_id: &TopicId) -> bool {
        self.flag(topic_id, TopicFlagKind::Pinned)
            .map(|flag| flag.value)
            .unwrap_or(false)
    }

    pub fn is_closed(&self, topic_id: &TopicId) -> bool {
        self.flag(topic_id, TopicFlagKind::Closed)
            .map(|flag| flag.value)
            .unwrap_or(false)
    }

    pub fn is_announced(&self, topic_id: &TopicId) -> bool {
        self.flag(topic_id, TopicFlagKind::Announced)
            .map(|flag| flag.value)
            .unwrap_or(false)
    }

    pub fn is_hidden(&self, topic_id: &TopicId) -> bool {
        self.flag(topic_id, TopicFlagKind::Hidden)
            .map(|flag| flag.value)
            .unwrap_or(false)
    }

    pub fn is_approved(&self, topic_id: &TopicId) -> bool {
        self.flag(topic_id, TopicFlagKind::Approved)
            .map(|flag| flag.value)
            .unwrap_or(true)
    }

    pub fn merged_into(&self, topic_id: &TopicId) -> Option<TopicId> {
        self.flag(topic_id, TopicFlagKind::Merged)
            .filter(|flag| flag.value)
            .and_then(|flag| flag.destination)
    }

    /// Effective section of a topic, after an owner/moderator move. The base
    /// entry keeps the author-signed creation section.
    pub fn section_of(&self, topic_id: &TopicId) -> (Option<SectionId>, Vec<SectionId>) {
        let base = self
            .entry(topic_id)
            .map(|entry| (entry.entry.section, entry.entry.section_chain.clone()))
            .unwrap_or((None, Vec::new()));
        match self.flag(topic_id, TopicFlagKind::Section) {
            Some(flag) if flag.value && flag.section.is_some() => {
                (flag.section, flag.section_chain.clone())
            }
            _ => base,
        }
    }

    /// Current topic part, after a continuation. The entry keeps the part the
    /// author created; any board member may publish a newer `Part` flag.
    pub fn part_of(&self, topic_id: &TopicId) -> u32 {
        match self.flag(topic_id, TopicFlagKind::Part) {
            Some(flag) if flag.value => flag
                .part
                .or_else(|| self.entry(topic_id).map(|entry| entry.entry.part))
                .unwrap_or(0),
            _ => self
                .entry(topic_id)
                .map(|entry| entry.entry.part)
                .unwrap_or(0),
        }
    }

    pub fn next_entry_generation(&self, topic_id: &TopicId) -> u64 {
        self.entry(topic_id)
            .map(|entry| entry.entry.generation.checked_add(1).unwrap_or(u64::MAX - 1))
            .unwrap_or(1)
    }

    fn member_key(
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        signer: MemberId,
        embedded: Option<&VerifyingKeySet>,
    ) -> Result<VerifyingKeySet, String> {
        resolve_signer_key(state, parameters, &signer, embedded)
    }

    fn is_privileged_part_signer(
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        signer: &MemberId,
        created_at: i64,
    ) -> bool {
        let at = crate::board_state::rate_limit::system_time_from_ms(created_at);
        let current_owner = state.ownership.current_owner(parameters);
        let owner_at = state.ownership.owner_at(parameters, at);
        *signer == current_owner
            || (*signer == owner_at && !state.ownership.is_deactivated_at(signer, at))
            || is_board_admin(state, signer)
            || state
                .roles
                .active_roles_of(signer)
                .iter()
                .any(|role| role.can_move_posts)
    }

    fn verify_entry(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedTopicEntryV1,
    ) -> Result<(), String> {
        let value = &entry.entry;
        value.verify_basics()?;
        let required = state.required_sig_algs()?;
        let at = crate::board_state::rate_limit::system_time_from_ms(value.created_at);
        let current_owner_id = state.ownership.current_owner(parameters);
        let owner_at = state.ownership.owner_at(parameters, at);
        let is_active_owner = value.author == current_owner_id
            || (value.author == owner_at && !state.ownership.is_deactivated_at(&value.author, at));
        if !is_active_owner
            && !state
                .members
                .members
                .iter()
                .any(|member| member.member.id() == value.author)
        {
            return Err("topic author is not a board member".to_string());
        }
        let author_key = crate::board_state::roles::signer_key(state, parameters, &value.author)?;
        if let Some(signer_key) = &entry.signer_key {
            if MemberId::from(signer_key) != value.author || *signer_key != author_key {
                return Err("topic entry signer is not the author".to_string());
            }
        }
        if let Some(signer) = entry.signer {
            if signer != value.author {
                return Err("topic entry signer is not the author".to_string());
            }
        }
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            value,
            &entry.signature,
            &author_key,
            &required,
        )
        .map_err(|error| format!("invalid topic entry signature: {error}"))?;
        if let Some(section) = value.section {
            let Some(section_value) = state.sections.section(&section) else {
                return Err("topic section does not exist".to_string());
            };
            if state.sections.chain(&section) != value.section_chain {
                return Err("topic section chain does not match the board".to_string());
            }
            if !section_value.allowed_roles.is_empty()
                && !is_active_owner
                && !is_board_admin(state, &value.author)
            {
                let allowed = state
                    .roles
                    .active_roles_of(&value.author)
                    .iter()
                    .any(|role| section_value.allowed_roles.contains(&role.id));
                if !allowed {
                    return Err("topic author cannot post in this section".to_string());
                }
            }
        }
        Ok(())
    }

    fn verify_activity(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedTopicActivityV1,
    ) -> Result<(), String> {
        let value = &entry.activity;
        if self.entry(&value.topic_id).is_none() {
            return Err("activity targets a missing topic".to_string());
        }
        if value.generation == 0 || value.generation == u64::MAX {
            return Err("activity generation is out of range".to_string());
        }
        if value.part > MAX_TOPIC_PARTS {
            return Err("activity part is out of range".to_string());
        }
        if value.reply_count > 1_000_000 {
            return Err("topic reply count is out of range".to_string());
        }
        if value.pending_approvals > 10_000 {
            return Err("topic pending approvals are out of range".to_string());
        }
        let signer = entry.signer.unwrap_or(parameters.owner_id());
        let at = crate::board_state::rate_limit::system_time_from_ms(value.last_activity);
        let owner_at = state.ownership.owner_at(parameters, at);
        let current_owner = state.ownership.current_owner(parameters);
        let is_authorized_member = signer == current_owner
            || (signer == owner_at && !state.ownership.is_deactivated_at(&signer, at))
            || is_board_admin(state, &signer)
            || state
                .members
                .members
                .iter()
                .any(|member| member.member.id() == signer);
        if !is_authorized_member {
            return Err("topic activity signer is not a board member".to_string());
        }
        let required = state.required_sig_algs()?;
        let key = Self::member_key(state, parameters, signer, entry.signer_key.as_ref())?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            value,
            &entry.signature,
            &key,
            &required,
        )
        .map_err(|error| format!("invalid topic activity signature: {error}"))
    }

    fn verify_flag(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedTopicFlagV1,
    ) -> Result<(), String> {
        let value = &entry.flag;
        let chain = match self.entry(&value.topic_id) {
            Some(topic) => topic.entry.section_chain.clone(),
            None => {
                // Extra section pages (`page > 0`) are compact and immutable
                // once sealed, so flags targeting topics on extra pages live in
                // the section manifest (page 0).
                let list = state
                    .topic_pages
                    .0
                    .as_ref()
                    .filter(|list| !list.data.pages.is_empty())
                    .ok_or("topic flag targets a missing topic")?;
                if state.mode != crate::board_state::BoardModeV1::SectionedTopicIndex {
                    return Err("topic flag targets a missing topic".to_string());
                }
                let manifest_section = list.data.section;
                if !state.sections.exists(&manifest_section) {
                    return Err("topic flag targets a missing section".to_string());
                }
                state.sections.chain(&manifest_section)
            }
        };
        if value.generation == 0 || value.generation == u64::MAX {
            return Err("topic flag generation is out of range".to_string());
        }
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
                if self.entry(&destination).is_some() {
                    if value.section.is_some()
                        || !value.section_chain.is_empty()
                        || !value.destination_sections.is_empty()
                    {
                        return Err("a local merge flag cannot move the section".to_string());
                    }
                } else {
                    // A cross-section or cross-page merge points outside this
                    // index. The flag carries the destination section proof so
                    // the manifest does not need sibling sections or extra pages.
                    let section = value.section.ok_or(
                        "a cross-section merge needs the destination section",
                    )?;
                    verify_flag_destination(state, parameters, value, section)?;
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
            verify_flag_destination(state, parameters, value, section)?;
            if value.scope_chain != chain {
                return Err("a section move must name the current section chain".to_string());
            }
        } else if value.kind == TopicFlagKind::Part {
            if !value.value {
                return Err("a continuation flag must be active".to_string());
            }
            let part = value
                .part
                .ok_or("a continuation flag needs a part")?;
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
            let signer = entry.signer.unwrap_or(parameters.owner_id());
            let at = crate::board_state::rate_limit::system_time_from_ms(value.created_at);
            let owner_at = state.ownership.owner_at(parameters, at);
            let current_owner = state.ownership.current_owner(parameters);
            let is_member = signer == current_owner
                || (signer == owner_at && !state.ownership.is_deactivated_at(&signer, at))
                || state
                    .members
                    .members
                    .iter()
                    .any(|member| member.member.id() == signer);
            if !is_member {
                return Err("only a board member can continue a topic".to_string());
            }
            let required = state.required_sig_algs()?;
            let key = Self::member_key(state, parameters, signer, entry.signer_key.as_ref())?;
            verify_struct_with_algs(
                SIGNING_DOMAIN_BOARD,
                value,
                &entry.signature,
                &key,
                &required,
            )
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
        let required = state.required_sig_algs()?;
        let signer = entry.signer.unwrap_or(parameters.owner_id());
        let key = Self::member_key(state, parameters, signer, entry.signer_key.as_ref())?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            value,
            &entry.signature,
            &key,
            &required,
        )
        .map_err(|error| format!("invalid topic flag signature: {error}"))?;
        let power = match value.kind {
            TopicFlagKind::Pinned | TopicFlagKind::Announced => ModerationPower::Pin,
            TopicFlagKind::Closed => ModerationPower::Close,
            TopicFlagKind::Merged | TopicFlagKind::Section => ModerationPower::Move,
            TopicFlagKind::Hidden | TopicFlagKind::Approved => ModerationPower::Delete,
            TopicFlagKind::Part => unreachable!("part flags are handled above"),
        };
        verify_moderation_authority(
            state,
            parameters,
            &signer,
            power,
            &chain,
            entry.authority.as_deref(),
            crate::board_state::rate_limit::system_time_from_ms(value.created_at),
        )
    }

    fn verify_report(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedTopicReportV1,
    ) -> Result<(), String> {
        let value = &entry.report;
        if self.entry(&value.topic_id).is_none() {
            return Err("report targets a missing topic".to_string());
        }
        if value.generation == 0 || value.generation == u64::MAX {
            return Err("report generation is out of range".to_string());
        }
        if value.body.declared_len() > MAX_TOPIC_REPORT_BYTES {
            return Err("report body is too large".to_string());
        }
        let signer = value.reporter;
        let at = crate::board_state::rate_limit::system_time_from_ms(value.created_at);
        let owner_at = state.ownership.owner_at(parameters, at);
        let current_owner = state.ownership.current_owner(parameters);
        let is_member = signer == current_owner
            || (signer == owner_at && !state.ownership.is_deactivated_at(&signer, at))
            || state
                .members
                .members
                .iter()
                .any(|member| member.member.id() == signer);
        if !is_member {
            return Err("only a board member can report".to_string());
        }
        let required = state.required_sig_algs()?;
        let key = Self::member_key(state, parameters, signer, None)?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            value,
            &entry.signature,
            &key,
            &required,
        )
        .map_err(|error| format!("invalid report signature: {error}"))
    }

    fn verify_report_resolution(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedTopicReportResolutionV1,
    ) -> Result<(), String> {
        let value = &entry.resolution;
        if !self.reports.iter().any(|report| {
            report.report.topic_id == value.topic_id
                && report.report.post_id == value.post_id
                && report.report.reporter == value.reporter
        }) {
            return Err("resolution targets a missing report".to_string());
        }
        if value.generation == 0 || value.generation == u64::MAX {
            return Err("resolution generation is out of range".to_string());
        }
        let required = state.required_sig_algs()?;
        let signer = value.resolved_by;
        let key = Self::member_key(state, parameters, signer, entry.signer_key.as_ref())?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            value,
            &entry.signature,
            &key,
            &required,
        )
        .map_err(|error| format!("invalid resolution signature: {error}"))?;
        let chain = self.section_of(&value.topic_id).1;
        verify_moderation_authority(
            state,
            parameters,
            &signer,
            ModerationPower::Delete,
            &chain,
            entry.authority.as_deref(),
            crate::board_state::rate_limit::system_time_from_ms(value.created_at),
        )
    }

    pub fn report_count(&self, topic_id: &TopicId) -> usize {
        self.reports
            .iter()
            .filter(|entry| entry.report.topic_id == *topic_id)
            .count()
    }

    fn sort(&mut self) {
        self.entries
            .compact_sort_by_key(|entry| (entry.entry.topic_id.0 .0, entry.entry.generation));
        self.activity
            .compact_sort_by_key(|entry| (entry.activity.topic_id.0 .0, entry.activity.generation));
        self.flags.compact_sort_by_key(|entry| {
            (
                entry.flag.topic_id.0 .0,
                entry.flag.kind,
                entry.flag.generation,
            )
        });
        self.reports.compact_sort_by_key(|entry| {
            (
                entry.report.topic_id.0 .0,
                entry.report.post_id.map(|id| id.0 .0),
                entry.report.reporter.0 .0,
                entry.report.generation,
            )
        });
        self.report_resolutions.compact_sort_by_key(|entry| {
            (
                entry.resolution.topic_id.0 .0,
                entry.resolution.post_id.map(|id| id.0 .0),
                entry.resolution.reporter.0 .0,
                entry.resolution.generation,
            )
        });
    }

    /// Keep the highest-generation record per key (matching `apply_delta`
    /// tie-breakers) and restore canonical sort order.
    fn dedup_highest(&mut self) {
        self.entries.compact_sort_by_cached_key(|entry| {
            (
                entry.entry.topic_id.0 .0,
                std::cmp::Reverse(entry.entry.generation),
                entry.digest(),
                sig_tie_hash(&entry.signature),
            )
        });
        self.entries.dedup_by_key(|entry| entry.entry.topic_id);

        self.activity.compact_sort_by_cached_key(|entry| {
            (
                entry.activity.topic_id.0 .0,
                std::cmp::Reverse(entry.activity.generation),
                sig_tie_hash(&entry.signature),
            )
        });
        self.activity.dedup_by_key(|entry| entry.activity.topic_id);

        self.flags.compact_sort_by_cached_key(|entry| {
            (
                entry.flag.topic_id.0 .0,
                entry.flag.kind,
                std::cmp::Reverse(entry.flag.generation),
                entry.flag.value,
                entry.digest(),
                sig_tie_hash(&entry.signature),
            )
        });
        self.flags
            .dedup_by_key(|entry| (entry.flag.topic_id, entry.flag.kind));

        self.reports.compact_sort_by_cached_key(|entry| {
            (
                entry.report.topic_id.0 .0,
                entry.report.post_id.map(|id| id.0 .0),
                entry.report.reporter.0 .0,
                std::cmp::Reverse(entry.report.generation),
                sig_tie_hash(&entry.signature),
            )
        });
        self.reports.dedup_by_key(|entry| {
            (
                entry.report.topic_id,
                entry.report.post_id,
                entry.report.reporter,
            )
        });

        self.report_resolutions.compact_sort_by_cached_key(|entry| {
            (
                entry.resolution.topic_id.0 .0,
                entry.resolution.post_id.map(|id| id.0 .0),
                entry.resolution.reporter.0 .0,
                std::cmp::Reverse(entry.resolution.generation),
                sig_tie_hash(&entry.signature),
            )
        });
        self.report_resolutions.dedup_by_key(|entry| {
            (
                entry.resolution.topic_id,
                entry.resolution.post_id,
                entry.resolution.reporter,
            )
        });

        self.sort();
    }

    fn enforce_deterministic_caps(
        &mut self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) {
        let has_extra_pages = state.mode == crate::board_state::BoardModeV1::SectionedTopicIndex
            && state
                .topic_pages
                .0
                .as_ref()
                .is_some_and(|list| !list.data.pages.is_empty());

        // 1. Entries: per-author sliding window rate limit, then global cap.
        let mut by_author: BTreeMap<MemberId, Vec<AuthorizedTopicEntryV1>> = BTreeMap::new();
        for entry in std::mem::take(&mut self.entries) {
            by_author.entry(entry.entry.author).or_default().push(entry);
        }
        let mut kept_entries = Vec::new();
        for mut list in by_author.into_values() {
            list.compact_sort_by_key(|e| (e.entry.created_at, e.entry.topic_id));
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
        if kept_entries.len() > MAX_TOPICS {
            kept_entries.compact_sort_by_key(|e| (e.entry.created_at, e.entry.topic_id));
            kept_entries.truncate(MAX_TOPICS);
        }
        self.entries = kept_entries;

        let live_topics: HashSet<TopicId> =
            self.entries.iter().map(|e| e.entry.topic_id).collect();

        // 2. Activity: drop orphaned & cap.
        self.activity
            .retain(|a| live_topics.contains(&a.activity.topic_id));
        if self.activity.len() > MAX_TOPIC_ACTIVITY {
            self.activity
                .compact_sort_by_key(|a| (std::cmp::Reverse(a.activity.last_activity), a.activity.topic_id));
            self.activity.truncate(MAX_TOPIC_ACTIVITY);
        }

        // 3. Flags: drop orphaned (unless extra pages exist), enforce non-mod Part caps & total cap.
        if !has_extra_pages {
            self.flags.retain(|f| live_topics.contains(&f.flag.topic_id));
        }
        let founding_owner = parameters.owner_id();
        let mut part_by_member: BTreeMap<MemberId, Vec<AuthorizedTopicFlagV1>> = BTreeMap::new();
        let mut kept_flags = Vec::with_capacity(self.flags.len());
        for flag in std::mem::take(&mut self.flags) {
            let signer = flag.signer.unwrap_or(founding_owner);
            if flag.flag.kind != TopicFlagKind::Part
                || Self::is_privileged_part_signer(state, parameters, &signer, flag.flag.created_at)
            {
                kept_flags.push(flag);
            } else {
                part_by_member.entry(signer).or_default().push(flag);
            }
        }
        for mut list in part_by_member.into_values() {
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
            kept_flags.extend(window_kept);
        }
        if kept_flags.len() > MAX_TOPIC_FLAGS {
            kept_flags.compact_sort_by_cached_key(|f| {
                let signer = f.signer.unwrap_or(founding_owner);
                let is_priv = f.flag.kind != TopicFlagKind::Part
                    || Self::is_privileged_part_signer(
                        state,
                        parameters,
                        &signer,
                        f.flag.created_at,
                    );
                (
                    std::cmp::Reverse(is_priv),
                    std::cmp::Reverse(f.flag.created_at),
                    f.flag.topic_id,
                    f.flag.kind,
                )
            });
            kept_flags.truncate(MAX_TOPIC_FLAGS);
        }
        self.flags = kept_flags;

        // 4. Reports: drop orphaned, per-reporter sliding window, then global cap.
        let mut by_reporter: BTreeMap<MemberId, Vec<AuthorizedTopicReportV1>> = BTreeMap::new();
        for report in std::mem::take(&mut self.reports) {
            if live_topics.contains(&report.report.topic_id) {
                by_reporter
                    .entry(report.report.reporter)
                    .or_default()
                    .push(report);
            }
        }
        let mut kept_reports = Vec::new();
        for mut list in by_reporter.into_values() {
            list.compact_sort_by_key(|r| {
                (
                    r.report.created_at,
                    r.report.topic_id,
                    r.report.post_id,
                    r.report.reporter,
                )
            });
            let mut accepted_times: Vec<i64> = Vec::new();
            for report in list {
                let t = report.report.created_at;
                let in_window = accepted_times
                    .iter()
                    .filter(|&&prev| t.saturating_sub(prev) < REPORT_RATE_WINDOW_MS)
                    .count();
                if in_window < MAX_REPORTS_PER_WINDOW {
                    accepted_times.push(t);
                    kept_reports.push(report);
                }
            }
        }
        if kept_reports.len() > MAX_TOPIC_REPORTS {
            kept_reports.compact_sort_by_key(|r| {
                (
                    r.report.created_at,
                    r.report.topic_id,
                    r.report.post_id,
                    r.report.reporter,
                )
            });
            kept_reports.truncate(MAX_TOPIC_REPORTS);
        }
        self.reports = kept_reports;

        // 5. Report resolutions: drop those targeting missing/evicted reports & cap.
        let live_reports: HashSet<TopicReportKey> = self
            .reports
            .iter()
            .map(|r| (r.report.topic_id, r.report.post_id, r.report.reporter))
            .collect();
        self.report_resolutions.retain(|res| {
            live_reports.contains(&(
                res.resolution.topic_id,
                res.resolution.post_id,
                res.resolution.reporter,
            ))
        });
        if self.report_resolutions.len() > MAX_TOPIC_REPORTS {
            self.report_resolutions.compact_sort_by_key(|res| {
                (
                    res.resolution.created_at,
                    res.resolution.topic_id,
                    res.resolution.post_id,
                    res.resolution.reporter,
                )
            });
            self.report_resolutions.truncate(MAX_TOPIC_REPORTS);
        }
    }
}

impl ComposableState for TopicIndexV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = TopicIndexSummary;
    type Delta = TopicIndexDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        self.verify_limits()?;
        let mut topics = HashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            if !topics.insert(entry.entry.topic_id) {
                return Err("duplicate topic".to_string());
            }
            self.verify_entry(parent_state, parameters, entry)?;
        }
        let mut activity = HashSet::with_capacity(self.activity.len());
        for entry in &self.activity {
            if !activity.insert(entry.activity.topic_id) {
                return Err("duplicate topic activity".to_string());
            }
            self.verify_activity(parent_state, parameters, entry)?;
        }
        let mut flags = HashSet::with_capacity(self.flags.len());
        for entry in &self.flags {
            if !flags.insert((entry.flag.topic_id, entry.flag.kind)) {
                return Err("duplicate topic flag".to_string());
            }
            self.verify_flag(parent_state, parameters, entry)?;
        }
        self.verify_part_flag_caps(parent_state, parameters)?;
        let mut reports = HashSet::with_capacity(self.reports.len());
        for entry in &self.reports {
            if !reports.insert((
                entry.report.topic_id,
                entry.report.post_id,
                entry.report.reporter,
            )) {
                return Err("duplicate topic report".to_string());
            }
            self.verify_report(parent_state, parameters, entry)?;
        }
        let mut resolutions = HashSet::with_capacity(self.report_resolutions.len());
        for entry in &self.report_resolutions {
            if !resolutions.insert((
                entry.resolution.topic_id,
                entry.resolution.post_id,
                entry.resolution.reporter,
            )) {
                return Err("duplicate report resolution".to_string());
            }
            self.verify_report_resolution(parent_state, parameters, entry)?;
        }
        Ok(())
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        TopicIndexSummary {
            entries: self
                .entries
                .iter()
                .map(|entry| {
                    (
                        entry.entry.topic_id,
                        TopicEntryState {
                            generation: entry.entry.generation,
                            digest: entry.digest(),
                            sig_tie: sig_tie(&entry.signature),
                        },
                    )
                })
                .collect(),
            activity: self
                .activity
                .iter()
                .map(|entry| {
                    (
                        entry.activity.topic_id,
                        TopicActivityState {
                            generation: entry.activity.generation,
                            sig_tie: sig_tie(&entry.signature),
                        },
                    )
                })
                .collect(),
            flags: self
                .flags
                .iter()
                .map(|entry| {
                    (
                        (entry.flag.topic_id, entry.flag.kind),
                        TopicFlagState {
                            generation: entry.flag.generation,
                            value: entry.flag.value,
                            digest: entry.digest(),
                            sig_tie: sig_tie(&entry.signature),
                        },
                    )
                })
                .collect(),
            reports: self
                .reports
                .iter()
                .map(|entry| {
                    (
                        (
                            entry.report.topic_id,
                            entry.report.post_id,
                            entry.report.reporter,
                        ),
                        (entry.report.generation, sig_tie(&entry.signature)),
                    )
                })
                .collect(),
            report_resolutions: self
                .report_resolutions
                .iter()
                .map(|entry| {
                    (
                        (
                            entry.resolution.topic_id,
                            entry.resolution.post_id,
                            entry.resolution.reporter,
                        ),
                        (entry.resolution.generation, sig_tie(&entry.signature)),
                    )
                })
                .collect(),
        }
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter(|entry| {
                old_state_summary
                    .entries
                    .get(&entry.entry.topic_id)
                    .map(|known| {
                        let dig = entry.digest();
                        known.generation < entry.entry.generation
                            || (known.generation == entry.entry.generation
                                && (dig < known.digest
                                    || (dig == known.digest
                                        && sig_tie(&entry.signature) < known.sig_tie)))
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        let activity: Vec<_> = self
            .activity
            .iter()
            .filter(|entry| {
                old_state_summary
                    .activity
                    .get(&entry.activity.topic_id)
                    .map(|known| {
                        known.generation < entry.activity.generation
                            || (known.generation == entry.activity.generation
                                && sig_tie(&entry.signature) < known.sig_tie)
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        let flags: Vec<_> = self
            .flags
            .iter()
            .filter(|entry| {
                old_state_summary
                    .flags
                    .get(&(entry.flag.topic_id, entry.flag.kind))
                    .map(|known| {
                        let dig = entry.digest();
                        known.generation < entry.flag.generation
                            || (known.generation == entry.flag.generation
                                && ((!entry.flag.value && known.value)
                                    || (entry.flag.value == known.value
                                        && (dig < known.digest
                                            || (dig == known.digest
                                                && sig_tie(&entry.signature) < known.sig_tie)))))
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        let reports: Vec<_> = self
            .reports
            .iter()
            .filter(|entry| {
                old_state_summary
                    .reports
                    .get(&(
                        entry.report.topic_id,
                        entry.report.post_id,
                        entry.report.reporter,
                    ))
                    .map(|&(known_gen, known_tie)| {
                        known_gen < entry.report.generation
                            || (known_gen == entry.report.generation
                                && sig_tie(&entry.signature) < known_tie)
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        let report_resolutions: Vec<_> = self
            .report_resolutions
            .iter()
            .filter(|entry| {
                old_state_summary
                    .report_resolutions
                    .get(&(
                        entry.resolution.topic_id,
                        entry.resolution.post_id,
                        entry.resolution.reporter,
                    ))
                    .map(|&(known_gen, known_tie)| {
                        known_gen < entry.resolution.generation
                            || (known_gen == entry.resolution.generation
                                && sig_tie(&entry.signature) < known_tie)
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        if entries.is_empty()
            && activity.is_empty()
            && flags.is_empty()
            && reports.is_empty()
            && report_resolutions.is_empty()
        {
            None
        } else {
            Some(TopicIndexDelta {
                entries,
                activity,
                flags,
                reports,
                report_resolutions,
            })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let mut next = self.clone();
        if let Some(delta) = delta {
            for entry in &delta.entries {
                next.verify_entry(parent_state, parameters, entry)?;
                match next
                    .entries
                    .iter_mut()
                    .find(|existing| existing.entry.topic_id == entry.entry.topic_id)
                {
                    Some(existing) => {
                        if existing.entry.author != entry.entry.author {
                            return Err("topic entry update cannot change author".to_string());
                        }
                        if existing.entry.created_at != entry.entry.created_at
                            || existing.entry.header_hash != entry.entry.header_hash
                            || existing.entry.part != entry.entry.part
                            || existing.entry.section != entry.entry.section
                            || existing.entry.section_chain != entry.entry.section_chain
                        {
                            return Err(
                                "topic entry update cannot change immutable topic metadata"
                                    .to_string(),
                            );
                        }
                        let new_dig = entry.digest();
                        let old_dig = existing.digest();
                        let take = entry.entry.generation > existing.entry.generation
                            || (entry.entry.generation == existing.entry.generation
                                && (new_dig < old_dig
                                    || (new_dig == old_dig
                                        && sig_tie_hash(&entry.signature)
                                            < sig_tie_hash(&existing.signature))));
                        if take {
                            *existing = entry.clone();
                        }
                    }
                    None => next.entries.push(entry.clone()),
                }
            }
            for entry in &delta.activity {
                next.verify_activity(parent_state, parameters, entry)?;
                match next
                    .activity
                    .iter_mut()
                    .find(|existing| existing.activity.topic_id == entry.activity.topic_id)
                {
                    Some(existing) => {
                        let take = entry.activity.generation > existing.activity.generation
                            || (entry.activity.generation == existing.activity.generation
                                && sig_tie_hash(&entry.signature)
                                    < sig_tie_hash(&existing.signature));
                        if take {
                            *existing = entry.clone();
                        }
                    }
                    None => next.activity.push(entry.clone()),
                }
            }
            for entry in &delta.flags {
                next.verify_flag(parent_state, parameters, entry)?;
                match next.flags.iter_mut().find(|existing| {
                    existing.flag.topic_id == entry.flag.topic_id
                        && existing.flag.kind == entry.flag.kind
                }) {
                    Some(existing) => {
                        let new_dig = entry.digest();
                        let old_dig = existing.digest();
                        let take = entry.flag.generation > existing.flag.generation
                            || (entry.flag.generation == existing.flag.generation
                                && !entry.flag.value
                                && existing.flag.value)
                            || (entry.flag.generation == existing.flag.generation
                                && entry.flag.value == existing.flag.value
                                && (new_dig < old_dig
                                    || (new_dig == old_dig
                                        && sig_tie_hash(&entry.signature)
                                            < sig_tie_hash(&existing.signature))));
                        if take {
                            *existing = entry.clone();
                        }
                    }
                    None => next.flags.push(entry.clone()),
                }
            }
            for entry in &delta.reports {
                next.verify_report(parent_state, parameters, entry)?;
                match next.reports.iter_mut().find(|existing| {
                    existing.report.topic_id == entry.report.topic_id
                        && existing.report.post_id == entry.report.post_id
                        && existing.report.reporter == entry.report.reporter
                }) {
                    Some(existing) => {
                        let take = entry.report.generation > existing.report.generation
                            || (entry.report.generation == existing.report.generation
                                && sig_tie_hash(&entry.signature)
                                    < sig_tie_hash(&existing.signature));
                        if take {
                            *existing = entry.clone();
                        }
                    }
                    None => next.reports.push(entry.clone()),
                }
            }
            for entry in &delta.report_resolutions {
                next.verify_report_resolution(parent_state, parameters, entry)?;
                match next.report_resolutions.iter_mut().find(|existing| {
                    existing.resolution.topic_id == entry.resolution.topic_id
                        && existing.resolution.post_id == entry.resolution.post_id
                        && existing.resolution.reporter == entry.resolution.reporter
                }) {
                    Some(existing) => {
                        let take = entry.resolution.generation > existing.resolution.generation
                            || (entry.resolution.generation == existing.resolution.generation
                                && sig_tie_hash(&entry.signature)
                                    < sig_tie_hash(&existing.signature));
                        if take {
                            *existing = entry.clone();
                        }
                    }
                    None => next.report_resolutions.push(entry.clone()),
                }
            }
        }
        next.dedup_highest();
        next.enforce_deterministic_caps(parent_state, parameters);
        next.sort();
        next.verify_part_flag_caps(parent_state, parameters)?;
        next.verify_limits()?;
        *self = next;
        Ok(())
    }
}

impl TopicIndexDelta {
    /// A delta that only refreshes activity hints. These are frequent on busy
    /// topics, so the client coalesces their network updates.
    pub fn is_activity_only(&self) -> bool {
        !self.activity.is_empty()
            && self.entries.is_empty()
            && self.flags.is_empty()
            && self.reports.is_empty()
            && self.report_resolutions.is_empty()
    }
}

impl TopicIndexV1 {
    /// Enforce total and windowed caps on non-moderator `Part` continuation flags.
    fn verify_part_flag_caps(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let founding_owner = parameters.owner_id();
        let mut counts: std::collections::HashMap<MemberId, usize> =
            std::collections::HashMap::new();
        let mut non_mod_events = Vec::new();
        for entry in &self.flags {
            if entry.flag.kind != TopicFlagKind::Part {
                continue;
            }
            let signer = entry.signer.unwrap_or(founding_owner);
            if Self::is_privileged_part_signer(state, parameters, &signer, entry.flag.created_at) {
                continue;
            }
            let count = counts.entry(signer).or_insert(0);
            *count += 1;
            if *count > MAX_NON_MODERATOR_PART_FLAGS {
                return Err(format!(
                    "member {signer} exceeded non-moderator continuation flag cap ({MAX_NON_MODERATOR_PART_FLAGS})"
                ));
            }
            non_mod_events.push((signer, entry.flag.created_at));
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

    /// Caps and per-author frequency limits. These do not verify record
    /// signatures, so the delta fast path can run them after applying a
    /// topics-only update.
    pub fn verify_limits(&self) -> Result<(), String> {
        if self.entries.len() > MAX_TOPICS {
            return Err("too many topics".to_string());
        }
        if self.activity.len() > MAX_TOPIC_ACTIVITY {
            return Err("too many topic activity records".to_string());
        }
        if self.flags.len() > MAX_TOPIC_FLAGS {
            return Err("too many topic flags".to_string());
        }
        if self.reports.len() > MAX_TOPIC_REPORTS {
            return Err("too many topic reports".to_string());
        }
        if self.report_resolutions.len() > MAX_TOPIC_REPORTS {
            return Err("too many report resolutions".to_string());
        }
        if let Some(author) = exceeding_member(
            self.entries
                .iter()
                .map(|entry| (entry.entry.author, entry.entry.created_at)),
            TOPIC_RATE_WINDOW_MS,
            MAX_TOPICS_PER_WINDOW,
        ) {
            return Err(format!("too many topics from {author} in the window"));
        }
        if let Some(reporter) = exceeding_member(
            self.reports
                .iter()
                .map(|entry| (entry.report.reporter, entry.report.created_at)),
            REPORT_RATE_WINDOW_MS,
            MAX_REPORTS_PER_WINDOW,
        ) {
            return Err(format!("too many reports from {reporter} in the window"));
        }
        Ok(())
    }

    pub fn cleanup(
        &mut self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) {
        let mut entries = std::mem::take(&mut self.entries);
        entries.retain(|entry| self.verify_entry(state, parameters, entry).is_ok());
        self.entries = entries;
        let live: HashSet<TopicId> = self
            .entries
            .iter()
            .map(|entry| entry.entry.topic_id)
            .collect();
        let mut activity = std::mem::take(&mut self.activity);
        activity.retain(|entry| {
            live.contains(&entry.activity.topic_id)
                && self.verify_activity(state, parameters, entry).is_ok()
        });
        self.activity = activity;
        let has_extra_pages = state.mode == crate::board_state::BoardModeV1::SectionedTopicIndex
            && state
                .topic_pages
                .0
                .as_ref()
                .is_some_and(|list| !list.data.pages.is_empty());
        let mut flags = std::mem::take(&mut self.flags);
        flags.retain(|entry| {
            (live.contains(&entry.flag.topic_id) || has_extra_pages)
                && self.verify_flag(state, parameters, entry).is_ok()
        });
        self.flags = flags;
        let mut reports = std::mem::take(&mut self.reports);
        reports.retain(|entry| {
            live.contains(&entry.report.topic_id)
                && self.verify_report(state, parameters, entry).is_ok()
        });
        self.reports = reports;
        let live_reports: HashSet<TopicReportKey> = self
            .reports
            .iter()
            .map(|r| (r.report.topic_id, r.report.post_id, r.report.reporter))
            .collect();
        let mut resolutions = std::mem::take(&mut self.report_resolutions);
        resolutions.retain(|entry| {
            live_reports.contains(&(
                entry.resolution.topic_id,
                entry.resolution.post_id,
                entry.resolution.reporter,
            )) && self
                .verify_report_resolution(state, parameters, entry)
                .is_ok()
        });
        self.report_resolutions = resolutions;
        self.dedup_highest();
        self.enforce_deterministic_caps(state, parameters);
        self.sort();
    }

    pub fn section_chain_for(&self, sections: &SectionsV1, section: Option<SectionId>) -> Vec<SectionId> {
        section
            .map(|section| sections.chain(&section))
            .unwrap_or_default()
    }
}

/// Validate a flag's embedded `destination_sections` proof records against
/// `section` and `section_chain`. Shared between `TopicIndexV1` and
/// `SectionPageStateV1` so cross-section move/merge proofs obey identical
/// bounds, uniqueness, chain membership, and non-deletion rules.
pub(crate) fn verify_flag_destination_sections(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    destination_sections: &[AuthorizedSectionV1],
    section_chain: &[SectionId],
    section: SectionId,
    check_board_freshness: bool,
) -> Result<(), String> {
    use crate::board_state::sections::MAX_SECTION_CHAIN;

    if destination_sections.len() > MAX_SECTION_CHAIN || section_chain.len() > MAX_SECTION_CHAIN {
        return Err("destination section proof exceeds maximum chain depth".to_string());
    }
    let chain_ids: HashSet<SectionId> = section_chain.iter().copied().collect();
    let mut seen_ids = HashSet::with_capacity(destination_sections.len());
    for entry in destination_sections {
        if !seen_ids.insert(entry.section.id) {
            return Err("destination section proof contains duplicate sections".to_string());
        }
        if entry.section.deleted {
            return Err("destination section proof contains a deleted section".to_string());
        }
        if !chain_ids.contains(&entry.section.id) {
            return Err("destination section proof contains an unrelated section".to_string());
        }
    }
    let proof = SectionsV1 {
        sections: destination_sections.to_vec(),
    };
    if !proof.exists(&section) {
        return Err("the new section proof does not contain the section".to_string());
    }
    if proof.chain(&section) != section_chain {
        return Err("the new section chain does not match the proof".to_string());
    }
    for entry in destination_sections {
        proof.verify_record(state, parameters, entry)?;
        if check_board_freshness {
            if let Some(board_sec) = state
                .sections
                .sections
                .iter()
                .find(|s| s.section.id == entry.section.id)
            {
                if board_sec.section.deleted
                    || board_sec.section.generation > entry.section.generation
                {
                    return Err(
                        "destination section proof is superseded by newer board section state"
                            .to_string(),
                    );
                }
            }
        }
    }
    Ok(())
}

/// Validate the destination of a move or cross-section merge. A child board
/// keeps only its own section chain, so the flag carries the signed
/// destination records; a full board can fall back to its stored sections.
fn verify_flag_destination(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    value: &TopicFlagV1,
    section: SectionId,
) -> Result<(), String> {
    if value.destination_sections.is_empty() {
        if !state.sections.exists(&section) {
            return Err("the new section does not exist".to_string());
        }
        if state.sections.chain(&section) != value.section_chain {
            return Err("the new section chain does not match the board".to_string());
        }
        return Ok(());
    }
    verify_flag_destination_sections(
        state,
        parameters,
        &value.destination_sections,
        &value.section_chain,
        section,
        true,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::board_state::configuration::{
        AuthorizedConfigurationV1, Configuration,
    };
    use crate::board_state::member::{AuthorizedMember, Member};
    use crate::board_state::sections::{AuthorizedSectionV1, SectionV1};
    use crate::board_state::OwnerKeysV1;
    use crate::util::sign_struct;
    use std::time::SystemTime;

    pub(crate) fn owner() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[1u8; 32])
    }

    pub(crate) fn member() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[2u8; 32])
    }

    pub(crate) fn params() -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: owner().key_set_id(),
        }
    }

    pub(crate) fn board() -> ChatBoardStateV1 {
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

    pub(crate) fn topic(author: &ForaSigningKey, section: Option<SectionId>, chain: Vec<SectionId>) -> AuthorizedTopicEntryV1 {
        AuthorizedTopicEntryV1::new(
            TopicEntryV1 {
                topic_id: TopicId::from_bytes([7u8; 32]),
                part: 0,
                protocol_version: TOPIC_PROTOCOL_VERSION,
                author: author.member_id(),
                section,
                section_chain: chain,
                title: SealedBytes::public(b"Title".to_vec()),
                preview: SealedBytes::public(b"Preview".to_vec()),
                header_hash: [9u8; 32],
                created_at: 1,
                generation: 1,
            },
            author,
        )
    }

    pub(crate) fn activity(topic_id: TopicId, generation: u64) -> AuthorizedTopicActivityV1 {
        let value = TopicActivityV1 {
            topic_id,
            part: 0,
            last_activity: 10,
            last_post_id: None,
            reply_count: 1,
            pending_approvals: 0,
            generation,
        };
        AuthorizedTopicActivityV1 {
            signature: sign_struct(&value, &member()),
            activity: value,
            signer: Some(member().member_id()),
            signer_key: Some(member().verifying_key()),
        }
    }

    pub(crate) fn flag(kind: TopicFlagKind, value: bool) -> AuthorizedTopicFlagV1 {
        let flag = TopicFlagV1 {
            topic_id: TopicId::from_bytes([7u8; 32]),
            kind,
            value,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: Vec::new(),
            generation: 1,
            created_at: 1,
        };
        AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag, &owner()),
            flag,
            signer: Some(owner().member_id()),
            signer_key: Some(owner().verifying_key()),
            authority: None,
            proof: None,
        }
    }

    #[test]
    fn a_member_creates_a_topic_entry() {
        let state = board();
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&member(), None, Vec::new()));
        index.verify(&state, &params()).unwrap();
    }

    #[test]
    fn an_outsider_cannot_create_a_topic_entry() {
        let state = board();
        let outsider = ForaSigningKey::from_bytes(&[3u8; 32]);
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&outsider, None, Vec::new()));
        assert!(index.verify(&state, &params()).is_err());
    }

    #[test]
    fn activity_is_signed_by_a_member() {
        let state = board();
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&member(), None, Vec::new()));
        index
            .activity
            .push(activity(TopicId::from_bytes([7u8; 32]), 1));
        index.verify(&state, &params()).unwrap();
    }

    #[test]
    fn the_owner_pins_a_topic() {
        let state = board();
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&member(), None, Vec::new()));
        index.flags.push(flag(TopicFlagKind::Pinned, true));
        index.verify(&state, &params()).unwrap();
        assert!(index.is_pinned(&TopicId::from_bytes([7u8; 32])));
    }

    #[test]
    fn a_member_cannot_pin_a_topic() {
        let state = board();
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&member(), None, Vec::new()));
        let mut pinned = flag(TopicFlagKind::Pinned, true);
        pinned.signature = sign_struct(&pinned.flag, &member());
        pinned.signer = Some(MemberId::from(&member().verifying_key()));
        pinned.signer_key = Some(member().verifying_key());
        index.flags.push(pinned);
        assert!(index.verify(&state, &params()).is_err());
    }

    #[test]
    fn a_topic_can_be_hidden_and_approved() {
        let state = board();
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&member(), None, Vec::new()));
        index.flags.push(flag(TopicFlagKind::Hidden, true));
        index.flags.push(flag(TopicFlagKind::Approved, false));
        index.verify(&state, &params()).unwrap();
        assert!(index.is_hidden(&TopicId::from_bytes([7u8; 32])));
        assert!(!index.is_approved(&TopicId::from_bytes([7u8; 32])));
    }

    #[test]
    fn a_section_chain_must_match_the_board() {
        let mut state = board();
        let section = SectionId::from_bytes([9u8; 32]);
        state.sections.sections.push(AuthorizedSectionV1::new(
            SectionV1 {
                id: section,
                parent: None,
                name: "Test".to_string(),
                description: None,
                icon: None,
                color: "#fff".to_string(),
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
            },
            &owner(),
            None,
        ));
        let mut index = TopicIndexV1::default();
        index
            .entries
            .push(topic(&member(), Some(section), vec![section]));
        index.verify(&state, &params()).unwrap();

        let mut wrong = TopicIndexV1::default();
        wrong
            .entries
            .push(topic(&member(), Some(section), Vec::new()));
        assert!(wrong.verify(&state, &params()).is_err());
    }

    #[test]
    fn a_role_protected_section_rejects_a_member_without_the_role() {
        let mut state = board();
        let section = SectionId::from_bytes([10u8; 32]);
        state.sections.sections.push(AuthorizedSectionV1::new(
            SectionV1 {
                id: section,
                parent: None,
                name: "Staff".to_string(),
                description: None,
                icon: None,
                color: "#fff".to_string(),
                allowed_roles: vec![[5u8; 16]],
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
            },
            &owner(),
            None,
        ));
        let mut index = TopicIndexV1::default();
        index
            .entries
            .push(topic(&member(), Some(section), vec![section]));
        assert!(index.verify(&state, &params()).is_err());
    }

    #[test]
    fn a_title_over_the_limit_is_rejected() {
        let state = board();
        let mut index = TopicIndexV1::default();
        let mut entry = topic(&member(), None, Vec::new());
        entry.entry.title = SealedBytes::public(vec![b'x'; MAX_TOPIC_TITLE_BYTES + 1]);
        index.entries.push(entry);
        assert!(index.verify(&state, &params()).is_err());
    }
}

#[cfg(test)]
mod section_move_tests {
    use super::tests::*;
    use super::*;
    use crate::board_state::sections::{AuthorizedSectionV1, SectionV1};
    use std::time::SystemTime;

    #[test]
    fn a_section_flag_moves_a_topic() {
        let mut state = board();
        let section_a = SectionId::from_bytes([1u8; 32]);
        let section_b = SectionId::from_bytes([2u8; 32]);
        for (id, name) in [(section_a, "A"), (section_b, "B")] {
            state.sections.sections.push(AuthorizedSectionV1::new(
                SectionV1 {
                    id,
                    parent: None,
                    name: name.to_string(),
                    description: None,
                    icon: None,
                    color: "#fff".to_string(),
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
                },
                &owner(),
                None,
            ));
        }
        let mut index = TopicIndexV1::default();
        index
            .entries
            .push(topic(&member(), Some(section_a), vec![section_a]));
        let flag = TopicFlagV1 {
            topic_id: TopicId::from_bytes([7u8; 32]),
            kind: TopicFlagKind::Section,
            value: true,
            destination: None,
            section: Some(section_b),
            section_chain: vec![section_b],
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section_a],
            generation: 1,
            created_at: 1,
        };
        index.flags.push(AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag, &owner()),
            flag,
            signer: Some(MemberId::from(&owner().verifying_key())),
            signer_key: Some(owner().verifying_key()),
            authority: None,
            proof: None,
        });
        index.verify(&state, &params()).unwrap();
        assert_eq!(
            index.section_of(&TopicId::from_bytes([7u8; 32])).0,
            Some(section_b)
        );
    }

    #[test]
    fn a_move_proof_works_without_the_sibling_sections() {
        let mut state = board();
        let section_a = SectionId::from_bytes([1u8; 32]);
        let section_b = SectionId::from_bytes([2u8; 32]);
        for (id, name) in [(section_a, "A"), (section_b, "B")] {
            state.sections.sections.push(AuthorizedSectionV1::new(
                SectionV1 {
                    id,
                    parent: None,
                    name: name.to_string(),
                    description: None,
                    icon: None,
                    color: "#fff".to_string(),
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
                },
                &owner(),
                None,
            ));
        }
        let destination = state.sections.chain_only(&section_b).sections;
        let mut index = TopicIndexV1::default();
        index
            .entries
            .push(topic(&member(), Some(section_a), vec![section_a]));
        let flag = TopicFlagV1 {
            topic_id: TopicId::from_bytes([7u8; 32]),
            kind: TopicFlagKind::Section,
            value: true,
            destination: None,
            section: Some(section_b),
            section_chain: vec![section_b],
            destination_sections: destination,
            part: None,
            scope_chain: vec![section_a],
            generation: 1,
            created_at: 1,
        };
        index.flags.push(AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag, &owner()),
            flag,
            signer: Some(MemberId::from(&owner().verifying_key())),
            signer_key: Some(owner().verifying_key()),
            authority: None,
            proof: None,
        });

        let mut child = state.clone();
        child.sections = state.sections.chain_only(&section_a);
        assert_eq!(child.sections.sections.len(), 1);
        index.verify(&child, &params()).unwrap();

        // The destination proof is signed; changing its content rejects it.
        let mut tampered = index.clone();
        tampered.flags[0].flag.destination_sections[0].section.name = "C".to_string();
        assert!(tampered.verify(&child, &params()).is_err());
    }
}

#[cfg(test)]
mod continuation_flag_tests {
    use super::tests::*;
    use super::*;

    #[test]
    fn a_part_flag_moves_the_index_to_the_next_part() {
        let state = board();
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&member(), None, Vec::new()));
        let flag = TopicFlagV1 {
            topic_id: TopicId::from_bytes([7u8; 32]),
            kind: TopicFlagKind::Part,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: Some(2),
            scope_chain: Vec::new(),
            generation: 1,
            created_at: 1,
        };
        index.flags.push(AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag, &owner()),
            flag,
            signer: Some(MemberId::from(&owner().verifying_key())),
            signer_key: Some(owner().verifying_key()),
            authority: None,
            proof: None,
        });
        index.verify(&state, &params()).unwrap();
        assert_eq!(index.part_of(&TopicId::from_bytes([7u8; 32])), 2);
    }

    #[test]
    fn manifest_accepts_flags_for_topics_on_extra_pages() {
        use crate::board_state::pages::{AuthorizedTopicPageListV1, TopicPageListV1};
        use crate::board_state::sections::{AuthorizedSectionV1, SectionV1};
        use crate::board_state::BoardModeV1;
        use std::time::SystemTime;

        let mut state = board();
        state.mode = BoardModeV1::SectionedTopicIndex;
        let section_id = SectionId::from_bytes([0x44u8; 32]);
        state.sections.sections.push(AuthorizedSectionV1::new(
            SectionV1 {
                id: section_id,
                parent: None,
                name: "Paged".to_string(),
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
            },
            &owner(),
            None,
        ));

        let remote_topic = TopicId::from_bytes([0x99u8; 32]);
        let flag = TopicFlagV1 {
            topic_id: remote_topic,
            kind: TopicFlagKind::Pinned,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section_id],
            generation: 1,
            created_at: 10,
        };
        let mut index = TopicIndexV1::default();
        index.flags.push(AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag, &owner()),
            flag,
            signer: Some(MemberId::from(&owner().verifying_key())),
            signer_key: Some(owner().verifying_key()),
            authority: None,
            proof: None,
        });

        // Without extra pages listed, a flag targeting a missing topic is rejected.
        assert!(index.verify(&state, &params()).is_err());

        // Once the manifest lists page 1, the flag verifies against the manifest section chain.
        state.topic_pages = TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
            section_id,
            vec![1],
            80,
            &owner(),
            10,
        )));
        index.verify(&state, &params()).unwrap();
        assert!(index.is_pinned(&remote_topic));
    }
}

#[cfg(test)]
mod report_tests {
    use super::tests::*;
    use super::*;
    use crate::board_state::reports::ReportReason;

    #[test]
    fn a_member_report_is_indexed() {
        let state = board();
        let mut index = TopicIndexV1::default();
        index.entries.push(topic(&member(), None, Vec::new()));
        let report = TopicReportV1 {
            topic_id: TopicId::from_bytes([7u8; 32]),
            post_id: None,
            reporter: MemberId::from(&member().verifying_key()),
            reason: ReportReason::Other,
            body: SealedBytes::public(b"spam".to_vec()),
            created_at: 1,
            generation: 1,
        };
        index.reports.push(AuthorizedTopicReportV1 {
            signature: sign_struct(&report, &member()),
            report,
            signer_key: Some(member().verifying_key()),
            proof: None,
        });
        index.verify(&state, &params()).unwrap();
        assert_eq!(index.report_count(&TopicId::from_bytes([7u8; 32])), 1);
    }

    #[test]
    fn topic_index_delta_skips_stale_lower_generation_and_heals_equal_generation_ties() {
        let state = board();
        let p = params();

        let make_entry = |gen: u64, title: &[u8]| {
            AuthorizedTopicEntryV1::new(
                TopicEntryV1 {
                    topic_id: TopicId::from_bytes([7u8; 32]),
                    part: 0,
                    protocol_version: TOPIC_PROTOCOL_VERSION,
                    author: MemberId::from(&member().verifying_key()),
                    section: None,
                    section_chain: Vec::new(),
                    title: SealedBytes::public(title.to_vec()),
                    preview: SealedBytes::public(b"Preview".to_vec()),
                    header_hash: [9u8; 32],
                    created_at: 100,
                    generation: gen,
                },
                &member(),
            )
        };

        let mut stale = TopicIndexV1::default();
        stale.entries.push(make_entry(1, b"Old"));

        let mut fresh = TopicIndexV1::default();
        fresh.entries.push(make_entry(2, b"New"));

        // Stale peer must NOT send gen-1 entry to gen-2 peer!
        assert!(stale
            .delta(&state, &p, &fresh.summarize(&state, &p))
            .is_none());

        // Fresh peer MUST send gen-2 entry to gen-1 peer.
        let delta = fresh
            .delta(&state, &p, &stale.summarize(&state, &p))
            .expect("newer entry should be sent");
        assert_eq!(delta.entries.len(), 1);
        assert_eq!(delta.entries[0].entry.generation, 2);

        // Equal-generation concurrent updates heal via digest/signature tie-breaker.
        let mut tied_a = TopicIndexV1::default();
        tied_a.entries.push(make_entry(2, b"Title A"));
        let mut tied_b = TopicIndexV1::default();
        tied_b.entries.push(make_entry(2, b"Title B"));

        let d_ab = tied_a.delta(&state, &p, &tied_b.summarize(&state, &p));
        let d_ba = tied_b.delta(&state, &p, &tied_a.summarize(&state, &p));
        assert!(d_ab.is_some() ^ d_ba.is_some());
        tied_a.apply_delta(&state, &p, &d_ba).unwrap();
        tied_b.apply_delta(&state, &p, &d_ab).unwrap();
        assert_eq!(tied_a, tied_b);
    }
}
