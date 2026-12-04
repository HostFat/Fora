//! Topic index stored in the board: titles, activity hints and moderation
//! flags. The discussion itself lives in the topic contract.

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
pub const MAX_TOPIC_PARTS: u32 = 64;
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
        if self.generation == 0 {
            return Err("topic entry generation must be positive".to_string());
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_admins: Vec<crate::board_state::admin::AuthorizedAdmin>,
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
            .map(|entry| entry.entry.generation + 1)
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

    fn verify_entry(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        entry: &AuthorizedTopicEntryV1,
    ) -> Result<(), String> {
        let value = &entry.entry;
        value.verify_basics()?;
        let required = state.required_sig_algs()?;
        let current_owner_id = state.ownership.current_owner(parameters);
        if value.author != parameters.owner_id()
            && value.author != current_owner_id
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
            if MemberId::from(signer_key) != value.author {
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
            if !section_value.allowed_roles.is_empty() {
                let owner = state.ownership.current_owner(parameters);
                if value.author != owner
                    && value.author != parameters.owner_id()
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
        if value.generation == 0 {
            return Err("activity generation must be positive".to_string());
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
        let is_authorized_member = signer == parameters.owner_id()
            || signer == state.ownership.current_owner(parameters)
            || state
                .admin
                .admins
                .iter()
                .any(|admin| admin.admin.id() == signer)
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
        if value.generation == 0 {
            return Err("topic flag generation must be positive".to_string());
        }
        if value.kind == TopicFlagKind::Merged {
            if value.value && value.destination.is_none() {
                return Err("a merged topic needs a destination".to_string());
            }
            if value.destination == Some(value.topic_id) {
                return Err("a topic cannot merge into itself".to_string());
            }
            if let Some(destination) = value.destination {
                if self.entry(&destination).is_some() {
                    if value.section.is_some() || !value.section_chain.is_empty() {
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
            let section = value
                .section
                .ok_or("a section move needs a destination section")?;
            verify_flag_destination(state, parameters, value, section)?;
            if value.destination.is_some() {
                return Err("a section move cannot carry a topic destination".to_string());
            }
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
            {
                return Err("a continuation flag only carries a part".to_string());
            }
            let signer = entry.signer.unwrap_or(parameters.owner_id());
            let is_member = signer == parameters.owner_id()
                || signer == state.ownership.current_owner(parameters)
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
        if value.generation == 0 {
            return Err("report generation must be positive".to_string());
        }
        if value.body.declared_len() > MAX_TOPIC_REPORT_BYTES {
            return Err("report body is too large".to_string());
        }
        let required = state.required_sig_algs()?;
        let signer = value.reporter;
        let key = Self::member_key(state, parameters, signer, None)?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            value,
            &entry.signature,
            &key,
            &required,
        )
        .map_err(|error| format!("invalid report signature: {error}"))?;
        if signer != parameters.owner_id()
            && !state
                .members
                .members
                .iter()
                .any(|member| member.member.id() == signer)
        {
            return Err("only a board member can report".to_string());
        }
        Ok(())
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
        if value.generation == 0 {
            return Err("resolution generation must be positive".to_string());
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
            .sort_by_key(|entry| (entry.entry.topic_id.0 .0, entry.entry.generation));
        self.activity
            .sort_by_key(|entry| (entry.activity.topic_id.0 .0, entry.activity.generation));
        self.flags.sort_by_key(|entry| {
            (
                entry.flag.topic_id.0 .0,
                entry.flag.kind,
                entry.flag.generation,
            )
        });
        self.reports.sort_by_key(|entry| {
            (
                entry.report.topic_id.0 .0,
                entry.report.post_id.map(|id| id.0 .0),
                entry.report.reporter.0 .0,
                entry.report.generation,
            )
        });
        self.report_resolutions.sort_by_key(|entry| {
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
        self.entries.sort_by_key(|entry| {
            (
                entry.entry.topic_id.0 .0,
                std::cmp::Reverse(entry.entry.generation),
                entry.digest(),
            )
        });
        self.entries.dedup_by_key(|entry| entry.entry.topic_id);

        self.activity.sort_by_key(|entry| {
            (
                entry.activity.topic_id.0 .0,
                std::cmp::Reverse(entry.activity.generation),
                sig_tie_hash(&entry.signature),
            )
        });
        self.activity.dedup_by_key(|entry| entry.activity.topic_id);

        self.flags.sort_by_key(|entry| {
            (
                entry.flag.topic_id.0 .0,
                entry.flag.kind,
                std::cmp::Reverse(entry.flag.generation),
                entry.flag.value,
                entry.digest(),
            )
        });
        self.flags
            .dedup_by_key(|entry| (entry.flag.topic_id, entry.flag.kind));

        self.reports.sort_by_key(|entry| {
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

        self.report_resolutions.sort_by_key(|entry| {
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
        let mut topics = HashSet::new();
        for entry in &self.entries {
            if !topics.insert(entry.entry.topic_id) {
                return Err("duplicate topic".to_string());
            }
            self.verify_entry(parent_state, parameters, entry)?;
        }
        let mut activity = HashSet::new();
        for entry in &self.activity {
            if !activity.insert(entry.activity.topic_id) {
                return Err("duplicate topic activity".to_string());
            }
            self.verify_activity(parent_state, parameters, entry)?;
        }
        let mut flags = HashSet::new();
        for entry in &self.flags {
            if !flags.insert((entry.flag.topic_id, entry.flag.kind)) {
                return Err("duplicate topic flag".to_string());
            }
            self.verify_flag(parent_state, parameters, entry)?;
        }
        self.verify_part_flag_caps(parent_state, parameters)?;
        let mut reports = HashSet::new();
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
        let mut resolutions = HashSet::new();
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
                        known.generation < entry.entry.generation
                            || (known.generation == entry.entry.generation
                                && entry.digest() < known.digest)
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
                        known.generation < entry.flag.generation
                            || (known.generation == entry.flag.generation
                                && ((!entry.flag.value && known.value)
                                    || (entry.flag.value == known.value
                                        && entry.digest() < known.digest)))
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
        if let Some(delta) = delta {
            for entry in &delta.entries {
                self.verify_entry(parent_state, parameters, entry)?;
                match self
                    .entries
                    .iter_mut()
                    .find(|existing| existing.entry.topic_id == entry.entry.topic_id)
                {
                    Some(existing) => {
                        if existing.entry.author != entry.entry.author {
                            return Err("topic entry update cannot change author".to_string());
                        }
                        let take = entry.entry.generation > existing.entry.generation
                            || (entry.entry.generation == existing.entry.generation
                                && entry.digest() < existing.digest());
                        if take {
                            *existing = entry.clone();
                        }
                    }
                    None => self.entries.push(entry.clone()),
                }
            }
            for entry in &delta.activity {
                self.verify_activity(parent_state, parameters, entry)?;
                match self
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
                    None => self.activity.push(entry.clone()),
                }
            }
            for entry in &delta.flags {
                self.verify_flag(parent_state, parameters, entry)?;
                match self.flags.iter_mut().find(|existing| {
                    existing.flag.topic_id == entry.flag.topic_id
                        && existing.flag.kind == entry.flag.kind
                }) {
                    Some(existing) => {
                        let take = entry.flag.generation > existing.flag.generation
                            || (entry.flag.generation == existing.flag.generation
                                && !entry.flag.value
                                && existing.flag.value)
                            || (entry.flag.generation == existing.flag.generation
                                && entry.flag.value == existing.flag.value
                                && entry.digest() < existing.digest());
                        if take {
                            *existing = entry.clone();
                        }
                    }
                    None => self.flags.push(entry.clone()),
                }
            }
            for entry in &delta.reports {
                self.verify_report(parent_state, parameters, entry)?;
                match self.reports.iter_mut().find(|existing| {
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
                    None => self.reports.push(entry.clone()),
                }
            }
            for entry in &delta.report_resolutions {
                self.verify_report_resolution(parent_state, parameters, entry)?;
                match self.report_resolutions.iter_mut().find(|existing| {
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
                    None => self.report_resolutions.push(entry.clone()),
                }
            }
        }
        self.dedup_highest();
        self.verify_part_flag_caps(parent_state, parameters)?;
        self.verify_limits()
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
        let current_owner = state.ownership.current_owner(parameters);
        let mut counts: std::collections::HashMap<MemberId, usize> =
            std::collections::HashMap::new();
        let mut non_mod_events = Vec::new();
        for entry in &self.flags {
            if entry.flag.kind != TopicFlagKind::Part {
                continue;
            }
            let signer = entry.signer.unwrap_or(founding_owner);
            let is_privileged = signer == founding_owner
                || signer == current_owner
                || is_board_admin(state, &signer)
                || state
                    .roles
                    .active_roles_of(&signer)
                    .iter()
                    .any(|role| role.can_move_posts);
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
        let mut resolutions = std::mem::take(&mut self.report_resolutions);
        resolutions.retain(|entry| {
            live.contains(&entry.resolution.topic_id)
                && self.reports.iter().any(|report| {
                    report.report.topic_id == entry.resolution.topic_id
                        && report.report.post_id == entry.resolution.post_id
                        && report.report.reporter == entry.resolution.reporter
                })
                && self.verify_report_resolution(state, parameters, entry).is_ok()
        });
        self.report_resolutions = resolutions;
        self.dedup_highest();
    }

    pub fn section_chain_for(&self, sections: &SectionsV1, section: Option<SectionId>) -> Vec<SectionId> {
        section
            .map(|section| sections.chain(&section))
            .unwrap_or_default()
    }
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
    let proof = SectionsV1 {
        sections: value.destination_sections.clone(),
    };
    if !proof.exists(&section) {
        return Err("the new section proof does not contain the section".to_string());
    }
    if proof.chain(&section) != value.section_chain {
        return Err("the new section chain does not match the proof".to_string());
    }
    for entry in &value.destination_sections {
        state.sections.verify_record(state, parameters, entry)?;
    }
    Ok(())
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
