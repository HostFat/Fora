//! Compact append-only post pages (`part > 0`) for `plaza-topic`.
//!
//! Part 0 (`TopicStateV1`) holds the topic head (title, body, section snapshot,
//! topic-level moderation flags/edits/moves/merges, canonical authority) plus
//! the first slice of replies. Once a discussion grows past a page (default 50
//! posts, or manual continuation), new replies are written to compact
//! append-only pages (`part = 1, 2, ...`) backed by `TopicPageStateV1`:
//!
//! - A reply writes only the active page (never touches `part 0` or older pages).
//! - Extra pages carry a small signed `TopicPageHeaderV1` instead of duplicating
//!   the full 64 KiB topic body, section snapshot, topic-level flags, or
//!   historical participants from earlier pages.
//! - When a page fills up and the next page opens, the owner (or an active
//!   admin) can seal it with `AuthorizedTopicPageSealV1`. Sealing freezes
//!   `posts`, `actions`, and `approvals` under a BLAKE3 `content_digest` and
//!   strips `participants`, `trust`, and heavy `authority` fields, reducing
//!   bootstrap verification from O(posts + participants) Ed25519 checks to 1
//!   seal signature + 1 BLAKE3 digest.
//! - Post-seal author edits/deletes and owner/admin moderation continue to work
//!   through `post_seal_actions` without mutating the sealed digest.

use fora_core::sort::CompactSort;
use crate::{
    actions_would_compact, active_roles_of_at, approval_tie_hash, approval_tie_u64,
    build_board_view, decode_move_snapshot, default_true, encode, enforce_actions_cap,
    enforce_approvals_cap, enforce_participants_cap, enforce_posts_rate_limit_and_cap,
    has_moderation_power_at, hash_prefix_bytes, is_member_suspended,
    is_owner_or_admin_at, is_participant_or_ancestor_banned,
    merge_action, merge_admins, merge_approval, merge_authority, merge_edit_purge_witness,
    merge_generation, merge_ownership, merge_participant, merge_post_entry,
    merge_source_configuration, merge_trust,
    normalize_approvals, normalize_participants, normalize_trust,
    participant_has_valid_ghostkey_cached, policy_applies_at, post_cycle, resolve_author_key,
    role_active_at, sign_topic_struct_with_algs, summarize_approvals, summarize_participants,
    summarize_trust, trust_tie_hash, trust_tie_u64, value_hash, verify_approval_record_common,
    verify_authority_records, verify_authorized_section_snapshot, verify_board_config_snapshot,
    verify_close_proof_authority, verify_owner_or_admin, verify_participant_record,
    verify_participants_list, verify_posts_rate_limit_state, verify_topic_struct_with_algs,
    verify_trust_records, AuthorizedParticipantV1, AuthorizedSectionSnapshotV1,
    AuthorizedTopicActionV1, AuthorizedTopicApprovalV1, AuthorizedTopicHeaderV1,
    AuthorizedTopicPostV1, AuthorizedTrustV1, MoveSnapshotPayload, PostEditV1, SectionId,
    TopicActionKind, TopicAuthorityV1, TopicGenerationV1, TopicParamsV1, TopicPowUpdateV1,
    MAX_ACTIONS,
    MAX_APPROVALS, MAX_IMAGES_PER_POST, MAX_JOIN_DEPTH, MAX_PARTS, MAX_POSTS,
    MAX_POST_BYTES, MAX_REACTION_PAYLOAD_BYTES, PROTOCOL_VERSION,
};
use freenet_scaffold::ComposableState;
use fora_core::board_state::configuration::{
    AuthorizedConfigurationV1, EditHistoryPolicy, DEFAULT_MAX_ANIMATED_IMAGE_BYTES,
    DEFAULT_MAX_IMAGE_BYTES,
};
use fora_core::board_state::identity_proof::{post_pow_bits, MAX_POST_POW_BITS};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_shards::{merge_owner_keys, verify_owner_keys_binding};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::rate_limit::system_time_from_ms;
use fora_core::board_state::roles::{
    resolve_signer_key, verify_moderation_authority, AuthorityProof, ModerationPower, RoleId,
};
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::crypto::{
    sig_tie_hash, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, REQUIRED_DEFAULT,
};
use fora_core::ChatBoardStateV1;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Default number of posts per topic page before auto-continuing to the next
/// append-only page. Keeps per-reply broadcasts small with hybrid PQ signatures.
pub const DEFAULT_TOPIC_PAGE_SIZE: usize = 25;
/// Minimum allowed `max_posts` on a continuation page, preventing members from
/// exhausting `MAX_PARTS` with tiny 1-post pages.
pub const MIN_TOPIC_PAGE_SIZE: usize = DEFAULT_TOPIC_PAGE_SIZE;
/// Hard contract cap on posts in one append-only page.
pub const MAX_TOPIC_PAGE_POSTS: usize = MAX_POSTS;
/// Maximum serialized CBOR size of a compact append-only topic page (`part > 0`).
pub const MAX_TOPIC_PAGE_BYTES: usize = 512 * 1024;
pub const MAX_TOPIC_PAGE_PARTICIPANTS: usize = 512;
pub const MAX_TOPIC_PAGE_ACTIONS: usize = MAX_ACTIONS;
pub const MAX_TOPIC_PAGE_APPROVALS: usize = MAX_APPROVALS;
pub const MAX_POST_SEAL_ACTIONS: usize = 150;

const _: () = assert!(
    1 + MAX_TOPIC_PAGE_POSTS + 1 + 1 + MAX_TOPIC_PAGE_ACTIONS + MAX_TOPIC_PAGE_APPROVALS
        <= MAX_TOPIC_PAGE_PARTICIPANTS
);

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn has_sealed_retained_config(cfg: &AuthorizedConfigurationV1) -> bool {
    cfg.configuration
        .required_sig_algs()
        .map(|algs| algs.as_slice() != REQUIRED_DEFAULT)
        .unwrap_or(true)
        || cfg.configuration.edit_history_policy == EditHistoryPolicy::PurgedOnNetwork
}

/// Small signed header that anchors an append-only topic page (`part > 0`) to
/// the topic head (`part == 0`) and previous page without duplicating the full
/// topic title, body, section snapshot, or historical participants.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicPageHeaderV1 {
    pub topic_id: [u8; 32],
    pub part: u32,
    /// BLAKE3 hash of `TopicHeaderV1` on `part == 0`.
    pub header_hash: [u8; 32],
    /// BLAKE3 hash of the encoded previous part (`part - 1`), forming an
    /// append-only hash chain across pages.
    pub previous_hash: [u8; 32],
    pub topic_author: MemberId,
    #[serde(default)]
    pub auto_moderated: bool,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub initial_post_pow_bits: u8,
    #[serde(default)]
    pub section_chain: Vec<SectionId>,
    #[serde(default)]
    pub allowed_roles: Vec<RoleId>,
    #[serde(default = "default_true")]
    pub images_allowed: bool,
    pub max_posts: u32,
    pub creator: MemberId,
    pub created_at: i64,
}

impl TopicPageHeaderV1 {
    pub fn verify(&self, params: &TopicParamsV1) -> Result<(), String> {
        params.verify()?;
        if params.part == 0 {
            return Err("compact topic pages require part > 0".to_string());
        }
        if self.topic_id != params.topic_id {
            return Err("page header topic id does not match the parameters".to_string());
        }
        if self.part != params.part {
            return Err("page header part does not match the parameters".to_string());
        }
        if self.header_hash == [0u8; 32] {
            return Err("page header_hash cannot be empty".to_string());
        }
        if self.previous_hash == [0u8; 32] {
            return Err("page previous_hash cannot be empty".to_string());
        }
        if (self.max_posts as usize) < MIN_TOPIC_PAGE_SIZE
            || self.max_posts as usize > MAX_TOPIC_PAGE_POSTS
        {
            return Err("page max_posts is out of range".to_string());
        }
        if self.section_chain.len() > 64 {
            return Err("page section chain is too deep".to_string());
        }
        if self.created_at < 0 || self.created_at == i64::MAX {
            return Err("page header timestamp is out of range".to_string());
        }
        if self.initial_post_pow_bits > MAX_POST_POW_BITS {
            return Err("page initial_post_pow_bits exceeds maximum".to_string());
        }
        if self.initial_post_pow_bits > 0 && !self.auto_moderated {
            return Err("page initial_post_pow_bits requires auto_moderated".to_string());
        }
        Ok(())
    }

    pub fn hash(&self) -> [u8; 32] {
        value_hash(self)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicPageHeaderV1 {
    pub header: TopicPageHeaderV1,
    pub creator_key: VerifyingKeySet,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedTopicPageHeaderV1 {
    pub fn new(header: TopicPageHeaderV1, signing_key: &ForaSigningKey) -> Self {
        Self::new_with_algs(header, signing_key, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        header: TopicPageHeaderV1,
        signing_key: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_topic_struct_with_algs(&header, signing_key, algs),
            creator_key: signing_key.verifying_key(),
            header,
            authority: None,
        }
    }

    pub fn with_authority(mut self, authority: AuthorityProof) -> Self {
        self.authority = Some(Box::new(authority));
        self
    }

    pub fn verify(&self, params: &TopicParamsV1) -> Result<(), String> {
        self.verify_with_algs(params, REQUIRED_DEFAULT)
    }

    pub fn verify_with_algs(
        &self,
        params: &TopicParamsV1,
        required: &[AlgId],
    ) -> Result<(), String> {
        self.header.verify(params)?;
        if MemberId::from(&self.creator_key) != self.header.creator {
            return Err("page header creator key does not match creator".to_string());
        }
        verify_topic_struct_with_algs(&self.header, &self.signature, &self.creator_key, required)
            .map_err(|error| format!("invalid page header signature: {error}"))
    }

    pub fn hash(&self) -> [u8; 32] {
        self.header.hash()
    }
}

/// Cryptographic proof anchoring a member-created continuation page (`part > 0`)
/// to the signed `part == 0` topic header (and any section snapshot / move /
/// dynamic PoW action), preventing non-admin creators from forging `topic_author`,
/// `auto_moderated`, `initial_post_pow_bits`, `section_chain`, `allowed_roles`,
/// or `images_allowed`. Stripped by [`TopicPageStateV1::compact_for_seal`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicPageHeadProofV1 {
    pub topic_header: AuthorizedTopicHeaderV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_author_participant: Option<AuthorizedParticipantV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_snapshot: Option<AuthorizedSectionSnapshotV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_action: Option<AuthorizedTopicActionV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_pow_action: Option<AuthorizedTopicActionV1>,
}

/// Owner/admin-signed cryptographic seal over a closed topic page (or over the
/// posts of `part == 0`). Once sealed, posts are immutable and bootstrap
/// verification reduces to checking this seal signature and `content_digest`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicPageSealV1 {
    pub topic_id: [u8; 32],
    pub part: u32,
    pub post_count: u32,
    pub action_count: u32,
    pub approval_count: u32,
    /// BLAKE3 digest over canonical CBOR of `(header, posts, actions, approvals)`
    /// for `part > 0`, or canonical CBOR of `posts` for `part == 0`.
    pub content_digest: [u8; 32],
    /// Next page number (always `part + 1`).
    pub next_part: u32,
    pub sealed_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicPageSealV1 {
    pub seal: TopicPageSealV1,
    pub signer: MemberId,
    pub signer_key: VerifyingKeySet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedTopicPageSealV1 {
    pub fn new(
        seal: TopicPageSealV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        Self::new_with_algs(seal, signing_key, authority, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        seal: TopicPageSealV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
        algs: &[AlgId],
    ) -> Self {
        let signer_key = signing_key.verifying_key();
        Self {
            signature: sign_topic_struct_with_algs(&seal, signing_key, algs),
            signer: MemberId::from(&signer_key),
            signer_key,
            authority: authority.map(Box::new),
            seal,
        }
    }

    pub fn verify_signature(&self) -> Result<(), String> {
        self.verify_signature_with_algs(REQUIRED_DEFAULT)
    }

    pub fn verify_signature_with_algs(&self, required: &[AlgId]) -> Result<(), String> {
        if MemberId::from(&self.signer_key) != self.signer {
            return Err("page seal signer key does not match signer".to_string());
        }
        verify_topic_struct_with_algs(&self.seal, &self.signature, &self.signer_key, required)
            .map_err(|error| format!("invalid topic page seal signature: {error}"))
    }

    pub fn hash(&self) -> [u8; 32] {
        value_hash(&self.seal)
    }
}

pub(crate) fn seal_summary_hash(seal: &AuthorizedTopicPageSealV1) -> [u8; 32] {
    value_hash(&(&seal.seal, seal.signer, sig_tie_hash(&seal.signature)))
}

pub(crate) fn verify_page_seal_authority(
    seal: &AuthorizedTopicPageSealV1,
    view: &ChatBoardStateV1,
    board_params: &ChatBoardParametersV1,
) -> Result<(), String> {
    if seal.seal.sealed_at < 0 || seal.seal.sealed_at == i64::MAX {
        return Err("topic page seal timestamp is out of range".to_string());
    }
    let required = view.required_sig_algs()?;
    seal.verify_signature_with_algs(&required)?;
    verify_owner_or_admin(
        view,
        board_params,
        &seal.signer,
        seal.authority.as_deref(),
        system_time_from_ms(seal.seal.sealed_at),
    )
    .map_err(|error| format!("unauthorized topic page seal: {error}"))
}

pub(crate) fn compare_seals(
    left: &AuthorizedTopicPageSealV1,
    right: &AuthorizedTopicPageSealV1,
) -> std::cmp::Ordering {
    left.seal
        .post_count
        .cmp(&right.seal.post_count)
        .then_with(|| right.seal.sealed_at.cmp(&left.seal.sealed_at))
        .then_with(|| right.seal.content_digest.cmp(&left.seal.content_digest))
        .then_with(|| sig_tie_hash(&right.signature).cmp(&sig_tie_hash(&left.signature)))
        .then_with(|| value_hash(right).cmp(&value_hash(left)))
}

type PostDigestEntry = (MessageId, MemberId, Option<MessageId>, i64, [u8; 16], [u8; 32]);

/// Purge-invariant commitment over a page's posts: each post's `MessageId` key
/// is `BLAKE3(cbor(original_post))`, and its signature digest commits to the
/// original signature. Physically erasing `content` and `images` on `Purge`
/// keeps this digest identical so sealed pages remain verifiable after post-seal purges.
pub(crate) fn canonical_posts_digest(
    posts: &BTreeMap<MessageId, AuthorizedTopicPostV1>,
) -> Result<[u8; 32], String> {
    let entries: Vec<PostDigestEntry> = posts
        .iter()
        .map(|(id, entry)| {
            (
                *id,
                entry.post.author,
                entry.post.parent,
                entry.post.created_at,
                entry.post.nonce,
                sig_tie_hash(&entry.signature),
            )
        })
        .collect();
    let bytes = encode(&entries)?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn canonical_action_commitment(action: &AuthorizedTopicActionV1) -> [u8; 32] {
    if matches!(action.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll) {
        value_hash(&(
            action.action.kind,
            action.action.target,
            action.action.generation,
            action.action.created_at,
            action.action.signer,
            sig_tie_hash(&action.signature),
        ))
    } else {
        value_hash(&(action.id(), sig_tie_hash(&action.signature)))
    }
}

/// Merge an action into a sealed page's pre-seal `actions` list without
/// collapsing distinct purged `Edit`/`EditPoll` records whose empty payloads
/// give them the same `action.id()` (differentiated by `sig_tie_hash`).
fn merge_sealed_action(
    actions: &mut Vec<AuthorizedTopicActionV1>,
    incoming: &AuthorizedTopicActionV1,
) {
    let is_erased_edit = matches!(
        incoming.action.kind,
        TopicActionKind::Edit | TopicActionKind::EditPoll
    ) && incoming.action.payload == SealedBytes::public(Vec::new());
    if is_erased_edit {
        let commitment = canonical_action_commitment(incoming);
        if let Some(existing) = actions.iter_mut().find(|existing| {
            matches!(
                existing.action.kind,
                TopicActionKind::Edit | TopicActionKind::EditPoll
            ) && canonical_action_commitment(existing) == commitment
        }) {
            *existing = incoming.clone();
        } else {
            actions.push(incoming.clone());
        }
    } else {
        merge_action(actions, incoming);
    }
}

fn canonical_page_content_digest(
    header: &AuthorizedTopicPageHeaderV1,
    posts: &BTreeMap<MessageId, AuthorizedTopicPostV1>,
    actions: &[AuthorizedTopicActionV1],
    approvals: &[AuthorizedTopicApprovalV1],
) -> Result<[u8; 32], String> {
    let posts_digest = canonical_posts_digest(posts)?;
    let mut action_commitments: Vec<[u8; 32]> = actions
        .iter()
        .map(canonical_action_commitment)
        .collect();
    action_commitments.compact_sort();
    let mut sorted_approvals: Vec<&AuthorizedTopicApprovalV1> = approvals.iter().collect();
    sorted_approvals.compact_sort_by_cached_key(|a| {
        (
            a.approval.target.0 .0,
            a.approval.generation,
            a.approval.signed_by.0 .0,
            approval_tie_hash(a),
        )
    });
    let bytes = encode(&(header, posts_digest, action_commitments, sorted_approvals))?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn is_page_post_action_kind(kind: TopicActionKind) -> bool {
    matches!(
        kind,
        TopicActionKind::Edit
            | TopicActionKind::Delete
            | TopicActionKind::Hide
            | TopicActionKind::Restore
            | TopicActionKind::Purge
            | TopicActionKind::Split
            | TopicActionKind::Approve
            | TopicActionKind::Reject
            | TopicActionKind::EditPoll
            | TopicActionKind::React
            | TopicActionKind::Unreact
            | TopicActionKind::Vote
    )
}

fn is_post_seal_admin_action_kind(kind: TopicActionKind) -> bool {
    matches!(
        kind,
        TopicActionKind::Edit
            | TopicActionKind::Delete
            | TopicActionKind::Hide
            | TopicActionKind::Restore
            | TopicActionKind::Purge
            | TopicActionKind::Split
    )
}

/// Compact append-only state for topic pages `part > 0`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicPageStateV1 {
    pub version: u16,
    /// Founding board owner's full hybrid [`VerifyingKeySet`], bound to `TopicParamsV1.board_owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_owner_keys: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<AuthorizedTopicPageHeaderV1>,
    /// Proof anchoring a non-admin-created page header to `part == 0`.
    /// Stripped when sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_proof: Option<Box<TopicPageHeadProofV1>>,
    #[serde(default)]
    pub authority: TopicAuthorityV1,
    #[serde(default)]
    pub participants: Vec<AuthorizedParticipantV1>,
    #[serde(default)]
    pub trust: Vec<AuthorizedTrustV1>,
    #[serde(default)]
    pub posts: BTreeMap<MessageId, AuthorizedTopicPostV1>,
    #[serde(default)]
    pub actions: Vec<AuthorizedTopicActionV1>,
    #[serde(default)]
    pub approvals: Vec<AuthorizedTopicApprovalV1>,
    #[serde(default)]
    pub generation: TopicGenerationV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<AuthorizedTopicPageSealV1>,
    #[serde(default)]
    pub post_seal_actions: Vec<AuthorizedTopicActionV1>,
}

impl Default for TopicPageStateV1 {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            board_owner_keys: None,
            header: None,
            head_proof: None,
            authority: TopicAuthorityV1::default(),
            participants: Vec::new(),
            trust: Vec::new(),
            posts: BTreeMap::new(),
            actions: Vec::new(),
            approvals: Vec::new(),
            generation: TopicGenerationV1::default(),
            seal: None,
            post_seal_actions: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct TopicPageDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_owner_keys: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<AuthorizedTopicPageHeaderV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_proof: Option<Box<TopicPageHeadProofV1>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<TopicAuthorityV1>,
    #[serde(default)]
    pub participants: Vec<AuthorizedParticipantV1>,
    #[serde(default)]
    pub trust: Vec<AuthorizedTrustV1>,
    #[serde(default)]
    pub posts: Vec<AuthorizedTopicPostV1>,
    #[serde(default)]
    pub actions: Vec<AuthorizedTopicActionV1>,
    #[serde(default)]
    pub approvals: Vec<AuthorizedTopicApprovalV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<TopicGenerationV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<AuthorizedTopicPageSealV1>,
    #[serde(default)]
    pub post_seal_actions: Vec<AuthorizedTopicActionV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicPageSummaryV1 {
    pub version: u16,
    #[serde(default)]
    pub has_board_owner_keys: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_proof_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_hash: Option<[u8; 32]>,
    #[serde(default)]
    pub participants: BTreeMap<MemberId, [u8; 32]>,
    #[serde(default)]
    pub trust: BTreeMap<MemberId, (u64, bool, u64)>,
    #[serde(default)]
    pub posts: BTreeSet<MessageId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub post_sig_ties: BTreeMap<MessageId, u64>,
    #[serde(default)]
    pub actions: BTreeSet<[u8; 32]>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub action_sig_ties: BTreeMap<[u8; 32], u64>,
    #[serde(default)]
    pub approvals: BTreeMap<MessageId, (u64, bool, u64)>,
    #[serde(default)]
    pub generation: TopicGenerationV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_hash: Option<[u8; 32]>,
    #[serde(default)]
    pub post_seal_actions: BTreeSet<[u8; 32]>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub post_seal_action_sig_ties: BTreeMap<[u8; 32], u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub purged_targets: BTreeSet<MessageId>,
}

impl Default for TopicPageSummaryV1 {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            has_board_owner_keys: false,
            header_hash: None,
            head_proof_hash: None,
            authority_hash: None,
            participants: BTreeMap::new(),
            trust: BTreeMap::new(),
            posts: BTreeSet::new(),
            post_sig_ties: BTreeMap::new(),
            actions: BTreeSet::new(),
            action_sig_ties: BTreeMap::new(),
            approvals: BTreeMap::new(),
            generation: TopicGenerationV1::default(),
            seal_hash: None,
            post_seal_actions: BTreeSet::new(),
            post_seal_action_sig_ties: BTreeMap::new(),
            purged_targets: BTreeSet::new(),
        }
    }
}

impl TopicPageStateV1 {
    pub fn is_sealed(&self) -> bool {
        self.seal.is_some()
    }

    pub fn is_closed_part(&self) -> bool {
        self.seal.is_some() || self.generation.closed_at.is_some()
    }

    pub fn is_purged(&self, target: MessageId) -> bool {
        self.all_actions()
            .any(|entry| entry.action.target == target && entry.action.kind == TopicActionKind::Purge)
    }

    pub fn deterministic_closed_at(&self) -> i64 {
        let header_ts = self.header.as_ref().map(|h| h.header.created_at).unwrap_or(0);
        self.posts
            .values()
            .map(|p| p.post.created_at)
            .fold(header_ts, i64::max)
    }

    pub fn max_posts(&self) -> usize {
        self.header
            .as_ref()
            .map(|h| h.header.max_posts as usize)
            .unwrap_or(DEFAULT_TOPIC_PAGE_SIZE)
    }

    pub fn is_full(&self) -> bool {
        self.posts.len() >= self.max_posts()
    }

    pub fn state_hash(&self) -> Result<[u8; 32], String> {
        let bytes = encode(self)?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }

    pub fn content_digest(&self) -> Result<[u8; 32], String> {
        let header = self
            .header
            .as_ref()
            .ok_or("cannot compute content digest without a page header")?;
        canonical_page_content_digest(header, &self.posts, &self.actions, &self.approvals)
    }

    /// Build a `TopicPageSealV1` covering the current header, posts, actions,
    /// and approvals of this page.
    pub fn build_seal(&self, params: &TopicParamsV1, sealed_at: i64) -> Result<TopicPageSealV1, String> {
        if params.part == 0 {
            return Err("compact topic page seal requires part > 0".to_string());
        }
        let next_part = params.part + 1;
        if next_part > MAX_PARTS {
            return Err("cannot seal the final topic part".to_string());
        }
        Ok(TopicPageSealV1 {
            topic_id: params.topic_id,
            part: params.part,
            post_count: self.posts.len() as u32,
            action_count: self.actions.len() as u32,
            approval_count: self.approvals.len() as u32,
            content_digest: self.content_digest()?,
            next_part,
            sealed_at,
        })
    }

    /// Strip duplicated authority and participant records once sealed, keeping
    /// `board_owner_keys`, `ownership`, `admins`, and any `source_configuration`
    /// with non-default `required_sig_algs` so the seal and post-seal
    /// moderation actions remain verifiable. Backfills `signer_key` on pre-seal
    /// `Edit`/`EditPoll` actions (and any post-seal actions missing one) from
    /// `participants` and `authority.member_proofs` before stripping them.
    pub fn compact_for_seal(&mut self) {
        self.normalize();
        let lookup_member_key = |signer: MemberId,
                                 participants: &[AuthorizedParticipantV1],
                                 authority: &TopicAuthorityV1|
         -> Option<VerifyingKeySet> {
            if let Some(participant) = participants.iter().find(|p| p.record.member_id == signer) {
                return Some(participant.record.member_vk.clone());
            }
            if authority.root.is_some() {
                if let Some(proof) = authority
                    .member_proofs
                    .iter()
                    .find(|proof| proof.status.member.member.id() == signer)
                {
                    return Some(proof.status.member.member.member_vk.clone());
                }
            }
            None
        };
        for entry in &mut self.actions {
            if matches!(entry.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)
                && entry.signer_key.is_none()
            {
                if let Some(vk) =
                    lookup_member_key(entry.action.signer, &self.participants, &self.authority)
                {
                    entry.signer_key = Some(vk);
                }
            }
            entry.authority = None;
        }
        for entry in &mut self.post_seal_actions {
            if entry.signer_key.is_none() {
                if let Some(vk) =
                    lookup_member_key(entry.action.signer, &self.participants, &self.authority)
                {
                    entry.signer_key = Some(vk);
                }
            }
        }
        self.head_proof = None;
        self.participants.clear();
        self.trust.clear();
        self.authority.roles = Default::default();
        self.authority.bans = Default::default();
        self.authority.ban_revocations = Default::default();
        self.authority.suspensions = Default::default();
        self.authority.policy = None;
        if self
            .authority
            .source_configuration
            .as_ref()
            .is_some_and(|cfg| !has_sealed_retained_config(cfg))
        {
            self.authority.source_configuration = None;
        }
        self.authority.root = None;
        self.authority.member_proofs.clear();
        if let Some(seal) = &self.seal {
            self.generation.closed_at = Some(seal.seal.sealed_at);
            self.generation.next_part = Some(seal.seal.next_part);
            self.generation.close_proof = None;
        }
    }

    pub fn board_view(&self, params: &TopicParamsV1) -> ChatBoardStateV1 {
        build_board_view(
            &self.board_owner_keys,
            &self.authority,
            &self.participants,
            params,
        )
    }

    pub fn verify(&self, params: &TopicParamsV1) -> Result<(), String> {
        if !self.verify_shape(params)? {
            return Ok(());
        }
        let board_params = params.board_parameters();
        if self.seal.is_some() {
            return self.verify_sealed(params, &board_params);
        }

        let view = self.board_view(params);
        verify_participants_list(&self.authority, &self.participants, &view, params, &board_params)?;
        verify_authority_records(&self.authority, &view, &board_params, params)?;
        self.verify_header_creator(&view, &board_params, params)?;
        self.verify_trust(&view, &board_params)?;
        for entry in &self.actions {
            self.verify_action_record(entry, &view, &board_params, params)?;
        }
        let mut gk_cache = HashMap::new();
        for (id, entry) in &self.posts {
            self.verify_post_record(id, entry, &view, &board_params, params, &mut gk_cache)?;
        }
        verify_posts_rate_limit_state(&self.authority, &self.posts)?;
        if let Some(proof) = &self.generation.close_proof {
            let at_ms = self.deterministic_closed_at();
            verify_close_proof_authority(
                &self.authority,
                &self.participants,
                &view,
                &board_params,
                params,
                proof,
                at_ms,
            )?;
        }
        for entry in &self.approvals {
            self.verify_approval_record(entry, &view, &board_params)?;
        }
        Ok(())
    }

    fn verify_shape(&self, params: &TopicParamsV1) -> Result<bool, String> {
        params.verify()?;
        if params.part == 0 {
            return Err("compact topic pages require part > 0".to_string());
        }
        if self.version != PROTOCOL_VERSION {
            return Err(format!("unsupported topic page version {}", self.version));
        }

        let Some(header) = &self.header else {
            if self.board_owner_keys.is_some()
                || self.head_proof.is_some()
                || !self.authority.is_empty()
                || self.generation.has_close_or_link()
                || (self.generation.part != 0 && self.generation.part != params.part)
                || !self.participants.is_empty()
                || !self.trust.is_empty()
                || !self.posts.is_empty()
                || !self.actions.is_empty()
                || !self.approvals.is_empty()
                || self.seal.is_some()
                || !self.post_seal_actions.is_empty()
            {
                return Err("a topic page without a header cannot carry content".to_string());
            }
            return Ok(false);
        };

        let owner_keys = self
            .board_owner_keys
            .as_ref()
            .ok_or("topic page state is missing board_owner_keys")?;
        verify_owner_keys_binding(owner_keys, &params.board_owner)?;
        let required = self.authority.required_sig_algs()?;
        header.verify_with_algs(params, &required)?;
        if self.generation.part != params.part {
            return Err("page generation does not match the parameters".to_string());
        }
        if let Some(seal) = &self.seal {
            if self.generation.closed_at != Some(seal.seal.sealed_at)
                || self.generation.next_part != Some(seal.seal.next_part)
                || self.generation.close_proof.is_some()
            {
                return Err("sealed topic page generation does not match seal".to_string());
            }
        } else if self.generation.closed_at.is_some()
            || self.generation.next_part.is_some()
            || self.generation.close_proof.is_some()
        {
            let proof = self
                .generation
                .close_proof
                .as_ref()
                .ok_or("unsealed topic page close requires a signed close_proof")?;
            proof.verify_signature_with_algs(&required)?;
            if proof.close.topic_id != params.topic_id || proof.close.part != params.part {
                return Err("topic page close proof does not match parameters".to_string());
            }
            if proof.close.next_part != params.part + 1 || proof.close.next_part > MAX_PARTS {
                return Err("the next topic page part is invalid".to_string());
            }
            if self.generation.next_part != Some(proof.close.next_part) {
                return Err("page generation next_part does not match close_proof".to_string());
            }
            if self.generation.closed_at != Some(self.deterministic_closed_at()) {
                return Err(
                    "unsealed topic page closed_at must equal the deterministic state timestamp"
                        .to_string(),
                );
            }
            let has_purge = self
                .actions
                .iter()
                .any(|entry| entry.action.kind == TopicActionKind::Purge);
            let at_capacity = has_purge
                || self.posts.len() >= header.header.max_posts as usize
                || self.actions.len() >= MAX_TOPIC_PAGE_ACTIONS * 3 / 4
                || self.participants.len() >= MAX_TOPIC_PAGE_PARTICIPANTS * 3 / 4
                || encode(self)
                    .map(|bytes| bytes.len() >= MAX_TOPIC_PAGE_BYTES * 3 / 4)
                    .unwrap_or(false);
            if !at_capacity {
                return Err(
                    "an unsealed topic page cannot be closed before reaching capacity".to_string(),
                );
            }
        }
        if self.generation.previous_hash != Some(header.header.previous_hash) {
            return Err("page generation previous_hash does not match page header".to_string());
        }
        if self.posts.len() > header.header.max_posts as usize
            || self.posts.len() > MAX_TOPIC_PAGE_POSTS
        {
            return Err("too many posts on topic page".to_string());
        }
        if self.participants.len() > MAX_TOPIC_PAGE_PARTICIPANTS {
            return Err("too many participants on topic page".to_string());
        }
        if self.actions.len() > MAX_TOPIC_PAGE_ACTIONS {
            return Err("too many actions on topic page".to_string());
        }
        if self.seal.is_none() && actions_would_compact(&self.actions, MAX_TOPIC_PAGE_ACTIONS) {
            return Err("topic page actions exceed per-bucket cap".to_string());
        }
        if self.approvals.len() > MAX_TOPIC_PAGE_APPROVALS {
            return Err("too many approvals on topic page".to_string());
        }
        if self.post_seal_actions.len() > MAX_POST_SEAL_ACTIONS {
            return Err("too many post-seal actions on topic page".to_string());
        }
        if actions_would_compact(&self.post_seal_actions, MAX_POST_SEAL_ACTIONS) {
            return Err("post-seal actions exceed per-bucket cap".to_string());
        }
        if self.seal.is_none() {
            if !self.post_seal_actions.is_empty() {
                return Err("post_seal_actions are only allowed on sealed pages".to_string());
            }
            if self.trust.len() > self.participants.len() {
                return Err("too many trust records on topic page".to_string());
            }
        }
        // Fixpoint canonical sort & uniqueness checks.
        if self
            .participants
            .windows(2)
            .any(|pair| pair[0].record.member_id.0 .0 >= pair[1].record.member_id.0 .0)
        {
            return Err("page participants are not in canonical normalized order".to_string());
        }
        if self
            .trust
            .windows(2)
            .any(|pair| pair[0].trust.member_id.0 .0 >= pair[1].trust.member_id.0 .0)
        {
            return Err("page trust records are not in canonical normalized order".to_string());
        }
        let check_actions_sorted = |actions: &[AuthorizedTopicActionV1], allow_same_id: bool| {
            actions.windows(2).any(|pair| {
                let a = &pair[0];
                let b = &pair[1];
                let a_key = (
                    a.action.target.0 .0,
                    a.action.kind,
                    a.action.generation,
                    a.action.signer.0 .0,
                    a.id(),
                    sig_tie_hash(&a.signature),
                );
                let b_key = (
                    b.action.target.0 .0,
                    b.action.kind,
                    b.action.generation,
                    b.action.signer.0 .0,
                    b.id(),
                    sig_tie_hash(&b.signature),
                );
                a_key >= b_key || (!allow_same_id && a.id() == b.id())
            })
        };
        if check_actions_sorted(&self.actions, self.seal.is_some()) {
            return Err("page actions are not in canonical normalized order".to_string());
        }
        if check_actions_sorted(&self.post_seal_actions, false) {
            return Err("post-seal actions are not in canonical normalized order".to_string());
        }
        if self
            .approvals
            .windows(2)
            .any(|pair| pair[0].approval.target.0 .0 >= pair[1].approval.target.0 .0)
        {
            return Err("page approvals are not in canonical normalized order".to_string());
        }
        Ok(true)
    }

    fn verify_sealed(
        &self,
        params: &TopicParamsV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let seal = self.seal.as_ref().ok_or("missing topic page seal")?;
        let unexpected_source_cfg = self
            .authority
            .source_configuration
            .as_ref()
            .is_some_and(|cfg| !has_sealed_retained_config(cfg));
        if self.head_proof.is_some()
            || !self.participants.is_empty()
            || !self.trust.is_empty()
            || !self.authority.roles.roles.is_empty()
            || !self.authority.roles.assignments.is_empty()
            || !self.authority.bans.0.is_empty()
            || !self.authority.ban_revocations.revocations.is_empty()
            || !self.authority.suspensions.suspensions.is_empty()
            || self.authority.policy.is_some()
            || unexpected_source_cfg
            || self.authority.root.is_some()
            || !self.authority.member_proofs.is_empty()
        {
            return Err("sealed topic page must be compacted".to_string());
        }
        if seal.seal.topic_id != params.topic_id || seal.seal.part != params.part {
            return Err("topic page seal does not match parameters".to_string());
        }
        if seal.seal.next_part != params.part + 1 || seal.seal.next_part > MAX_PARTS {
            return Err("topic page seal next_part is invalid".to_string());
        }
        if seal.seal.post_count as usize != self.posts.len()
            || seal.seal.action_count as usize != self.actions.len()
            || seal.seal.approval_count as usize != self.approvals.len()
        {
            return Err("topic page seal counts do not match content".to_string());
        }

        let view = self.board_view(params);
        if self
            .authority
            .ownership
            .transfers
            .iter()
            .any(|entry| !entry.succession_approvals.is_empty())
        {
            return Err(
                "emergency succession transfers cannot be verified in topic contracts without the full board admin set"
                    .to_string(),
            );
        }
        self.authority.ownership.verify(&view, board_params)?;
        if let Some(source) = &self.authority.source_configuration {
            verify_board_config_snapshot(
                &self.authority,
                &view,
                board_params,
                board_params.owner_id(),
                source,
            )?;
        }
        if let Some(witness) = &self.authority.edit_purge_witness {
            if witness.configuration.edit_history_policy != EditHistoryPolicy::PurgedOnNetwork {
                return Err("edit_purge_witness must carry PurgedOnNetwork policy".to_string());
            }
            verify_board_config_snapshot(
                &self.authority,
                &view,
                board_params,
                board_params.owner_id(),
                witness,
            )?;
        }
        self.authority.admins.verify(&view, board_params)?;
        verify_page_seal_authority(seal, &view, board_params)?;

        for entry in &self.post_seal_actions {
            self.verify_post_seal_action_record(entry, &view, board_params)?;
        }
        for (id, entry) in &self.posts {
            if self.is_purged(*id) {
                if !entry.is_erased() || entry.purged_id != Some(*id) {
                    return Err("purged sealed post content must be erased".to_string());
                }
            } else if entry.edit_erased_id == Some(*id) {
                if !self.authority.has_edit_purge_authority() {
                    return Err(
                        "edit-history-erased sealed post requires PurgedOnNetwork authority"
                            .to_string(),
                    );
                }
                if entry.purged_id.is_some()
                    || entry.post.content != SealedBytes::public(Vec::new())
                {
                    return Err("edit-history-erased sealed post content must be empty".to_string());
                }
                let Some(latest_edit) = self.latest_action(*id, TopicActionKind::Edit) else {
                    return Err(
                        "edit-history-erased sealed post must have a verified Edit action"
                            .to_string(),
                    );
                };
                if latest_edit.action.generation < entry.purged_edits_below_gen {
                    return Err(
                        "edit-history-erased sealed post floor exceeds latest edit".to_string(),
                    );
                }
                if latest_edit.action.replaces_images && !entry.post.images.is_empty() {
                    return Err(
                        "edit-history-erased sealed post images must be cleared".to_string(),
                    );
                }
            } else if entry.purged_id.is_some()
                || entry.edit_erased_id.is_some()
                || entry.purged_edits_below_gen > 0
                || entry.post.id() != *id
            {
                return Err("sealed post id does not match its content".to_string());
            }
        }
        for entry in &self.actions {
            if entry.authority.is_some() {
                return Err("sealed pre-seal actions cannot carry authority proofs".to_string());
            }
            if matches!(entry.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll) {
                if self.is_purged(entry.action.target) {
                    if entry.action.payload != SealedBytes::public(Vec::new()) {
                        return Err("purged sealed edit payload must be erased".to_string());
                    }
                } else {
                    let key = resolve_signer_key(
                        &view,
                        board_params,
                        &entry.action.signer,
                        entry.signer_key.as_ref(),
                    )?;
                    let required = view.required_sig_algs()?;
                    verify_topic_struct_with_algs(&entry.action, &entry.signature, &key, &required)
                        .map_err(|error| format!("invalid sealed edit action signature: {error}"))?;
                }
            }
        }
        if seal.seal.content_digest != self.content_digest()? {
            return Err("topic page seal digest mismatch".to_string());
        }
        Ok(())
    }

    fn verify_head_proof(
        &self,
        header: &AuthorizedTopicPageHeaderV1,
        proof: &TopicPageHeadProofV1,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
    ) -> Result<(), String> {
        let required = view.required_sig_algs()?;
        let head_params = TopicParamsV1::new(params.board_owner, params.topic_id, 0);
        proof
            .topic_header
            .verify_with_algs(&head_params, &required)
            .map_err(|error| format!("invalid head_proof topic header: {error}"))?;

        let topic_hdr = &proof.topic_header.header;
        let head_at = system_time_from_ms(topic_hdr.created_at);
        let head_owner = self.authority.ownership.owner_at(board_params, head_at);
        if topic_hdr.author == head_owner {
            let owner_key = self
                .authority
                .ownership
                .owner_key_at(view, board_params, head_at)?;
            if topic_hdr.author_key != owner_key {
                return Err("head_proof topic author key does not match board owner".to_string());
            }
        } else {
            let author_participant = if let Some(p) = &proof.topic_author_participant {
                verify_participant_record(
                    &self.authority,
                    p,
                    view,
                    &head_params,
                    board_params,
                    &required,
                )?;
                p
            } else {
                self.participants
                    .iter()
                    .find(|p| p.record.member_id == topic_hdr.author)
                    .ok_or("head_proof topic author is not a verified participant")?
            };
            if author_participant.record.member_id != topic_hdr.author
                || author_participant.record.member_vk != topic_hdr.author_key
            {
                return Err("head_proof topic author key does not match participant".to_string());
            }
        }

        if header.header.header_hash != proof.topic_header.hash() {
            return Err("page header_hash does not match head_proof topic header".to_string());
        }
        if header.header.topic_author != topic_hdr.author {
            return Err("page topic_author does not match head_proof topic header".to_string());
        }
        if header.header.auto_moderated != topic_hdr.auto_moderated {
            return Err("page auto_moderated does not match head_proof topic header".to_string());
        }
        if header.header.created_at < topic_hdr.created_at {
            return Err("page timestamp cannot predate part 0 topic header".to_string());
        }

        let (expected_chain, expected_roles, expected_images_allowed) =
            if let Some(mv) = &proof.move_action {
                if mv.action.kind != TopicActionKind::Move || mv.action.target != topic_hdr.id() {
                    return Err("head_proof move_action must be a Move targeting part 0".to_string());
                }
                if mv.action.created_at < topic_hdr.created_at
                    || mv.action.created_at == i64::MAX
                {
                    return Err("head_proof move_action timestamp is invalid".to_string());
                }
                if mv.action.generation == 0 || mv.action.generation == u64::MAX {
                    return Err("head_proof move_action generation is out of range".to_string());
                }
                let mv_at = system_time_from_ms(mv.action.created_at);
                if view.ownership.is_deactivated_at(&mv.action.signer, mv_at) {
                    return Err("head_proof move_action signer was deactivated".to_string());
                }
                let mv_key = resolve_signer_key(
                    view,
                    board_params,
                    &mv.action.signer,
                    mv.signer_key.as_ref(),
                )?;
                verify_topic_struct_with_algs(&mv.action, &mv.signature, &mv_key, &required)
                    .map_err(|error| format!("invalid head_proof move_action signature: {error}"))?;
                let dest_payload = decode_move_snapshot(&mv.action.payload)?;
                match &dest_payload {
                    MoveSnapshotPayload::Authorized(auth_snap) => {
                        verify_authorized_section_snapshot(
                            auth_snap,
                            topic_hdr.id(),
                            &self.authority,
                            view,
                            board_params,
                        )?;
                    }
                    MoveSnapshotPayload::LegacyRaw(raw_snap) => {
                        if !raw_snap.chain.contains(&raw_snap.section)
                            || raw_snap.chain.len() > MAX_JOIN_DEPTH
                            || raw_snap.section == topic_hdr.id()
                        {
                            return Err("invalid legacy move snapshot in head_proof".to_string());
                        }
                        verify_owner_or_admin(
                            view,
                            board_params,
                            &mv.action.signer,
                            mv.authority.as_deref(),
                            mv_at,
                        )?;
                    }
                }
                let dest = dest_payload.snapshot();
                let source_chain: Vec<SectionId> = if let Some(snap) = &proof.section_snapshot {
                    if topic_hdr.section != Some(snap.snapshot.section) {
                        return Err(
                            "head_proof section_snapshot does not match part 0 header section"
                                .to_string(),
                        );
                    }
                    verify_authorized_section_snapshot(
                        snap,
                        topic_hdr.id(),
                        &self.authority,
                        view,
                        board_params,
                    )?;
                    snap.snapshot.chain.clone()
                } else {
                    topic_hdr.section_chain.clone()
                };
                verify_moderation_authority(
                    view,
                    board_params,
                    &mv.action.signer,
                    ModerationPower::Move,
                    &source_chain,
                    mv.authority.as_deref(),
                    mv_at,
                )?;
                verify_moderation_authority(
                    view,
                    board_params,
                    &mv.action.signer,
                    ModerationPower::Move,
                    &dest.chain,
                    mv.authority.as_deref(),
                    mv_at,
                )?;
                (
                    dest.chain.clone(),
                    dest.allowed_roles.clone(),
                    dest.images_allowed,
                )
            } else if let Some(snap) = &proof.section_snapshot {
                if topic_hdr.section != Some(snap.snapshot.section) {
                    return Err(
                        "head_proof section_snapshot does not match part 0 header section"
                            .to_string(),
                    );
                }
                verify_authorized_section_snapshot(
                    snap,
                    topic_hdr.id(),
                    &self.authority,
                    view,
                    board_params,
                )?;
                (
                    snap.snapshot.chain.clone(),
                    snap.snapshot.allowed_roles.clone(),
                    snap.snapshot.images_allowed,
                )
            } else {
                if topic_hdr.section.is_some() {
                    return Err(
                        "head_proof is missing section_snapshot for a section-bound topic"
                            .to_string(),
                    );
                }
                (topic_hdr.section_chain.clone(), Vec::new(), true)
            };

        if header.header.section_chain != expected_chain
            || header.header.allowed_roles != expected_roles
            || header.header.images_allowed != expected_images_allowed
        {
            return Err("page header section rules do not match head_proof".to_string());
        }

        if !header.header.auto_moderated {
            if proof.post_pow_action.is_some() || header.header.initial_post_pow_bits != 0 {
                return Err("non-auto-moderated page cannot carry post_pow_action".to_string());
            }
        } else if let Some(pow_act) = &proof.post_pow_action {
            if pow_act.action.kind != TopicActionKind::SetPostPow
                || pow_act.action.target != topic_hdr.id()
            {
                return Err(
                    "head_proof post_pow_action must be a SetPostPow targeting part 0".to_string(),
                );
            }
            if pow_act.action.created_at < topic_hdr.created_at
                || pow_act.action.created_at == i64::MAX
            {
                return Err("head_proof post_pow_action timestamp is invalid".to_string());
            }
            if pow_act.action.generation == 0 || pow_act.action.generation == u64::MAX {
                return Err("head_proof post_pow_action generation is out of range".to_string());
            }
            let pow_at = system_time_from_ms(pow_act.action.created_at);
            if view.ownership.is_deactivated_at(&pow_act.action.signer, pow_at) {
                return Err("head_proof post_pow_action signer was deactivated".to_string());
            }
            let pow_key = resolve_signer_key(
                view,
                board_params,
                &pow_act.action.signer,
                pow_act.signer_key.as_ref(),
            )?;
            verify_topic_struct_with_algs(&pow_act.action, &pow_act.signature, &pow_key, &required)
                .map_err(|error| format!("invalid head_proof post_pow_action signature: {error}"))?;
            let SealedBytes::Public { value } = &pow_act.action.payload else {
                return Err("head_proof post_pow_action payload must be public".to_string());
            };
            let update: TopicPowUpdateV1 = fora_core::cbor_de::decode_slice(value.as_slice())
                .map_err(|error| format!("decode head_proof post_pow_action: {error}"))?;
            if update.pow_bits > MAX_POST_POW_BITS {
                return Err("head_proof post_pow_action exceeds maximum PoW".to_string());
            }
            if pow_act.action.signer == topic_hdr.author {
                if pow_act.authority.is_some() {
                    return Err(
                        "head_proof author post_pow_action cannot carry an authority proof"
                            .to_string(),
                    );
                }
                let owner_at = self.authority.ownership.owner_at(board_params, pow_at);
                if pow_act.action.signer != owner_at
                    && (is_participant_or_ancestor_banned(
                        &self.authority,
                        &self.participants,
                        pow_act.action.signer,
                        pow_act.action.created_at,
                    ) || is_member_suspended(
                        &self.authority,
                        pow_act.action.signer,
                        pow_act.action.created_at,
                    ))
                {
                    return Err("head_proof post_pow_action signer was banned or suspended".to_string());
                }
            } else {
                verify_moderation_authority(
                    view,
                    board_params,
                    &pow_act.action.signer,
                    ModerationPower::Close,
                    &expected_chain,
                    pow_act.authority.as_deref(),
                    pow_at,
                )?;
            }
            if header.header.initial_post_pow_bits != update.pow_bits.min(MAX_POST_POW_BITS) {
                return Err(
                    "page initial_post_pow_bits does not match head_proof post_pow_action"
                        .to_string(),
                );
            }
        } else if header.header.initial_post_pow_bits
            != topic_hdr.initial_post_pow_bits.min(MAX_POST_POW_BITS)
        {
            return Err(
                "page initial_post_pow_bits does not match head_proof topic header".to_string(),
            );
        }

        Ok(())
    }

    fn verify_header_creator(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
    ) -> Result<(), String> {
        let header = self.header.as_ref().ok_or("missing page header")?;
        let creator = header.header.creator;
        let at_ms = header.header.created_at;
        let at = system_time_from_ms(at_ms);
        if view.ownership.is_deactivated_at(&creator, at) {
            return Err("a deactivated key cannot open a topic page".to_string());
        }
        let policy = self.authority.policy();
        let policy_active = policy_applies_at(&policy, at_ms);
        if header.header.auto_moderated
            && header.header.section_chain.is_empty()
            && policy_active
            && !policy.auto_moderated_topics
        {
            return Err("auto-moderated topics are disabled here".to_string());
        }
        for role_id in &header.header.allowed_roles {
            if !view
                .roles
                .roles
                .iter()
                .any(|r| r.role.id == *role_id && role_active_at(&r.role, at_ms))
            {
                return Err("page header references an unknown or deleted role".to_string());
            }
        }
        let owner_at = self.authority.ownership.owner_at(board_params, at);
        if creator == owner_at {
            let owner_key = self.authority.ownership.owner_key_at(view, board_params, at)?;
            if header.creator_key != owner_key {
                return Err("page creator key does not match board owner".to_string());
            }
            if let Some(proof) = self.head_proof.as_deref() {
                self.verify_head_proof(header, proof, view, board_params, params)?;
            }
            return Ok(());
        }
        let is_admin =
            verify_owner_or_admin(view, board_params, &creator, header.authority.as_deref(), at)
                .is_ok();
        let participant = self
            .participants
            .iter()
            .find(|p| p.record.member_id == creator)
            .ok_or("page creator is not a participant")?;
        if participant.record.member_vk != header.creator_key {
            return Err("page creator key does not match participant".to_string());
        }
        if !is_admin {
            let proof = self.head_proof.as_deref().ok_or(
                "a non-admin member opening a topic page must attach head_proof from part 0",
            )?;
            self.verify_head_proof(header, proof, view, board_params, params)?;
        } else if let Some(proof) = self.head_proof.as_deref() {
            self.verify_head_proof(header, proof, view, board_params, params)?;
        }
        if is_participant_or_ancestor_banned(&self.authority, &self.participants, creator, at_ms) {
            return Err("a banned member cannot open a topic page".to_string());
        }
        if is_member_suspended(&self.authority, creator, at_ms) {
            return Err("a suspended member cannot open a topic page".to_string());
        }
        if policy_active
            && policy.read_only
            && !is_owner_or_admin_at(view, board_params, &creator, at_ms)
        {
            return Err("the topic is read-only".to_string());
        }
        if !self.section_allows(creator, at_ms, view, board_params, params) {
            return Err("page creator cannot write in this section".to_string());
        }
        Ok(())
    }

    fn section_chain(&self) -> &[SectionId] {
        self.header
            .as_ref()
            .map(|h| h.header.section_chain.as_slice())
            .unwrap_or(&[])
    }

    fn section_images_allowed(&self) -> bool {
        self.header
            .as_ref()
            .map(|h| h.header.images_allowed)
            .unwrap_or(true)
    }

    fn section_allows(
        &self,
        author: MemberId,
        at_ms: i64,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        _params: &TopicParamsV1,
    ) -> bool {
        let Some(header) = &self.header else {
            return true;
        };
        if header.header.allowed_roles.is_empty() {
            return true;
        }
        if is_owner_or_admin_at(view, board_params, &author, at_ms) {
            return true;
        }
        active_roles_of_at(&view.roles, &author, at_ms)
            .iter()
            .any(|role| header.header.allowed_roles.contains(&role.id))
    }

    fn author_key(
        &self,
        author: MemberId,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        at: i64,
        params: &TopicParamsV1,
    ) -> Result<VerifyingKeySet, String> {
        resolve_author_key(
            &self.authority,
            &self.participants,
            author,
            view,
            board_params,
            at,
            params,
        )
    }

    fn verify_trust(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let chain = self.section_chain().to_vec();
        verify_trust_records(
            &self.trust,
            &self.participants,
            move |_| chain.clone(),
            view,
            board_params,
        )
    }

    fn verify_post_record(
        &self,
        id: &MessageId,
        entry: &AuthorizedTopicPostV1,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
        gk_cache: &mut HashMap<MemberId, bool>,
    ) -> Result<(), String> {
        let policy = self.authority.policy();
        let post = &entry.post;
        if self.is_purged(*id) {
            if !entry.is_canonical_erased(*id) {
                return Err("purged post must match canonical erased state".to_string());
            }
            return Ok(());
        }
        let header_ts = self
            .header
            .as_ref()
            .map(|h| h.header.created_at)
            .unwrap_or(i64::MIN);
        let parent_ts = post
            .parent
            .and_then(|parent_id| self.posts.get(&parent_id))
            .map(|p| p.post.created_at)
            .unwrap_or(i64::MIN);
        let effective_policy_ts = post.created_at.max(header_ts).max(parent_ts);
        let policy_active = policy_applies_at(&policy, effective_policy_ts);
        let edit_erased = entry.edit_erased_id == Some(*id);
        if edit_erased {
            if !self.authority.has_edit_purge_authority() {
                return Err(
                    "edit-history-erased post requires PurgedOnNetwork authority".to_string(),
                );
            }
            if entry.purged_id.is_some() || post.content != SealedBytes::public(Vec::new()) {
                return Err("edit-history-erased post content must be empty".to_string());
            }
            let Some(latest_edit) = self.latest_action(*id, TopicActionKind::Edit) else {
                return Err(
                    "edit-history-erased post must have a verified Edit action".to_string(),
                );
            };
            if latest_edit.action.generation < entry.purged_edits_below_gen {
                return Err("edit-history-erased post floor exceeds latest edit".to_string());
            }
            if latest_edit.action.replaces_images && !post.images.is_empty() {
                return Err("edit-history-erased post images must be cleared".to_string());
            }
        } else if entry.purged_id.is_some()
            || entry.edit_erased_id.is_some()
            || entry.purged_edits_below_gen > 0
            || post.id() != *id
        {
            return Err("post id does not match its content".to_string());
        }
        if post.created_at < 0 || post.created_at == i64::MAX {
            return Err("post timestamp is out of range".to_string());
        }
        if post.content.declared_len() > MAX_POST_BYTES
            || (policy_active && post.content.declared_len() > policy.max_post_size)
        {
            return Err("post content is too large".to_string());
        }
        if post.images.len() > MAX_IMAGES_PER_POST {
            return Err("too many images in a post".to_string());
        }
        if !post.images.is_empty() && policy_active && !policy.images_allowed {
            return Err("images are disabled by the topic policy".to_string());
        }
        if !post.images.is_empty() && !self.section_images_allowed() {
            return Err("images are disabled in this section".to_string());
        }
        let (max_img_bytes, max_anim_bytes) = if policy_active {
            self.authority
                .source_configuration
                .as_ref()
                .map(|cfg| {
                    (
                        cfg.configuration.image_byte_limit(),
                        cfg.configuration.animated_image_byte_limit(),
                    )
                })
                .unwrap_or((DEFAULT_MAX_IMAGE_BYTES, DEFAULT_MAX_ANIMATED_IMAGE_BYTES))
        } else {
            (DEFAULT_MAX_IMAGE_BYTES, DEFAULT_MAX_ANIMATED_IMAGE_BYTES)
        };
        for image in &post.images {
            image.validate(max_img_bytes, max_anim_bytes)?;
        }
        if let Some(parent_id) = post.parent {
            let parent_post = self
                .posts
                .get(&parent_id)
                .ok_or("post parent does not exist")?;
            if !self.is_purged(parent_id) && post.created_at < parent_post.post.created_at {
                return Err("reply timestamp cannot predate its parent post".to_string());
            }
        }
        if post_cycle(&self.posts, *id) {
            return Err("circular reply chain".to_string());
        }
        if let Some(header) = &self.header {
            if post.created_at < header.header.created_at {
                return Err("post timestamp cannot predate its topic page".to_string());
            }
        }

        let author_key =
            self.author_key(post.author, view, board_params, post.created_at, params)?;
        if !edit_erased {
            let required = view.required_sig_algs()?;
            verify_topic_struct_with_algs(post, &entry.signature, &author_key, &required)
                .map_err(|error| format!("invalid post signature: {error}"))?;
        }

        let post_at = system_time_from_ms(post.created_at);
        if view.ownership.is_deactivated_at(&post.author, post_at) {
            return Err("a deactivated key cannot post".to_string());
        }
        let owner_at = self.authority.ownership.owner_at(board_params, post_at);
        if post.author == owner_at {
            return Ok(());
        }
        if is_participant_or_ancestor_banned(
            &self.authority,
            &self.participants,
            post.author,
            post.created_at,
        ) {
            return Err("a banned member cannot post".to_string());
        }
        if is_member_suspended(&self.authority, post.author, post.created_at) {
            return Err("a suspended member cannot post".to_string());
        }
        if policy_active
            && policy.read_only
            && !is_owner_or_admin_at(view, board_params, &post.author, post.created_at)
        {
            return Err("the topic is read-only".to_string());
        }
        if !self.section_allows(post.author, post.created_at, view, board_params, params) {
            return Err("the author cannot write in this section".to_string());
        }
        let board_pow = if policy_active {
            policy.min_post_pow_bits.min(MAX_POST_POW_BITS)
        } else {
            0
        };
        let topic_pow = self
            .header
            .as_ref()
            .filter(|h| h.header.auto_moderated)
            .map(|h| h.header.initial_post_pow_bits.min(MAX_POST_POW_BITS))
            .unwrap_or(0);
        let effective_pow = board_pow.max(topic_pow);
        if effective_pow > 0 {
            let is_admin_or_mod =
                is_owner_or_admin_at(view, board_params, &post.author, post.created_at)
                    || self.header.as_ref().is_some_and(|h| {
                        has_moderation_power_at(
                            &view.roles,
                            &post.author,
                            ModerationPower::Delete,
                            &h.header.section_chain,
                            post.created_at,
                        ) || has_moderation_power_at(
                            &view.roles,
                            &post.author,
                            ModerationPower::Close,
                            &h.header.section_chain,
                            post.created_at,
                        )
                    });
            let is_gk_exempt = policy.ghostkey_bypasses_post_pow
                && participant_has_valid_ghostkey_cached(
                    &self.authority,
                    &self.participants,
                    post.author,
                    gk_cache,
                );
            let is_auto_mod_op = self
                .header
                .as_ref()
                .is_some_and(|h| h.header.auto_moderated && h.header.topic_author == post.author);
            let required_pow = if is_admin_or_mod || is_gk_exempt {
                0
            } else if is_auto_mod_op {
                board_pow
            } else {
                effective_pow
            };
            if required_pow > 0 {
                let pow_nonce = post.post_pow_nonce.ok_or_else(|| {
                    format!("posting in this topic requires a {required_pow}-bit PoW")
                })?;
                let got = post_pow_bits(
                    &params.board_owner,
                    &params.topic_id,
                    &post.author,
                    post.created_at,
                    &post.nonce,
                    pow_nonce,
                );
                if got < required_pow {
                    return Err(format!(
                        "post PoW too low ({got} bits < {required_pow} bits required)"
                    ));
                }
            }
        }
        Ok(())
    }

    fn verify_action_record(
        &self,
        entry: &AuthorizedTopicActionV1,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
    ) -> Result<(), String> {
        let action = &entry.action;
        if action.created_at < 0 || action.created_at == i64::MAX {
            return Err("action timestamp is out of range".to_string());
        }
        if action.generation == 0 || action.generation == u64::MAX {
            return Err("action generation is out of range".to_string());
        }
        if matches!(
            action.kind,
            TopicActionKind::Edit | TopicActionKind::EditPoll | TopicActionKind::Delete
        ) && self.is_purged(action.target)
        {
            return Err("action targets a purged record".to_string());
        }
        if !is_page_post_action_kind(action.kind) {
            return Err("topic-level actions belong on part 0".to_string());
        }
        if action.replaces_images && action.kind != TopicActionKind::Edit {
            return Err("replaces_images is only valid on Edit actions".to_string());
        }
        let policy = self.authority.policy();
        let policy_active = policy_applies_at(&policy, action.created_at);
        let max_payload_bytes = match action.kind {
            TopicActionKind::Edit | TopicActionKind::EditPoll => {
                let post_limit = if policy_active {
                    policy.max_post_size.min(MAX_POST_BYTES)
                } else {
                    MAX_POST_BYTES
                };
                post_limit.saturating_add(4096)
            }
            _ => MAX_REACTION_PAYLOAD_BYTES,
        };
        if action.payload.declared_len() > max_payload_bytes {
            return Err("action payload is too large".to_string());
        }
        let target_post = self
            .posts
            .get(&action.target)
            .ok_or("action target does not exist on this page")?;
        if action.kind == TopicActionKind::Edit {
            if target_post.purged_edits_below_gen > 0
                && action.generation < target_post.purged_edits_below_gen
            {
                return Err("edit action generation was already purged".to_string());
            }
            if let SealedBytes::Public { value } = &action.payload {
                if !value.is_empty() {
                    let decoded =
                        fora_core::cbor_de::decode_slice::<PostEditV1>(value.as_slice()).ok();
                    if action.replaces_images && decoded.is_none() {
                        return Err(
                            "Edit action with replaces_images must carry a valid CBOR edit payload"
                                .to_string(),
                        );
                    }
                    if let Some(decoded) = decoded {
                        if action.replaces_images != decoded.images.is_some() {
                            return Err(
                                "Edit action replaces_images flag does not match payload"
                                    .to_string(),
                            );
                        }
                        if let Some(imgs) = decoded.images {
                            if imgs.len() > MAX_IMAGES_PER_POST {
                                return Err("too many images in edit".to_string());
                            }
                            let (max_img_bytes, max_anim_bytes) = if policy_active {
                                self.authority
                                    .source_configuration
                                    .as_ref()
                                    .map(|cfg| {
                                        (
                                            cfg.configuration.image_byte_limit(),
                                            cfg.configuration.animated_image_byte_limit(),
                                        )
                                    })
                                    .unwrap_or((
                                        DEFAULT_MAX_IMAGE_BYTES,
                                        DEFAULT_MAX_ANIMATED_IMAGE_BYTES,
                                    ))
                            } else {
                                (DEFAULT_MAX_IMAGE_BYTES, DEFAULT_MAX_ANIMATED_IMAGE_BYTES)
                            };
                            let mut adds_new_image = false;
                            for img in &imgs {
                                img.validate(max_img_bytes, max_anim_bytes)?;
                                if !target_post.is_edit_history_erased()
                                    && !target_post
                                        .post
                                        .images
                                        .iter()
                                        .any(|old| old.instance == img.instance)
                                {
                                    adds_new_image = true;
                                }
                            }
                            if adds_new_image {
                                if policy_active && !policy.images_allowed {
                                    return Err(
                                        "images are disabled by the topic policy".to_string(),
                                    );
                                }
                                if !self.section_images_allowed() {
                                    return Err("images are disabled in this section".to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        if !self.is_purged(action.target) && action.created_at < target_post.post.created_at {
            return Err("action timestamp cannot predate its target".to_string());
        }
        let target_author = target_post.post.author;

        let signer = action.signer;
        let at = system_time_from_ms(action.created_at);
        if view.ownership.is_deactivated_at(&signer, at) {
            return Err("a deactivated key cannot perform topic actions".to_string());
        }
        let key = resolve_signer_key(view, board_params, &signer, entry.signer_key.as_ref())?;
        let required = view.required_sig_algs()?;
        verify_topic_struct_with_algs(action, &entry.signature, &key, &required)
            .map_err(|error| format!("invalid action signature: {error}"))?;

        if matches!(
            action.kind,
            TopicActionKind::React | TopicActionKind::Unreact | TopicActionKind::Vote
        ) {
            if entry.authority.is_some() {
                return Err("reactions and votes cannot carry an authority proof".to_string());
            }
            if matches!(action.kind, TopicActionKind::React | TopicActionKind::Unreact)
                && policy_active
                && !policy.reactions_enabled
            {
                return Err("reactions are disabled by the topic policy".to_string());
            }
            let owner_at = self.authority.ownership.owner_at(board_params, at);
            let is_member = signer == owner_at
                || self
                    .participants
                    .iter()
                    .any(|participant| participant.record.member_id == signer);
            if !is_member {
                return Err("only a board member can react or vote".to_string());
            }
            if signer != owner_at {
                if is_participant_or_ancestor_banned(
                    &self.authority,
                    &self.participants,
                    signer,
                    action.created_at,
                ) || is_member_suspended(&self.authority, signer, action.created_at)
                {
                    return Err("a banned or suspended member cannot react or vote".to_string());
                }
                let is_admin =
                    is_owner_or_admin_at(view, board_params, &signer, action.created_at);
                if policy_active && policy.read_only && !is_admin {
                    return Err("the topic is read-only".to_string());
                }
                if !self.section_allows(signer, action.created_at, view, board_params, params) {
                    return Err("the member cannot participate in this section".to_string());
                }
            }
            return Ok(());
        }

        if signer == target_author
            && matches!(
                action.kind,
                TopicActionKind::Edit | TopicActionKind::Delete | TopicActionKind::EditPoll
            )
        {
            if entry.authority.is_some() {
                return Err("author self-action cannot carry an authority proof".to_string());
            }
            let owner_at = self.authority.ownership.owner_at(board_params, at);
            if signer != owner_at
                && (is_participant_or_ancestor_banned(
                    &self.authority,
                    &self.participants,
                    signer,
                    action.created_at,
                ) || is_member_suspended(&self.authority, signer, action.created_at))
            {
                return Err("a banned or suspended member cannot modify posts".to_string());
            }
            return Ok(());
        }

        if action.kind == TopicActionKind::Purge {
            verify_owner_or_admin(view, board_params, &signer, entry.authority.as_deref(), at)?;
            return Ok(());
        }
        let power = action
            .kind
            .power()
            .ok_or("the action has no moderation power")?;
        verify_moderation_authority(
            view,
            board_params,
            &signer,
            power,
            self.section_chain(),
            entry.authority.as_deref(),
            at,
        )?;
        Ok(())
    }

    fn verify_post_seal_action_record(
        &self,
        entry: &AuthorizedTopicActionV1,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let action = &entry.action;
        if action.created_at < 0 || action.created_at == i64::MAX {
            return Err("post-seal action timestamp is out of range".to_string());
        }
        if action.generation == 0 || action.generation == u64::MAX {
            return Err("post-seal action generation is out of range".to_string());
        }
        if matches!(action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)
            && self.is_purged(action.target)
        {
            return Err("post-seal edit action targets a purged record".to_string());
        }
        if action.replaces_images && action.kind != TopicActionKind::Edit {
            return Err("replaces_images is only valid on Edit actions".to_string());
        }
        let max_payload_bytes = match action.kind {
            TopicActionKind::Edit | TopicActionKind::EditPoll => MAX_POST_BYTES.saturating_add(4096),
            _ => MAX_REACTION_PAYLOAD_BYTES,
        };
        if action.payload.declared_len() > max_payload_bytes {
            return Err("post-seal action payload is too large".to_string());
        }
        let target_post = self
            .posts
            .get(&action.target)
            .ok_or("post-seal action target does not exist on this page")?;
        if action.kind == TopicActionKind::Edit {
            if target_post.purged_edits_below_gen > 0
                && action.generation < target_post.purged_edits_below_gen
            {
                return Err("post-seal edit action generation was already purged".to_string());
            }
            if let SealedBytes::Public { value } = &action.payload {
                if !value.is_empty() {
                    let decoded =
                        fora_core::cbor_de::decode_slice::<PostEditV1>(value.as_slice()).ok();
                    if action.replaces_images && decoded.is_none() {
                        return Err(
                            "Edit action with replaces_images must carry a valid CBOR edit payload"
                                .to_string(),
                        );
                    }
                    if let Some(decoded) = decoded {
                        if action.replaces_images != decoded.images.is_some() {
                            return Err(
                                "Edit action replaces_images flag does not match payload"
                                    .to_string(),
                            );
                        }
                        if let Some(imgs) = decoded.images {
                            if imgs.len() > MAX_IMAGES_PER_POST {
                                return Err("too many images in edit".to_string());
                            }
                            for img in &imgs {
                                img.validate(
                                    DEFAULT_MAX_IMAGE_BYTES,
                                    DEFAULT_MAX_ANIMATED_IMAGE_BYTES,
                                )?;
                            }
                        }
                    }
                }
            }
        }
        if !self.is_purged(action.target) && action.created_at < target_post.post.created_at {
            return Err("post-seal action timestamp cannot predate its target".to_string());
        }
        let signer = action.signer;
        let at = system_time_from_ms(action.created_at);
        if view.ownership.is_deactivated_at(&signer, at) {
            return Err("a deactivated key cannot perform post-seal actions".to_string());
        }

        let required = view.required_sig_algs()?;
        // Post author can edit/delete their own post on a sealed page using
        // their verifying key directly (MemberId == hash(vk)), without needing
        // the stripped participants table (and owner resolves via board_owner_keys).
        if signer == target_post.post.author
            && matches!(
                action.kind,
                TopicActionKind::Edit | TopicActionKind::Delete | TopicActionKind::EditPoll
            )
        {
            if entry.authority.is_some() {
                return Err(
                    "post-seal author self-action cannot carry an authority proof".to_string(),
                );
            }
            let key = resolve_signer_key(view, board_params, &signer, entry.signer_key.as_ref())
                .map_err(|_| "post-seal author action requires matching signer_key".to_string())?;
            verify_topic_struct_with_algs(action, &entry.signature, &key, &required)
                .map_err(|error| format!("invalid post-seal author action signature: {error}"))?;
            return Ok(());
        }

        if !is_post_seal_admin_action_kind(action.kind) {
            return Err("action kind is not allowed on a sealed topic page".to_string());
        }
        let key = resolve_signer_key(view, board_params, &signer, entry.signer_key.as_ref())?;
        verify_topic_struct_with_algs(action, &entry.signature, &key, &required)
            .map_err(|error| format!("invalid post-seal action signature: {error}"))?;
        verify_owner_or_admin(
            view,
            board_params,
            &signer,
            entry.authority.as_deref(),
            at,
        )?;
        Ok(())
    }

    fn verify_approval_record(
        &self,
        entry: &AuthorizedTopicApprovalV1,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let target_exists = self.posts.contains_key(&entry.approval.target);
        verify_approval_record_common(
            entry,
            target_exists,
            self.section_chain(),
            view,
            board_params,
        )
    }

    /// Attempt to bring `(self.posts, self.actions, self.approvals)` into exact
    /// agreement with `seal` using either an incremental merge of `delta` onto
    /// `self` (subset catchup) or full replacement from `delta` (divergent
    /// concurrent seal / extra unsealed posts). Returns `Ok(true)` on match.
    fn try_apply_sealed_content(
        &mut self,
        seal: &AuthorizedTopicPageSealV1,
        delta: &TopicPageDeltaV1,
    ) -> Result<bool, String> {
        let header = self.header.as_ref().ok_or("missing topic page header")?;
        let matches = |posts: &BTreeMap<MessageId, AuthorizedTopicPostV1>,
                       actions: &[AuthorizedTopicActionV1],
                       approvals: &[AuthorizedTopicApprovalV1]|
         -> Result<bool, String> {
            if seal.seal.post_count as usize != posts.len()
                || seal.seal.action_count as usize != actions.len()
                || seal.seal.approval_count as usize != approvals.len()
            {
                return Ok(false);
            }
            Ok(canonical_page_content_digest(header, posts, actions, approvals)?
                == seal.seal.content_digest)
        };

        // Candidate A: incremental merge of delta onto self.
        let mut merged_posts = self.posts.clone();
        for post in &delta.posts {
            merge_post_entry(&mut merged_posts, post);
        }
        let mut merged_actions = self.actions.clone();
        for action in &delta.actions {
            merge_sealed_action(&mut merged_actions, action);
        }
        let mut merged_approvals = self.approvals.clone();
        for approval in &delta.approvals {
            merge_approval(&mut merged_approvals, approval);
        }
        if matches(&merged_posts, &merged_actions, &merged_approvals)? {
            self.posts = merged_posts;
            self.actions = merged_actions;
            self.approvals = merged_approvals;
            return Ok(true);
        }

        // Candidate B: complete sealed content carried by delta (replaces
        // divergent local posts/actions/approvals so delta-sync matches merge()).
        let mut rep_posts: BTreeMap<MessageId, AuthorizedTopicPostV1> = BTreeMap::new();
        for post in &delta.posts {
            merge_post_entry(&mut rep_posts, post);
        }
        let mut rep_actions: Vec<AuthorizedTopicActionV1> = Vec::with_capacity(delta.actions.len());
        for action in &delta.actions {
            merge_sealed_action(&mut rep_actions, action);
        }
        let mut rep_approvals = Vec::with_capacity(delta.approvals.len());
        for approval in &delta.approvals {
            merge_approval(&mut rep_approvals, approval);
        }
        if matches(&rep_posts, &rep_actions, &rep_approvals)? {
            self.posts = rep_posts;
            self.actions = rep_actions;
            self.approvals = rep_approvals;
            return Ok(true);
        }

        Ok(false)
    }

    fn apply_delta_merge(
        &mut self,
        params: &TopicParamsV1,
        delta: &TopicPageDeltaV1,
        full_verify_follows: bool,
    ) -> Result<(bool, bool), String> {
        merge_owner_keys(
            &mut self.board_owner_keys,
            &delta.board_owner_keys,
            &params.board_owner,
        )?;
        let was_sealed = self.seal.is_some();
        if let Some(header) = &delta.header {
            header.header.verify(params)?;
            match &self.header {
                None => {
                    self.header = Some(header.clone());
                    if self.generation.part == 0 {
                        self.generation = TopicGenerationV1 {
                            part: params.part,
                            closed_at: None,
                            next_part: None,
                            previous_hash: Some(header.header.previous_hash),
                            close_proof: None,
                        };
                    }
                }
                Some(existing) if existing == header => {}
                Some(_) => return Err("topic page header is immutable".to_string()),
            }
        }
        if self.header.is_none()
            && (self.board_owner_keys.is_some()
                || delta.head_proof.is_some()
                || delta.authority.as_ref().is_some_and(|a| !a.is_empty())
                || delta
                    .generation
                    .as_ref()
                    .is_some_and(|g| g.has_close_or_link() || (g.part != 0 && g.part != params.part))
                || !delta.participants.is_empty()
                || !delta.trust.is_empty()
                || !delta.posts.is_empty()
                || !delta.actions.is_empty()
                || !delta.approvals.is_empty()
                || delta.seal.is_some()
                || !delta.post_seal_actions.is_empty())
        {
            return Err("a topic page without a header cannot carry content".to_string());
        }

        let closing_without_seal = delta.seal.is_none()
            && delta.generation.as_ref().is_some_and(|generation| {
                generation.closed_at.is_some()
                    || generation.next_part.is_some()
                    || generation.close_proof.is_some()
            });
        if closing_without_seal
            && !was_sealed
            && delta
                .generation
                .as_ref()
                .is_some_and(|generation| generation.close_proof.is_none())
        {
            return Err("unsealed topic page close requires a signed close_proof".to_string());
        }
        // Only sealed pages reject incoming posts outright; unsealed closes must
        // converge commutatively with concurrent posts (matching `merge()`).
        if delta.seal.is_none() && was_sealed && !delta.posts.is_empty() {
            return Err("the topic page is closed to new posts".to_string());
        }

        if was_sealed {
            if let Some(authority) = &delta.authority {
                self.authority.ownership =
                    merge_ownership(&self.authority.ownership, &authority.ownership);
                self.authority.admins = merge_admins(
                    &self.authority.ownership,
                    &self.authority.admins,
                    &authority.admins,
                );
                let merged_cfg = merge_source_configuration(
                    &self.authority.ownership,
                    &self.authority.source_configuration,
                    &authority.source_configuration,
                );
                let merged_witness = merge_edit_purge_witness(
                    &self.authority.ownership,
                    &merged_cfg,
                    &self.authority,
                    authority,
                );
                self.authority.source_configuration =
                    merged_cfg.filter(has_sealed_retained_config);
                self.authority.edit_purge_witness = merged_witness;
            }
            let mut replaced_seal = false;
            let mut ignore_incoming_sealed_content = false;
            if let Some(incoming_seal) = &delta.seal {
                if let Some(existing_seal) = self.seal.clone() {
                    if &existing_seal == incoming_seal {
                        if !delta.posts.is_empty() {
                            return Err("the topic page is closed to new posts".to_string());
                        }
                        if delta.head_proof.is_some()
                            || !delta.participants.is_empty()
                            || !delta.trust.is_empty()
                            || !delta.approvals.is_empty()
                            || !delta.actions.is_empty()
                        {
                            return Err(
                                "cannot modify sealed content on a sealed topic page".to_string()
                            );
                        }
                    } else if compare_seals(incoming_seal, &existing_seal)
                        == std::cmp::Ordering::Greater
                    {
                        if incoming_seal.seal.topic_id != params.topic_id
                            || incoming_seal.seal.part != params.part
                            || incoming_seal.seal.next_part != params.part + 1
                            || incoming_seal.seal.next_part > MAX_PARTS
                        {
                            return Err("topic page seal does not match parameters".to_string());
                        }
                        if !self.try_apply_sealed_content(incoming_seal, delta)? {
                            return Err(
                                "cannot replace an existing topic page seal with different content"
                                    .to_string(),
                            );
                        }
                        self.seal = Some(incoming_seal.clone());
                        replaced_seal = true;
                    } else {
                        // Incoming concurrent seal loses deterministic tie-break:
                        // verify its authority so forged seals are rejected, then
                        // ignore its sealed content and keep our winning seal.
                        let board_params = params.board_parameters();
                        let view = self.board_view(params);
                        if self
                            .authority
                            .ownership
                            .transfers
                            .iter()
                            .any(|entry| !entry.succession_approvals.is_empty())
                        {
                            return Err(
                                "emergency succession transfers cannot be verified in topic contracts without the full board admin set"
                                    .to_string(),
                            );
                        }
                        self.authority.ownership.verify(&view, &board_params)?;
                        if let Some(source) = &self.authority.source_configuration {
                            verify_board_config_snapshot(
                                &self.authority,
                                &view,
                                &board_params,
                                board_params.owner_id(),
                                source,
                            )?;
                        }
                        self.authority.admins.verify(&view, &board_params)?;
                        verify_page_seal_authority(incoming_seal, &view, &board_params)?;
                        ignore_incoming_sealed_content = true;
                    }
                }
            } else if delta.head_proof.is_some()
                || !delta.participants.is_empty()
                || !delta.trust.is_empty()
                || !delta.approvals.is_empty()
                || !delta.actions.is_empty()
            {
                return Err("cannot modify sealed content on a sealed topic page".to_string());
            }

            if let Some(generation) = &delta.generation {
                self.generation = merge_generation(&self.generation, generation);
            }
            for action in &delta.post_seal_actions {
                if (replaced_seal || ignore_incoming_sealed_content)
                    && !self.posts.contains_key(&action.action.target)
                {
                    continue;
                }
                merge_action(&mut self.post_seal_actions, action);
            }
            if replaced_seal {
                self.post_seal_actions
                    .retain(|action| self.posts.contains_key(&action.action.target));
                self.compact_for_seal();
            }
            // Verify incoming post-seal actions before applying purges/caps.
            // If `verify_sealed` will run right after normalize (`full_verify_follows || replaced_seal`),
            // only verify entries that may be dropped by caps/purges/tie-breaks before then.
            if !delta.post_seal_actions.is_empty() && self.board_owner_keys.is_some() {
                let post_seal_may_trim =
                    actions_would_compact(&self.post_seal_actions, MAX_POST_SEAL_ACTIONS);
                let verify_sealed_follows = full_verify_follows || replaced_seal;
                let board_params = params.board_parameters();
                let view = self.board_view(params);
                let required = view.required_sig_algs()?;
                for entry in &delta.post_seal_actions {
                    if (replaced_seal || ignore_incoming_sealed_content)
                        && !self.posts.contains_key(&entry.action.target)
                    {
                        continue;
                    }
                    if entry.action.kind == TopicActionKind::Purge
                        && (!verify_sealed_follows
                            || post_seal_may_trim
                            || !self.post_seal_actions.contains(entry))
                    {
                        self.verify_post_seal_action_record(entry, &view, &board_params)?;
                    }
                }
                for entry in &delta.post_seal_actions {
                    if entry.action.kind == TopicActionKind::Purge {
                        continue;
                    }
                    if (replaced_seal || ignore_incoming_sealed_content)
                        && !self.posts.contains_key(&entry.action.target)
                    {
                        continue;
                    }
                    if matches!(entry.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)
                        && self.is_purged(entry.action.target)
                    {
                        let key = resolve_signer_key(
                            &view,
                            &board_params,
                            &entry.action.signer,
                            entry.signer_key.as_ref(),
                        )?;
                        verify_topic_struct_with_algs(
                            &entry.action,
                            &entry.signature,
                            &key,
                            &required,
                        )
                        .map_err(|error| format!("invalid post-seal action signature: {error}"))?;
                        continue;
                    }
                    if !verify_sealed_follows
                        || post_seal_may_trim
                        || !self.post_seal_actions.contains(entry)
                    {
                        self.verify_post_seal_action_record(entry, &view, &board_params)?;
                    }
                }
            }
            self.apply_purges();
            self.apply_edit_history_purges();
            self.enforce_caps();
            return Ok((replaced_seal, false));
        }

        // Open page path (possibly transitioning to sealed in this delta).
        if let Some(proof) = &delta.head_proof {
            match &self.head_proof {
                None => self.head_proof = Some(proof.clone()),
                Some(existing) if existing == proof => {}
                Some(_) => return Err("topic page head_proof is immutable".to_string()),
            }
        }
        if let Some(authority) = &delta.authority {
            self.authority = merge_authority(&self.authority, authority);
        }
        let mut participant_replaced = false;
        for participant in &delta.participants {
            if merge_participant(&mut self.participants, participant) {
                participant_replaced = true;
            }
        }
        for trust in &delta.trust {
            merge_trust(&mut self.trust, trust);
        }
        if let Some(generation) = &delta.generation {
            self.generation = merge_generation(&self.generation, generation);
        }

        let mut just_sealed = false;
        if let Some(seal) = &delta.seal {
            if seal.seal.topic_id != params.topic_id
                || seal.seal.part != params.part
                || seal.seal.next_part != params.part + 1
                || seal.seal.next_part > MAX_PARTS
            {
                return Err("topic page seal does not match parameters".to_string());
            }
            if !self.try_apply_sealed_content(seal, delta)? {
                return Err("topic page seal does not match current page content".to_string());
            }
            self.seal = Some(seal.clone());
            self.compact_for_seal();
            just_sealed = true;
        } else {
            for post in &delta.posts {
                merge_post_entry(&mut self.posts, post);
            }
            for action in &delta.actions {
                merge_action(&mut self.actions, action);
            }
            for approval in &delta.approvals {
                merge_approval(&mut self.approvals, approval);
            }

            // Verify incoming records before cap/rate-limit trimming (only when unsealed).
            // When `full_verify_follows` is true, records guaranteed to survive into
            // `next.verify(params)` are left for that single full pass.
            if self.header.is_some() && self.board_owner_keys.is_some() {
                let max_posts = self.max_posts().min(MAX_TOPIC_PAGE_POSTS);
                let posts_may_trim = self.posts.len() > max_posts
                    || verify_posts_rate_limit_state(&self.authority, &self.posts).is_err();
                let actions_may_trim =
                    actions_would_compact(&self.actions, MAX_TOPIC_PAGE_ACTIONS) || posts_may_trim;
                let approvals_may_trim =
                    self.approvals.len() > MAX_TOPIC_PAGE_APPROVALS || posts_may_trim;
                let participants_may_trim = self.participants.len() > MAX_TOPIC_PAGE_PARTICIPANTS;
                let has_delta_records = !delta.participants.is_empty()
                    || !delta.trust.is_empty()
                    || !delta.actions.is_empty()
                    || !delta.posts.is_empty()
                    || !delta.approvals.is_empty();

                if has_delta_records {
                    let board_params = params.board_parameters();
                    let view = self.board_view(params);
                    let required = view.required_sig_algs()?;
                    let mut gk_cache = HashMap::new();

                    for participant in &delta.participants {
                        if !full_verify_follows
                            || participants_may_trim
                            || !self.participants.contains(participant)
                        {
                            verify_participant_record(
                                &self.authority,
                                participant,
                                &view,
                                params,
                                &board_params,
                                &required,
                            )?;
                        }
                    }
                    if !delta.trust.is_empty() {
                        let chain = self.section_chain().to_vec();
                        if !full_verify_follows || participants_may_trim {
                            verify_trust_records(
                                &delta.trust,
                                &self.participants,
                                move |_| chain.clone(),
                                &view,
                                &board_params,
                            )?;
                        } else {
                            for entry in &delta.trust {
                                if !self.trust.contains(entry) {
                                    let c = chain.clone();
                                    verify_trust_records(
                                        std::slice::from_ref(entry),
                                        &self.participants,
                                        move |_| c.clone(),
                                        &view,
                                        &board_params,
                                    )?;
                                }
                            }
                        }
                    }
                    for entry in &delta.actions {
                        if entry.action.kind == TopicActionKind::Purge
                            && (!full_verify_follows
                                || actions_may_trim
                                || !self.actions.contains(entry))
                        {
                            self.verify_action_record(entry, &view, &board_params, params)?;
                        }
                    }
                    for entry in &delta.actions {
                        if entry.action.kind == TopicActionKind::Purge {
                            continue;
                        }
                        if matches!(
                            entry.action.kind,
                            TopicActionKind::Edit
                                | TopicActionKind::EditPoll
                                | TopicActionKind::Delete
                        ) && self.is_purged(entry.action.target)
                        {
                            if entry.action.payload != SealedBytes::public(Vec::new())
                                || entry.action.kind == TopicActionKind::Delete
                            {
                                let key = resolve_signer_key(
                                    &view,
                                    &board_params,
                                    &entry.action.signer,
                                    entry.signer_key.as_ref(),
                                )?;
                                verify_topic_struct_with_algs(
                                    &entry.action,
                                    &entry.signature,
                                    &key,
                                    &required,
                                )
                                .map_err(|error| format!("invalid action signature: {error}"))?;
                            }
                            continue;
                        }
                        if !full_verify_follows
                            || actions_may_trim
                            || !self.actions.contains(entry)
                        {
                            self.verify_action_record(entry, &view, &board_params, params)?;
                        }
                    }
                    for entry in &delta.posts {
                        let id = entry.id();
                        if !self.is_purged(id)
                            && (!full_verify_follows
                                || posts_may_trim
                                || self.posts.get(&id) != Some(entry))
                        {
                            self.verify_post_record(
                                &id,
                                entry,
                                &view,
                                &board_params,
                                params,
                                &mut gk_cache,
                            )?;
                        }
                    }
                    for entry in &delta.approvals {
                        if !full_verify_follows
                            || approvals_may_trim
                            || !self.approvals.contains(entry)
                        {
                            self.verify_approval_record(entry, &view, &board_params)?;
                        }
                    }
                }
            }
            self.apply_purges();
            self.apply_edit_history_purges();
            self.enforce_caps();
        }

        for action in &delta.post_seal_actions {
            if self.seal.is_none() {
                return Err("post_seal_actions require a sealed page".to_string());
            }
            if !self.posts.contains_key(&action.action.target) {
                continue;
            }
            merge_action(&mut self.post_seal_actions, action);
        }
        if !delta.post_seal_actions.is_empty() {
            if self.board_owner_keys.is_some() {
                let post_seal_may_trim =
                    actions_would_compact(&self.post_seal_actions, MAX_POST_SEAL_ACTIONS);
                let board_params = params.board_parameters();
                let view = self.board_view(params);
                let required = view.required_sig_algs()?;
                for entry in &delta.post_seal_actions {
                    if !self.posts.contains_key(&entry.action.target) {
                        continue;
                    }
                    if matches!(entry.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)
                        && self.is_purged(entry.action.target)
                    {
                        let key = resolve_signer_key(
                            &view,
                            &board_params,
                            &entry.action.signer,
                            entry.signer_key.as_ref(),
                        )?;
                        verify_topic_struct_with_algs(
                            &entry.action,
                            &entry.signature,
                            &key,
                            &required,
                        )
                        .map_err(|error| format!("invalid post-seal action signature: {error}"))?;
                        continue;
                    }
                    if post_seal_may_trim || !self.post_seal_actions.contains(entry) {
                        self.verify_post_seal_action_record(entry, &view, &board_params)?;
                    }
                }
            }
            self.apply_purges();
            self.apply_edit_history_purges();
            self.enforce_caps();
        }
        Ok((just_sealed, participant_replaced))
    }

    fn enforce_caps(&mut self) {
        let target_authors: HashMap<MessageId, MemberId> = self
            .posts
            .iter()
            .map(|(id, post)| (*id, post.post.author))
            .collect();
        if self.seal.is_none() {
            let max_posts = self.max_posts().min(MAX_TOPIC_PAGE_POSTS);
            enforce_posts_rate_limit_and_cap(&self.authority, &mut self.posts, max_posts);
            self.actions
                .retain(|entry| self.posts.contains_key(&entry.action.target));
            self.approvals
                .retain(|entry| self.posts.contains_key(&entry.approval.target));
            let live_target_authors: HashMap<MessageId, MemberId> = self
                .posts
                .iter()
                .map(|(id, post)| (*id, post.post.author))
                .collect();
            enforce_actions_cap(&mut self.actions, &live_target_authors, MAX_TOPIC_PAGE_ACTIONS);
            enforce_approvals_cap(&mut self.approvals, MAX_TOPIC_PAGE_APPROVALS);
            let mut core_protected: HashSet<MemberId> = HashSet::new();
            if let Some(header) = &self.header {
                core_protected.insert(header.header.creator);
            }
            if let Some(proof) = &self.head_proof {
                core_protected.insert(proof.topic_header.header.author);
            }
            for post in self.posts.values() {
                core_protected.insert(post.post.author);
            }
            for entry in &self.actions {
                core_protected.insert(entry.action.signer);
            }
            for entry in &self.approvals {
                core_protected.insert(entry.approval.signed_by);
            }
            if let Some(proof) = &self.generation.close_proof {
                core_protected.insert(proof.close.signer);
            }
            let secondary_protected: HashSet<MemberId> = self
                .trust
                .iter()
                .map(|entry| entry.trust.signed_by)
                .collect();
            enforce_participants_cap(
                &mut self.participants,
                &core_protected,
                &secondary_protected,
                MAX_TOPIC_PAGE_PARTICIPANTS,
            );
            let live_participants: HashSet<MemberId> = self
                .participants
                .iter()
                .map(|p| p.record.member_id)
                .collect();
            self.trust
                .retain(|entry| live_participants.contains(&entry.trust.member_id));
        }
        enforce_actions_cap(
            &mut self.post_seal_actions,
            &target_authors,
            MAX_POST_SEAL_ACTIONS,
        );
    }

    fn apply_purges(&mut self) {
        let purged: HashSet<MessageId> = self
            .all_actions()
            .filter(|entry| entry.action.kind == TopicActionKind::Purge)
            .map(|entry| entry.action.target)
            .collect();
        if purged.is_empty() {
            return;
        }
        let sealed = self.seal.is_some();
        for (id, post) in &mut self.posts {
            if purged.contains(id) {
                if sealed {
                    post.erase_content(*id);
                } else {
                    *post = AuthorizedTopicPostV1::canonical_erased(*id);
                }
            }
        }
        if sealed {
            for entry in &mut self.actions {
                if matches!(entry.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)
                    && purged.contains(&entry.action.target)
                {
                    entry.action.payload = SealedBytes::public(Vec::new());
                }
            }
            self.post_seal_actions.retain(|entry| {
                !(matches!(entry.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)
                    && purged.contains(&entry.action.target))
            });
        } else {
            self.actions.retain(|entry| {
                !(matches!(
                    entry.action.kind,
                    TopicActionKind::Edit | TopicActionKind::EditPoll | TopicActionKind::Delete
                ) && purged.contains(&entry.action.target))
            });
        }
    }

    fn apply_edit_history_purges(&mut self) {
        let sealed = self.seal.is_some();
        // 1. Always enforce monotonic `purged_edits_below_gen` floors.
        if sealed {
            for entry in &mut self.actions {
                if entry.action.kind == TopicActionKind::Edit {
                    let floor = self
                        .posts
                        .get(&entry.action.target)
                        .map(|p| p.purged_edits_below_gen)
                        .unwrap_or(0);
                    if floor > 0 && entry.action.generation < floor {
                        entry.action.payload = SealedBytes::public(Vec::new());
                    }
                }
            }
            self.post_seal_actions.retain(|entry| {
                if entry.action.kind != TopicActionKind::Edit {
                    return true;
                }
                let floor = self
                    .posts
                    .get(&entry.action.target)
                    .map(|p| p.purged_edits_below_gen)
                    .unwrap_or(0);
                floor == 0 || entry.action.generation >= floor
            });
        } else {
            self.actions.retain(|entry| {
                if entry.action.kind != TopicActionKind::Edit {
                    return true;
                }
                let floor = self
                    .posts
                    .get(&entry.action.target)
                    .map(|p| p.purged_edits_below_gen)
                    .unwrap_or(0);
                floor == 0 || entry.action.generation >= floor
            });
        }

        // 2. When `PurgedOnNetwork` is active, erase overwritten original post
        //    contents (and superseded images) plus all superseded Edit/EditPoll
        //    payloads/actions.
        if self.authority.effective_policy().edit_history_policy
            != EditHistoryPolicy::PurgedOnNetwork
        {
            return;
        }
        let mut keep_edit_ids: HashMap<MessageId, [u8; 32]> = HashMap::new();
        let mut keep_edit_meta: HashMap<MessageId, (u64, bool)> = HashMap::new();
        let mut keep_edit_poll_ids: HashMap<MessageId, [u8; 32]> = HashMap::new();

        let targets: Vec<MessageId> = self.posts.keys().copied().collect();
        for target in targets {
            if self.is_purged(target) {
                continue;
            }
            if let Some(winning) = self.latest_action(target, TopicActionKind::Edit) {
                keep_edit_ids.insert(target, winning.id());
                keep_edit_meta.insert(
                    target,
                    (winning.action.generation, winning.action.replaces_images),
                );
            }
            if let Some(winning_poll) = self.latest_action(target, TopicActionKind::EditPoll) {
                keep_edit_poll_ids.insert(target, winning_poll.id());
            }
        }
        for (id, post) in &mut self.posts {
            if let Some(&(gen, replaces_images)) = keep_edit_meta.get(id) {
                post.erase_edit_history(*id, replaces_images, gen);
            }
        }
        if sealed {
            for entry in &mut self.actions {
                match entry.action.kind {
                    TopicActionKind::Edit => {
                        if let Some(win_id) = keep_edit_ids.get(&entry.action.target) {
                            if *win_id != entry.id() {
                                entry.action.payload = SealedBytes::public(Vec::new());
                            }
                        }
                    }
                    TopicActionKind::EditPoll => {
                        if let Some(win_id) = keep_edit_poll_ids.get(&entry.action.target) {
                            if *win_id != entry.id() {
                                entry.action.payload = SealedBytes::public(Vec::new());
                            }
                        }
                    }
                    _ => {}
                }
            }
            self.post_seal_actions.retain(|entry| match entry.action.kind {
                TopicActionKind::Edit => keep_edit_ids
                    .get(&entry.action.target)
                    .is_none_or(|win_id| *win_id == entry.id()),
                TopicActionKind::EditPoll => keep_edit_poll_ids
                    .get(&entry.action.target)
                    .is_none_or(|win_id| *win_id == entry.id()),
                _ => true,
            });
        } else {
            self.actions.retain(|entry| match entry.action.kind {
                TopicActionKind::Edit => keep_edit_ids
                    .get(&entry.action.target)
                    .is_none_or(|win_id| *win_id == entry.id()),
                TopicActionKind::EditPoll => keep_edit_poll_ids
                    .get(&entry.action.target)
                    .is_none_or(|win_id| *win_id == entry.id()),
                _ => true,
            });
        }
    }

    fn verify_incremental(
        &self,
        params: &TopicParamsV1,
        delta: &TopicPageDeltaV1,
        just_sealed: bool,
    ) -> Result<(), String> {
        if !self.verify_shape(params)? {
            return Ok(());
        }
        let board_params = params.board_parameters();
        if self.seal.is_some() {
            if just_sealed {
                return self.verify_sealed(params, &board_params);
            }
            return Ok(());
        }

        let has_purge = delta
            .actions
            .iter()
            .any(|entry| entry.action.kind == TopicActionKind::Purge);
        if let Some(proof) = &self.generation.close_proof {
            if delta.generation.is_some() || has_purge || !delta.posts.is_empty() {
                let view = self.board_view(params);
                let at_ms = self.deterministic_closed_at();
                verify_close_proof_authority(
                    &self.authority,
                    &self.participants,
                    &view,
                    &board_params,
                    params,
                    proof,
                    at_ms,
                )?;
            }
        }
        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        params: &TopicParamsV1,
        delta: &TopicPageDeltaV1,
    ) -> Result<(), String> {
        let mut next = self.clone();
        let _ = next.apply_delta_merge(params, delta, true)?;
        next.normalize();
        next.verify(params)?;
        *self = next;
        Ok(())
    }

    pub fn apply_delta_incremental(
        &mut self,
        params: &TopicParamsV1,
        delta: &TopicPageDeltaV1,
    ) -> Result<(), String> {
        let needs_full_verify = delta.header.is_some()
            || delta.head_proof.is_some()
            || delta.board_owner_keys.is_some()
            || delta.authority.is_some();
        let mut next = self.clone();
        let (just_sealed, participant_replaced) =
            next.apply_delta_merge(params, delta, needs_full_verify)?;
        next.normalize();
        if needs_full_verify || participant_replaced {
            next.verify(params)?;
        } else {
            next.verify_incremental(params, delta, just_sealed)?;
        }
        *self = next;
        Ok(())
    }

    pub fn merge(
        &mut self,
        params: &TopicParamsV1,
        other: &TopicPageStateV1,
    ) -> Result<(), String> {
        if other.header.is_none() {
            other.verify_shape(params)?;
            return self.verify(params);
        }
        if self.header.is_none() {
            self.verify_shape(params)?;
            *self = other.clone();
            self.normalize();
            return self.verify(params);
        }

        match (&self.header, &other.header) {
            (Some(left), Some(right)) if left == right => {}
            _ => return Err("cannot merge two different topic page headers".to_string()),
        }
        merge_owner_keys(
            &mut self.board_owner_keys,
            &other.board_owner_keys,
            &params.board_owner,
        )?;

        let take_other_sealed = match (&self.seal, &other.seal) {
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(left), Some(right)) => {
                compare_seals(right, left) == std::cmp::Ordering::Greater
            }
            (None, None) => false,
        };

        if self.seal.is_some() || other.seal.is_some() {
            let merged_owner_keys = self.board_owner_keys.clone();
            let mut merged_post_seal = self.post_seal_actions.clone();
            for action in &other.post_seal_actions {
                merge_action(&mut merged_post_seal, action);
            }
            let merged_ownership =
                merge_ownership(&self.authority.ownership, &other.authority.ownership);
            let merged_admins = merge_admins(
                &merged_ownership,
                &self.authority.admins,
                &other.authority.admins,
            );
            let merged_source_cfg = merge_source_configuration(
                &merged_ownership,
                &self.authority.source_configuration,
                &other.authority.source_configuration,
            );
            let merged_witness = merge_edit_purge_witness(
                &merged_ownership,
                &merged_source_cfg,
                &self.authority,
                &other.authority,
            );
            let merged_gen = merge_generation(&self.generation, &other.generation);

            if take_other_sealed {
                *self = other.clone();
            }
            self.board_owner_keys = merged_owner_keys;
            self.authority.ownership = merged_ownership;
            self.authority.admins = merged_admins;
            self.authority.source_configuration = merged_source_cfg;
            self.authority.edit_purge_witness = merged_witness;
            self.generation = merged_gen;
            merged_post_seal.retain(|action| self.posts.contains_key(&action.action.target));
            self.post_seal_actions = merged_post_seal;
            self.apply_purges();
            self.apply_edit_history_purges();
            self.enforce_caps();
            self.compact_for_seal();
            self.normalize();
            return self.verify(params);
        }

        // Both unsealed: standard additive merge with deterministic cap trimming.
        if let Some(other_proof) = &other.head_proof {
            match &self.head_proof {
                None => self.head_proof = Some(other_proof.clone()),
                Some(existing) if existing == other_proof => {}
                Some(_) => {
                    return Err("cannot merge two different topic page head_proofs".to_string())
                }
            }
        }
        self.authority = merge_authority(&self.authority, &other.authority);
        for participant in &other.participants {
            merge_participant(&mut self.participants, participant);
        }
        for trust in &other.trust {
            merge_trust(&mut self.trust, trust);
        }
        for post in other.posts.values() {
            merge_post_entry(&mut self.posts, post);
        }
        for action in &other.actions {
            merge_action(&mut self.actions, action);
        }
        for approval in &other.approvals {
            merge_approval(&mut self.approvals, approval);
        }
        self.generation = merge_generation(&self.generation, &other.generation);
        self.apply_purges();
        self.apply_edit_history_purges();
        self.enforce_caps();
        self.normalize();
        self.verify(params)
    }

    pub fn normalize(&mut self) {
        self.apply_purges();
        self.apply_edit_history_purges();
        normalize_participants(&mut self.participants);
        normalize_trust(&mut self.trust);
        let sort_actions = |actions: &mut Vec<AuthorizedTopicActionV1>, allow_same_id: bool| {
            actions.compact_sort_by_cached_key(|a| {
                (
                    a.action.target.0 .0,
                    a.action.kind,
                    a.action.generation,
                    a.action.signer.0 .0,
                    a.id(),
                    sig_tie_hash(&a.signature),
                )
            });
            if allow_same_id {
                actions.dedup_by_key(|a| (a.id(), sig_tie_hash(&a.signature)));
            } else {
                actions.dedup_by_key(|a| a.id());
            }
        };
        sort_actions(&mut self.actions, self.seal.is_some());
        sort_actions(&mut self.post_seal_actions, false);
        normalize_approvals(&mut self.approvals);
        if let Some(seal) = &self.seal {
            self.generation.closed_at = Some(seal.seal.sealed_at);
            self.generation.next_part = Some(seal.seal.next_part);
            self.generation.close_proof = None;
        } else if let Some(proof) = &self.generation.close_proof {
            self.generation.closed_at = Some(self.deterministic_closed_at());
            self.generation.next_part = Some(proof.close.next_part);
        }
    }

    pub fn summarize(&self) -> TopicPageSummaryV1 {
        let participants = summarize_participants(&self.participants);
        let trust = summarize_trust(&self.trust);
        let approvals = summarize_approvals(&self.approvals);
        let purged_targets: BTreeSet<MessageId> = self
            .all_actions()
            .filter(|entry| entry.action.kind == TopicActionKind::Purge)
            .map(|entry| entry.action.target)
            .collect();
        TopicPageSummaryV1 {
            version: self.version,
            has_board_owner_keys: self.board_owner_keys.is_some(),
            header_hash: self.header.as_ref().map(AuthorizedTopicPageHeaderV1::hash),
            head_proof_hash: self.head_proof.as_deref().map(value_hash),
            authority_hash: self.header.as_ref().map(|_| value_hash(&self.authority)),
            participants,
            trust,
            posts: self.posts.keys().copied().collect(),
            post_sig_ties: self
                .posts
                .iter()
                .map(|(id, post)| (*id, hash_prefix_bytes(sig_tie_hash(&post.signature))))
                .collect(),
            actions: self.actions.iter().map(AuthorizedTopicActionV1::id).collect(),
            action_sig_ties: self
                .actions
                .iter()
                .map(|a| (a.id(), hash_prefix_bytes(sig_tie_hash(&a.signature))))
                .collect(),
            approvals,
            generation: self.generation.clone(),
            seal_hash: self.seal.as_ref().map(seal_summary_hash),
            post_seal_actions: self
                .post_seal_actions
                .iter()
                .map(AuthorizedTopicActionV1::id)
                .collect(),
            post_seal_action_sig_ties: self
                .post_seal_actions
                .iter()
                .map(|a| (a.id(), hash_prefix_bytes(sig_tie_hash(&a.signature))))
                .collect(),
            purged_targets,
        }
    }

    pub fn delta(&self, summary: &TopicPageSummaryV1) -> Option<TopicPageDeltaV1> {
        let mut delta = TopicPageDeltaV1::default();
        if self.board_owner_keys.is_some() && !summary.has_board_owner_keys {
            delta.board_owner_keys = self.board_owner_keys.clone();
        }
        let header_hash = self.header.as_ref().map(AuthorizedTopicPageHeaderV1::hash);
        if summary.header_hash != header_hash {
            delta.header = self.header.clone();
        }
        let my_seal_hash = self.seal.as_ref().map(seal_summary_hash);
        let peer_has_same_seal = my_seal_hash.is_some() && summary.seal_hash == my_seal_hash;

        if !peer_has_same_seal {
            let head_proof_hash = self.head_proof.as_deref().map(value_hash);
            if self.head_proof.is_some() && summary.head_proof_hash != head_proof_hash {
                delta.head_proof = self.head_proof.clone();
            }
        }

        if self.header.is_some() && summary.authority_hash != Some(value_hash(&self.authority)) {
            delta.authority = Some(self.authority.clone());
        }

        if !peer_has_same_seal {
            let send_full_sealed_content = if self.seal.is_some() {
                let my_action_ids: HashSet<[u8; 32]> =
                    self.actions.iter().map(AuthorizedTopicActionV1::id).collect();
                let my_approvals_summary = summarize_approvals(&self.approvals);
                let self_has_unseen_purge = self.all_actions().any(|entry| {
                    entry.action.kind == TopicActionKind::Purge
                        && self.posts.contains_key(&entry.action.target)
                        && !summary.purged_targets.contains(&entry.action.target)
                });
                let approvals_conflict = summary
                    .approvals
                    .iter()
                    .any(|(t, peer_val)| my_approvals_summary.get(t) != Some(peer_val));
                let post_sig_mismatch = self.posts.iter().any(|(id, post)| {
                    summary
                        .post_sig_ties
                        .get(id)
                        .is_some_and(|&tie| tie != hash_prefix_bytes(sig_tie_hash(&post.signature)))
                });
                let action_sig_mismatch = self.actions.iter().any(|action| {
                    summary
                        .action_sig_ties
                        .get(&action.id())
                        .is_some_and(|&tie| {
                            tie != hash_prefix_bytes(sig_tie_hash(&action.signature))
                        })
                });
                summary.seal_hash.is_some()
                    || self_has_unseen_purge
                    || approvals_conflict
                    || post_sig_mismatch
                    || action_sig_mismatch
                    || summary.posts.iter().any(|id| !self.posts.contains_key(id))
                    || summary
                        .purged_targets
                        .iter()
                        .any(|id| self.posts.contains_key(id))
                    || summary.actions.iter().any(|id| !my_action_ids.contains(id))
            } else {
                false
            };
            for participant in &self.participants {
                if summary.participants.get(&participant.record.member_id)
                    != Some(&participant.hash())
                {
                    delta.participants.push(participant.clone());
                }
            }
            for entry in &self.trust {
                let send = match summary.trust.get(&entry.trust.member_id).copied() {
                    None => true,
                    Some((gen, trusted, tie)) => {
                        entry.trust.generation > gen
                            || (entry.trust.generation == gen && !entry.trust.trusted && trusted)
                            || (entry.trust.generation == gen
                                && entry.trust.trusted == trusted
                                && trust_tie_u64(entry) < tie)
                    }
                };
                if send {
                    delta.trust.push(entry.clone());
                }
            }
            for (id, post) in &self.posts {
                let sig_tie_better = !summary.purged_targets.contains(id)
                    && summary
                        .post_sig_ties
                        .get(id)
                        .is_some_and(|&tie| hash_prefix_bytes(sig_tie_hash(&post.signature)) < tie);
                if send_full_sealed_content || !summary.posts.contains(id) || sig_tie_better {
                    delta.posts.push(post.clone());
                }
            }
            for action in &self.actions {
                if self.seal.is_none()
                    && matches!(
                        action.action.kind,
                        TopicActionKind::Edit
                            | TopicActionKind::EditPoll
                            | TopicActionKind::Delete
                    )
                    && summary.purged_targets.contains(&action.action.target)
                {
                    continue;
                }
                let action_id = action.id();
                let sig_tie_better = summary
                    .action_sig_ties
                    .get(&action_id)
                    .is_some_and(|&tie| hash_prefix_bytes(sig_tie_hash(&action.signature)) < tie);
                if send_full_sealed_content
                    || !summary.actions.contains(&action_id)
                    || sig_tie_better
                {
                    delta.actions.push(action.clone());
                }
            }
            for entry in &self.approvals {
                let send = send_full_sealed_content
                    || match summary.approvals.get(&entry.approval.target).copied() {
                        None => true,
                        Some((gen, approved, tie)) => {
                            entry.approval.generation > gen
                                || (entry.approval.generation == gen
                                    && !entry.approval.approved
                                    && approved)
                                || (entry.approval.generation == gen
                                    && entry.approval.approved == approved
                                    && approval_tie_u64(entry) < tie)
                        }
                    };
                if send {
                    delta.approvals.push(entry.clone());
                }
            }
            if summary.seal_hash != my_seal_hash {
                delta.seal = self.seal.clone();
            }
        }

        for action in &self.post_seal_actions {
            if matches!(action.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)
                && summary.purged_targets.contains(&action.action.target)
            {
                continue;
            }
            let action_id = action.id();
            let sig_tie_better = summary
                .post_seal_action_sig_ties
                .get(&action_id)
                .is_some_and(|&tie| hash_prefix_bytes(sig_tie_hash(&action.signature)) < tie);
            if !summary.post_seal_actions.contains(&action_id) || sig_tie_better {
                delta.post_seal_actions.push(action.clone());
            }
        }
        if summary.generation != self.generation {
            delta.generation = Some(self.generation.clone());
        }

        if delta.board_owner_keys.is_none()
            && delta.header.is_none()
            && delta.head_proof.is_none()
            && delta.authority.is_none()
            && delta.participants.is_empty()
            && delta.trust.is_empty()
            && delta.posts.is_empty()
            && delta.actions.is_empty()
            && delta.approvals.is_empty()
            && delta.generation.is_none()
            && delta.seal.is_none()
            && delta.post_seal_actions.is_empty()
        {
            None
        } else {
            Some(delta)
        }
    }

    pub fn is_banned_member(&self, member: MemberId, at_ms: i64) -> bool {
        is_participant_or_ancestor_banned(&self.authority, &self.participants, member, at_ms)
    }

    pub fn is_suspended_member(&self, member: MemberId, at_ms: i64) -> bool {
        is_member_suspended(&self.authority, member, at_ms)
    }

    pub fn is_trusted(&self, member: MemberId) -> bool {
        self.trust
            .iter()
            .filter(|entry| entry.trust.member_id == member)
            .max_by_key(|entry| {
                (
                    entry.trust.generation,
                    !entry.trust.trusted,
                    std::cmp::Reverse(trust_tie_hash(entry)),
                )
            })
            .map(|entry| entry.trust.trusted)
            .unwrap_or(false)
    }

    pub fn all_actions(&self) -> impl Iterator<Item = &AuthorizedTopicActionV1> {
        self.actions.iter().chain(self.post_seal_actions.iter())
    }

    pub fn latest_action(
        &self,
        target: MessageId,
        kind: TopicActionKind,
    ) -> Option<&AuthorizedTopicActionV1> {
        self.all_actions()
            .filter(|entry| entry.action.target == target && entry.action.kind == kind)
            .max_by(|a, b| {
                a.action
                    .generation
                    .cmp(&b.action.generation)
                    .then_with(|| b.id().cmp(&a.id()))
            })
    }

    pub fn is_deleted(&self, target: MessageId) -> bool {
        if self.is_purged(target) {
            return true;
        }
        let delete = self.latest_action(target, TopicActionKind::Delete);
        let restore = self.latest_action(target, TopicActionKind::Restore);
        match (delete, restore) {
            (Some(delete), Some(restore)) => {
                (delete.action.generation, std::cmp::Reverse(delete.id()))
                    > (restore.action.generation, std::cmp::Reverse(restore.id()))
            }
            (Some(_), None) => true,
            _ => false,
        }
    }

    pub fn is_split(&self, post_id: MessageId) -> bool {
        self.latest_action(post_id, TopicActionKind::Split).is_some()
    }

    pub fn split_target(&self, post_id: MessageId) -> Option<MessageId> {
        let action = self.latest_action(post_id, TopicActionKind::Split)?;
        let fora_core::board_state::privacy::SealedBytes::Public { value } = &action.action.payload
        else {
            return None;
        };
        let bytes: [u8; 32] = value.as_slice().try_into().ok()?;
        Some(MessageId::from_bytes(bytes))
    }

    pub fn approval_for(&self, target: MessageId) -> Option<&AuthorizedTopicApprovalV1> {
        self.approvals
            .iter()
            .filter(|entry| entry.approval.target == target)
            .max_by_key(|entry| {
                (
                    entry.approval.generation,
                    !entry.approval.approved,
                    std::cmp::Reverse(approval_tie_hash(entry)),
                )
            })
    }

    pub fn post_is_visible(&self, post: &AuthorizedTopicPostV1, head_trusted: bool) -> bool {
        let author = post.post.author;
        let topic_author = self
            .header
            .as_ref()
            .map(|h| h.header.topic_author)
            .unwrap_or(author);
        !self.is_deleted(post.id())
            && (head_trusted
                || self.is_trusted(author)
                || !self.authority.policy().approval_required
                || self
                    .approval_for(post.id())
                    .map(|entry| entry.approval.approved)
                    .unwrap_or(false)
                || author == topic_author)
    }
}

pub fn decode_page_state(bytes: &[u8]) -> Result<TopicPageStateV1, String> {
    fora_core::util::decode_cbor(bytes)
}

pub fn decode_page_delta(bytes: &[u8]) -> Result<TopicPageDeltaV1, String> {
    fora_core::util::decode_cbor(bytes)
}

pub fn decode_page_summary(bytes: &[u8]) -> Result<TopicPageSummaryV1, String> {
    fora_core::util::decode_cbor(bytes)
}

#[cfg(test)]
mod page_tests {
    use super::*;
    use crate::{
        sign_topic_struct, AuthorizedTopicHeaderV1, AuthorizedTopicPolicyV1,
        ParticipantCertificateV1, ParticipantRecordV1, PostEditV1, TopicActionV1,
        TopicApprovalV1, TopicDeltaV1, TopicHeaderV1, TopicPolicyV1, TopicPostV1, TopicStateV1,
    };
    use fora_core::board_state::admin::{Admin, AuthorizedAdmin};
    use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::privacy::SealedBytes;
    use fora_core::board_state::rate_limit::system_time_from_ms;
    use fora_core::board_state::roles::{
        AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment, RoleId,
    };
    use std::sync::OnceLock;
    use std::time::Instant;

    fn key(byte: u8) -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[byte; 32])
    }

    fn owner() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = key(1);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    fn member() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = key(2);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    fn member_b() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = key(3);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    fn outsider() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = key(4);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    fn admin_key() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = key(5);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    fn page_params(part: u32) -> TopicParamsV1 {
        TopicParamsV1::new(owner().key_set_id(), [9u8; 32], part)
    }

    fn participant(sk: &ForaSigningKey) -> AuthorizedParticipantV1 {
        let member = AuthorizedMember::new(
            Member {
                owner_member_id: owner().member_id(),
                invited_by: owner().member_id(),
                member_vk: sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner(),
        );
        let record = ParticipantRecordV1 {
            member_id: sk.member_id(),
            member_vk: sk.verifying_key(),
            certificate: ParticipantCertificateV1 {
                member,
                chain: Vec::new(),
                token: None,
                join_proof: None,
                board_config: None,
                grandfathered_proof: None,
            },
            joined_at: 500,
        };
        AuthorizedParticipantV1::new(record, sk)
    }

    fn authority_with_policy() -> TopicAuthorityV1 {
        let policy = TopicPolicyV1 {
            updated_at: 100,
            ..Default::default()
        };
        TopicAuthorityV1 {
            policy: Some(AuthorizedTopicPolicyV1::new(policy, &owner())),
            ..Default::default()
        }
    }

    fn make_post(
        sk: &ForaSigningKey,
        text: &str,
        created_at: i64,
        nonce_byte: u8,
    ) -> AuthorizedTopicPostV1 {
        let post = TopicPostV1 {
            author: sk.member_id(),
            parent: None,
            content: SealedBytes::public(text.as_bytes().to_vec()),
            images: Vec::new(),
            created_at,
            nonce: [nonce_byte; 16],
            post_pow_nonce: None,
        };
        AuthorizedTopicPostV1::new(post, sk)
    }

    fn base_page(part: u32) -> TopicPageStateV1 {
        let header = TopicPageHeaderV1 {
            topic_id: [9u8; 32],
            part,
            header_hash: [0x11u8; 32],
            previous_hash: [0x22u8; 32],
            topic_author: owner().member_id(),
            auto_moderated: false,
            section_chain: Vec::new(),
            allowed_roles: Vec::new(),
            images_allowed: true,
            max_posts: DEFAULT_TOPIC_PAGE_SIZE as u32,
            creator: owner().member_id(),
            created_at: 1_000,
            initial_post_pow_bits: 0,
        };
        TopicPageStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(AuthorizedTopicPageHeaderV1::new(header, &owner())),
            head_proof: None,
            authority: authority_with_policy(),
            participants: vec![participant(&member())],
            trust: Vec::new(),
            posts: BTreeMap::new(),
            actions: Vec::new(),
            approvals: Vec::new(),
            generation: TopicGenerationV1 {
                part,
                closed_at: None,
                next_part: None,
                previous_hash: Some([0x22u8; 32]),
                close_proof: None,
            },
            seal: None,
            post_seal_actions: Vec::new(),
        }
    }

    fn sample_part0_header() -> AuthorizedTopicHeaderV1 {
        AuthorizedTopicHeaderV1::new(
            TopicHeaderV1 {
                topic_id: [9u8; 32],
                author: owner().member_id(),
                author_key: owner().verifying_key(),
                section: None,
                section_chain: Vec::new(),
                title: SealedBytes::public(b"Title".to_vec()),
                body: SealedBytes::public(b"Body".to_vec()),
                images: Vec::new(),
                auto_moderated: false,
                initial_post_pow_bits: 0,
                post_pow_nonce: None,
                created_at: 500,
                nonce: [1u8; 16],
            },
            &owner(),
        )
    }

    #[test]
    fn compact_page_verifies_and_rejects_part_zero() {
        let page = base_page(1);
        page.verify(&page_params(1)).unwrap();
        assert!(page.verify(&page_params(0)).is_err());
    }

    #[test]
    fn member_can_open_a_compact_page_without_owner_online() {
        let part0_header = sample_part0_header();
        let header = TopicPageHeaderV1 {
            topic_id: [9u8; 32],
            part: 1,
            header_hash: part0_header.hash(),
            previous_hash: [0x22u8; 32],
            topic_author: owner().member_id(),
            auto_moderated: false,
            section_chain: Vec::new(),
            allowed_roles: Vec::new(),
            images_allowed: true,
            max_posts: DEFAULT_TOPIC_PAGE_SIZE as u32,
            creator: member().member_id(),
            created_at: 1_000,
            initial_post_pow_bits: 0,
        };
        let page = TopicPageStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(AuthorizedTopicPageHeaderV1::new(header, &member())),
            head_proof: Some(Box::new(TopicPageHeadProofV1 {
                topic_header: part0_header,
                topic_author_participant: None,
                section_snapshot: None,
                move_action: None,
                post_pow_action: None,
            })),
            authority: authority_with_policy(),
            participants: vec![participant(&member())],
            generation: TopicGenerationV1 {
                part: 1,
                closed_at: None,
                next_part: None,
                previous_hash: Some([0x22u8; 32]),
                close_proof: None,
            },
            ..Default::default()
        };
        page.verify(&page_params(1)).unwrap();

        // Missing head_proof from a non-admin creator is rejected (#7).
        let mut unanchored = page.clone();
        unanchored.head_proof = None;
        assert!(unanchored.verify(&page_params(1)).is_err());

        // Non-admin forging topic_author / auto_moderated / images_allowed is rejected (#7).
        let mut forged = page.clone();
        let mut forged_hdr = forged.header.as_ref().unwrap().header.clone();
        forged_hdr.images_allowed = false;
        forged.header = Some(AuthorizedTopicPageHeaderV1::new(forged_hdr, &member()));
        assert!(forged.verify(&page_params(1)).is_err());

        // Outsider without a valid participant certificate cannot open a page.
        let mut bad_header = page.header.as_ref().unwrap().header.clone();
        bad_header.creator = MemberId::from(&outsider().verifying_key());
        let mut bad_page = page.clone();
        bad_page.header = Some(AuthorizedTopicPageHeaderV1::new(bad_header, &outsider()));
        assert!(bad_page.verify(&page_params(1)).is_err());
    }

    #[test]
    fn incremental_reply_and_summary_delta_on_open_page() {
        let params = page_params(1);
        let mut page = base_page(1);
        let p1 = make_post(&member(), "first reply", 2_000, 1);
        let p2 = make_post(&member_b(), "second reply", 65_000, 2);

        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                posts: vec![p1.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let summary_after_p1 = page.summarize();

        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                participants: vec![participant(&member_b())],
                posts: vec![p2.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        page.verify(&params).unwrap();

        let delta = page.delta(&summary_after_p1).expect("delta should contain p2");
        assert!(delta.header.is_none());
        assert_eq!(delta.posts.len(), 1);
        assert_eq!(delta.posts[0].id(), p2.id());
        assert_eq!(delta.participants.len(), 1);
        assert_eq!(delta.participants[0].record.member_id, MemberId::from(&member_b().verifying_key()));

        // Summary of current state produces no delta.
        assert!(page.delta(&page.summarize()).is_none());
    }

    #[test]
    fn topic_level_actions_are_rejected_on_compact_page() {
        let params = page_params(1);
        let mut page = base_page(1);
        let p1 = make_post(&member(), "reply", 2_000, 1);
        page.posts.insert(p1.id(), p1.clone());

        let action = TopicActionV1 {
            kind: TopicActionKind::Pin,
            target: p1.id(),
            payload: SealedBytes::public(Vec::new()),
            generation: 1,
            created_at: 3_000,
            signer: MemberId::from(&owner().verifying_key()),
            replaces_images: false,
        };
        let auth = AuthorizedTopicActionV1 {
            signature: sign_topic_struct(&action, &owner()),
            action,
            signer_key: Some(owner().verifying_key()),
            authority: None,
        };
        assert!(page
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    actions: vec![auth],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn banned_and_unauthorized_role_members_cannot_post_on_page() {
        let params = page_params(1);
        let mut page = base_page(1);
        let ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: MemberId::from(&owner().verifying_key()),
                banned_at: system_time_from_ms(1_500),
                banned_user: MemberId::from(&member().verifying_key()),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            MemberId::from(&owner().verifying_key()),
            &owner(),
        );
        page.authority.bans.0.push(ban);

        let p = make_post(&member(), "after ban", 2_000, 1);
        assert!(page
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![p],
                    ..Default::default()
                },
            )
            .is_err());

        // Role-restricted page blocks member without the role, admits member with role.
        let mut restricted = base_page(1);
        let role_id: RoleId = [7u8; 16];
        let mut header = restricted.header.as_ref().unwrap().header.clone();
        header.allowed_roles = vec![role_id];
        restricted.header = Some(AuthorizedTopicPageHeaderV1::new(header, &owner()));
        let p_denied = make_post(&member(), "denied", 2_000, 2);
        assert!(restricted
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![p_denied.clone()],
                    ..Default::default()
                },
            )
            .is_err());

        let role = AuthorizedRole::new(
            Role {
                id: role_id,
                name: "VIP".to_string(),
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
                signed_at: system_time_from_ms(100),
            },
            &owner(),
        );
        let assignment = AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: MemberId::from(&member().verifying_key()),
                generation: 1,
                revoked: false,
                signed_at: system_time_from_ms(200),
            },
            &owner(),
        );
        restricted.authority.roles.roles.push(role);
        restricted.authority.roles.assignments.push(assignment);
        restricted
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![p_denied],
                    ..Default::default()
                },
            )
            .unwrap();
    }

    #[test]
    fn seal_compacts_page_blocks_new_posts_and_allows_post_seal_author_and_admin_actions() {
        let params = page_params(1);
        let mut page = base_page(1);
        let p1 = make_post(&member(), "original text", 2_000, 1);
        let p2 = make_post(&member_b(), "second text", 65_000, 2);
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                participants: vec![participant(&member_b())],
                posts: vec![p1.clone(), p2.clone()],
                ..Default::default()
            },
        )
        .unwrap();

        // Non-owner / non-admin cannot seal.
        let fake_seal_val = page.build_seal(&params, 70_000).unwrap();
        let fake_seal = AuthorizedTopicPageSealV1::new(fake_seal_val, &member(), None);
        assert!(page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    seal: Some(fake_seal),
                    ..Default::default()
                },
            )
            .is_err());

        // Owner seals the page.
        let seal_val = page.build_seal(&params, 70_000).unwrap();
        let seal = AuthorizedTopicPageSealV1::new(seal_val, &owner(), None);
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                seal: Some(seal),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(page.is_sealed());
        assert!(page.participants.is_empty());
        assert!(page.trust.is_empty());
        assert!(page.authority.policy.is_none());
        assert!(page.authority.roles.roles.is_empty());
        assert_eq!(page.generation.next_part, Some(2));
        page.verify(&params).unwrap();

        // New posts are rejected once sealed.
        let p3 = make_post(&owner(), "too late", 80_000, 3);
        assert!(page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![p3],
                    ..Default::default()
                },
            )
            .is_err());

        // Tampering with a sealed post breaks digest verification.
        let mut tampered = page.clone();
        let fake = make_post(&member(), "tampered", 2_000, 99);
        tampered.posts.insert(p1.id(), fake);
        assert!(tampered.verify(&params).is_err());

        // Post author can still edit their own post on a sealed page without participants!
        let edit = PostEditV1 {
            content: SealedBytes::public(b"edited after seal".to_vec()),
            images: None,
        };
        let edit_action = TopicActionV1 {
            kind: TopicActionKind::Edit,
            target: p1.id(),
            payload: SealedBytes::public(encode(&edit).unwrap()),
            generation: 1,
            created_at: 90_000,
            signer: MemberId::from(&member().verifying_key()),
            replaces_images: false,
        };
        let auth_edit = AuthorizedTopicActionV1 {
            signature: sign_topic_struct(&edit_action, &member()),
            action: edit_action,
            signer_key: Some(member().verifying_key()),
            authority: None,
        };
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                post_seal_actions: vec![auth_edit],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(page.latest_action(p1.id(), TopicActionKind::Edit).is_some());
        page.verify(&params).unwrap();

        // Another member cannot edit or delete p1 on a sealed page.
        let bad_delete = TopicActionV1 {
            kind: TopicActionKind::Delete,
            target: p1.id(),
            payload: SealedBytes::public(Vec::new()),
            generation: 1,
            created_at: 95_000,
            signer: MemberId::from(&member_b().verifying_key()),
            replaces_images: false,
        };
        let bad_auth = AuthorizedTopicActionV1 {
            signature: sign_topic_struct(&bad_delete, &member_b()),
            action: bad_delete,
            signer_key: Some(member_b().verifying_key()),
            authority: None,
        };
        assert!(page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    post_seal_actions: vec![bad_auth],
                    ..Default::default()
                },
            )
            .is_err());

        // Owner can purge/delete p2 on a sealed page.
        let owner_del = TopicActionV1 {
            kind: TopicActionKind::Purge,
            target: p2.id(),
            payload: SealedBytes::public(Vec::new()),
            generation: 1,
            created_at: 96_000,
            signer: MemberId::from(&owner().verifying_key()),
            replaces_images: false,
        };
        let auth_del = AuthorizedTopicActionV1 {
            signature: sign_topic_struct(&owner_del, &owner()),
            action: owner_del,
            signer_key: Some(owner().verifying_key()),
            authority: None,
        };
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                post_seal_actions: vec![auth_del],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(page.is_deleted(p2.id()));
        page.verify(&params).unwrap();

        // Fresh peer bootstraps the sealed page via summary + delta in one shot!
        let fresh_delta = page
            .delta(&TopicPageSummaryV1::default())
            .expect("bootstrap delta");
        let mut fresh = TopicPageStateV1::default();
        fresh.apply_delta_incremental(&params, &fresh_delta).unwrap();
        fresh.verify(&params).unwrap();
        assert_eq!(fresh, page);
    }

    #[test]
    fn admin_can_seal_a_page() {
        let params = page_params(1);
        let mut page = base_page(1);
        let admin = AuthorizedAdmin::new(
            Admin {
                member_id: MemberId::from(&admin_key().verifying_key()),
                generation: 1,
                signed_at: system_time_from_ms(100),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner(),
        );
        page.authority.admins.admins.push(admin);
        page.participants.push(participant(&admin_key()));
        let p1 = make_post(&member(), "reply", 2_000, 1);
        page.posts.insert(p1.id(), p1);

        let seal_val = page.build_seal(&params, 5_000).unwrap();
        let seal = AuthorizedTopicPageSealV1::new(seal_val, &admin_key(), None);
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                seal: Some(seal),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(page.is_sealed());
        page.verify(&params).unwrap();
    }

    #[test]
    fn merge_is_commutative_associative_and_idempotent_across_sealed_and_open_states() {
        let params = page_params(1);
        let mut open_a = base_page(1);
        let p1 = make_post(&member(), "post 1", 2_000, 1);
        let p2 = make_post(&member_b(), "post 2", 65_000, 2);
        open_a
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![p1.clone()],
                    ..Default::default()
                },
            )
            .unwrap();

        let mut open_b = open_a.clone();
        open_b
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    participants: vec![participant(&member_b())],
                    posts: vec![p2.clone()],
                    ..Default::default()
                },
            )
            .unwrap();

        let mut sealed = open_b.clone();
        let seal_val = sealed.build_seal(&params, 70_000).unwrap();
        let seal = AuthorizedTopicPageSealV1::new(seal_val, &owner(), None);
        sealed
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                },
            )
            .unwrap();

        // open_a ∪ sealed == sealed ∪ open_a
        let mut lr = open_a.clone();
        lr.merge(&params, &sealed).unwrap();
        let mut rl = sealed.clone();
        rl.merge(&params, &open_a).unwrap();
        assert_eq!(lr, rl);
        assert!(lr.is_sealed());
        assert_eq!(lr.posts.len(), 2);

        // idempotent: sealed ∪ sealed == sealed
        let mut idem = sealed.clone();
        idem.merge(&params, &sealed).unwrap();
        assert_eq!(idem, sealed);

        // Lagging peer at open_a catches up to sealed in a single delta!
        let catchup_delta = sealed.delta(&open_a.summarize()).expect("catchup delta");
        let mut caught_up = open_a.clone();
        caught_up.apply_delta_incremental(&params, &catchup_delta).unwrap();
        caught_up.verify(&params).unwrap();
        assert_eq!(caught_up, sealed);
    }

    #[test]
    fn part_zero_posts_seal_freezes_posts_and_keeps_topic_actions_working() {
        let params = page_params(0);
        let header = TopicHeaderV1 {
            topic_id: [9u8; 32],
            author: MemberId::from(&owner().verifying_key()),
            author_key: owner().verifying_key(),
            section: None,
            section_chain: Vec::new(),
            title: SealedBytes::public(b"Title".to_vec()),
            body: SealedBytes::public(b"Body".to_vec()),
            images: Vec::new(),
            auto_moderated: false,
            created_at: 1_000,
            nonce: [1u8; 16],
            initial_post_pow_bits: 0,
            post_pow_nonce: None,
        };
        let mut head = TopicStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(AuthorizedTopicHeaderV1::new(header, &owner())),
            section: None,
            authority: authority_with_policy(),
            participants: vec![participant(&member())],
            trust: Vec::new(),
            posts: BTreeMap::new(),
            actions: Vec::new(),
            approvals: Vec::new(),
            generation: TopicGenerationV1::new(0),
            posts_seal: None,
        };
        let p1 = make_post(&member(), "p0 reply", 2_000, 1);
        head.posts.insert(p1.id(), p1.clone());
        head.verify(&params).unwrap();

        let seal_val = head.build_posts_seal(&params, 5_000).unwrap();
        let seal = AuthorizedTopicPageSealV1::new(seal_val, &owner(), None);
        head.apply_delta_incremental(
            &params,
            &TopicDeltaV1 {
                posts_seal: Some(seal),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(head.is_posts_sealed());
        assert_eq!(head.generation.next_part, Some(1));
        head.verify(&params).unwrap();

        // New posts on part 0 are rejected once sealed.
        let p2 = make_post(&member(), "late", 65_000, 2);
        assert!(head
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicDeltaV1 {
                    posts: vec![p2],
                    ..Default::default()
                },
            )
            .is_err());

        // Topic-level actions (e.g. Pin) still work on part 0 after posts_seal!
        let pin = TopicActionV1 {
            kind: TopicActionKind::Pin,
            target: head.header.as_ref().unwrap().header.id(),
            payload: SealedBytes::public(Vec::new()),
            generation: 1,
            created_at: 6_000,
            signer: MemberId::from(&owner().verifying_key()),
            replaces_images: false,
        };
        let auth_pin = AuthorizedTopicActionV1 {
            signature: sign_topic_struct(&pin, &owner()),
            action: pin,
            signer_key: Some(owner().verifying_key()),
            authority: None,
        };
        head.apply_delta_incremental(
            &params,
            &TopicDeltaV1 {
                actions: vec![auth_pin],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(head.is_pinned());
        head.verify(&params).unwrap();

        // Approvals and actions on part 0 remain valid.
        let approval = TopicApprovalV1 {
            target: p1.id(),
            approved: true,
            generation: 1,
            scope: None,
            signed_by: MemberId::from(&owner().verifying_key()),
            created_at: 7_000,
        };
        let auth_approval = AuthorizedTopicApprovalV1 {
            signature: sign_topic_struct(&approval, &owner()),
            approval,
            signer_key: Some(owner().verifying_key()),
            authority: None,
        };
        head.apply_delta_incremental(
            &params,
            &TopicDeltaV1 {
                approvals: vec![auth_approval],
                ..Default::default()
            },
        )
        .unwrap();
        head.verify(&params).unwrap();
    }

    /// `cargo test -p fora-topic-core --release --lib scale_topic_pages_benchmark -- --ignored --nocapture`
    #[test]
    #[ignore = "scale benchmark; run in release"]
    fn scale_topic_pages_benchmark() {
        let params_p0 = page_params(0);
        let params_p1 = page_params(1);

        // Build a realistic 60-post monolithic TopicStateV1 (with 16 distinct
        // participants and a 4 KiB topic body).
        let member_keys: Vec<ForaSigningKey> = (10u8..26u8).map(key).collect();
        let participants: Vec<AuthorizedParticipantV1> =
            member_keys.iter().map(participant).collect();
        let header = TopicHeaderV1 {
            topic_id: [9u8; 32],
            author: owner().member_id(),
            author_key: owner().verifying_key(),
            section: None,
            section_chain: Vec::new(),
            title: SealedBytes::public(b"Benchmark long discussion".to_vec()),
            body: SealedBytes::public(vec![b'a'; 4096]),
            images: Vec::new(),
            auto_moderated: false,
            created_at: 1_000,
            nonce: [1u8; 16],
            initial_post_pow_bits: 0,
            post_pow_nonce: None,
        };
        let mut mono = TopicStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(AuthorizedTopicHeaderV1::new(header, &owner())),
            section: None,
            authority: authority_with_policy(),
            participants: participants.clone(),
            trust: Vec::new(),
            posts: BTreeMap::new(),
            actions: Vec::new(),
            approvals: Vec::new(),
            generation: TopicGenerationV1::new(0),
            posts_seal: None,
        };
        for i in 0..MAX_POSTS {
            let sk = &member_keys[i % member_keys.len()];
            let p = make_post(
                sk,
                &format!("Reply #{i} with realistic discussion content for benchmark."),
                10_000 + i as i64 * 61_000,
                (i % 256) as u8,
            );
            mono.posts.insert(p.id(), p);
        }
        mono.normalize();
        mono.verify(&params_p0).unwrap();
        let mono_bytes = encode(&mono).unwrap().len();
        let start = Instant::now();
        for _ in 0..5 {
            mono.verify(&params_p0).unwrap();
        }
        let mono_verify_ms = start.elapsed().as_secs_f64() * 1000.0 / 5.0;

        // Now build a DEFAULT_TOPIC_PAGE_SIZE-post compact append-only page.
        let mut open_page = base_page(1);
        open_page.participants = participants[0..12].to_vec();
        for i in 0..(DEFAULT_TOPIC_PAGE_SIZE - 1) {
            let sk = &member_keys[i % 12];
            let p = make_post(
                sk,
                &format!("Reply #{i} with realistic discussion content for benchmark."),
                10_000 + i as i64 * 61_000,
                (i % 256) as u8,
            );
            open_page.posts.insert(p.id(), p);
        }
        open_page.normalize();
        open_page.verify(&params_p1).unwrap();
        let p_last = make_post(
            &member_keys[0],
            "Final post on this append-only page.",
            10_000 + (DEFAULT_TOPIC_PAGE_SIZE - 1) as i64 * 61_000,
            (DEFAULT_TOPIC_PAGE_SIZE - 1) as u8,
        );
        let reply_delta = TopicPageDeltaV1 {
            posts: vec![p_last],
            ..Default::default()
        };
        let reply_delta_bytes = encode(&reply_delta).unwrap().len();
        let start = Instant::now();
        open_page
            .apply_delta_incremental(&params_p1, &reply_delta)
            .unwrap();
        let reply_inc_ms = start.elapsed().as_secs_f64() * 1000.0;

        let open_bytes = encode(&open_page).unwrap().len();
        let open_summary_bytes = encode(&open_page.summarize()).unwrap().len();
        let start = Instant::now();
        for _ in 0..5 {
            open_page.verify(&params_p1).unwrap();
        }
        let open_verify_ms = start.elapsed().as_secs_f64() * 1000.0 / 5.0;

        // Seal the 50-post page.
        let mut sealed_page = open_page.clone();
        let seal_val = sealed_page.build_seal(&params_p1, 5_000_000).unwrap();
        let seal = AuthorizedTopicPageSealV1::new(seal_val, &owner(), None);
        sealed_page
            .apply_delta_incremental(
                &params_p1,
                &TopicPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                },
            )
            .unwrap();
        let sealed_bytes = encode(&sealed_page).unwrap().len();
        let start = Instant::now();
        for _ in 0..20 {
            sealed_page.verify(&params_p1).unwrap();
        }
        let sealed_verify_ms = start.elapsed().as_secs_f64() * 1000.0 / 20.0;

        println!(
            "\n=== Topic Append-Only Pages Benchmark (200 posts = 4 pages x 50) ===\n\
             monolithic 200p (50 authors): {:>6.1} KiB   verify {:>7.2} ms\n\
             compact open 50p (12 authors): {:>5.1} KiB   verify {:>7.2} ms   (summary {:.1} KiB; 1-reply delta {:.2} KiB in {:.2} ms)\n\
             compact sealed 50p:           {:>6.1} KiB   verify {:>7.2} ms   (0 duplicated participants/authority)\n\
             4-page total (3 sealed + 1 open): {:.1} KiB vs monolithic {:.1} KiB\n\
             per-reply broadcast state:    {:>6.1} KiB vs monolithic {:.1} KiB ({:.1}x smaller)",
            mono_bytes as f64 / 1024.0,
            mono_verify_ms,
            open_bytes as f64 / 1024.0,
            open_verify_ms,
            open_summary_bytes as f64 / 1024.0,
            reply_delta_bytes as f64 / 1024.0,
            reply_inc_ms,
            sealed_bytes as f64 / 1024.0,
            sealed_verify_ms,
            (sealed_bytes * 3 + open_bytes) as f64 / 1024.0,
            mono_bytes as f64 / 1024.0,
            open_bytes as f64 / 1024.0,
            mono_bytes as f64 / 1024.0,
            mono_bytes as f64 / open_bytes as f64,
        );
    }

    #[test]
    fn post_seal_purge_erases_post_and_edit_bytes_while_keeping_seal_valid() {
        let params = page_params(1);
        let mut page = base_page(1);
        let secret_post = b"SECRET_PAGE_POST_BYTES_999";
        let secret_edit = b"SECRET_PAGE_EDIT_BYTES_999";

        let p1 = make_post(&member(), std::str::from_utf8(secret_post).unwrap(), 2_000, 1);
        let p1_id = p1.id();
        let edit_val = TopicActionV1 {
            kind: TopicActionKind::Edit,
            target: p1_id,
            payload: SealedBytes::public(secret_edit.to_vec()),
            generation: 1,
            created_at: 2_100,
            signer: MemberId::from(&member().verifying_key()),
            replaces_images: false,
        };
        let edit = AuthorizedTopicActionV1 {
            signature: sign_topic_struct(&edit_val, &member()),
            action: edit_val,
            signer_key: Some(member().verifying_key()),
            authority: None,
        };
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                posts: vec![p1],
                actions: vec![edit],
                ..Default::default()
            },
        )
        .unwrap();

        // Seal the page first.
        let seal_val = page.build_seal(&params, 5_000).unwrap();
        let seal = AuthorizedTopicPageSealV1::new(seal_val, &owner(), None);
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                seal: Some(seal),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(page.is_sealed());
        let unpurged_sealed = page.clone();
        let enc_post = encode(&secret_post.to_vec()).unwrap();
        let enc_edit = encode(&secret_edit.to_vec()).unwrap();
        let before_bytes = encode(&unpurged_sealed).unwrap();
        assert!(before_bytes.windows(enc_post.len()).any(|w| w == enc_post));
        assert!(before_bytes.windows(enc_edit.len()).any(|w| w == enc_edit));

        // Post-seal Purge physically erases both post content and pre-seal edit payload!
        let purge_val = TopicActionV1 {
            kind: TopicActionKind::Purge,
            target: p1_id,
            payload: SealedBytes::public(Vec::new()),
            generation: 1,
            created_at: 6_000,
            signer: MemberId::from(&owner().verifying_key()),
            replaces_images: false,
        };
        let purge = AuthorizedTopicActionV1 {
            signature: sign_topic_struct(&purge_val, &owner()),
            action: purge_val,
            signer_key: Some(owner().verifying_key()),
            authority: None,
        };
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                post_seal_actions: vec![purge],
                ..Default::default()
            },
        )
        .unwrap();
        page.verify(&params).unwrap();

        let encoded = encode(&page).unwrap();
        assert!(
            !encoded.windows(enc_post.len()).any(|w| w == enc_post),
            "post bytes must be physically erased"
        );
        assert!(
            !encoded.windows(enc_edit.len()).any(|w| w == enc_edit),
            "pre-seal edit bytes must be physically erased"
        );
        assert!(page.posts.get(&p1_id).unwrap().is_erased());

        // Bidirectional merge with unpurged sealed peer converges to erased state.
        let mut ab = unpurged_sealed.clone();
        ab.merge(&params, &page).unwrap();
        let mut ba = page.clone();
        ba.merge(&params, &unpurged_sealed).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab, page);
        ab.verify(&params).unwrap();
    }

    #[test]
    fn compact_page_rejects_backdated_posts_and_enforces_policy_pow_and_gk_min_usd() {
        let params = page_params(1);
        let mut page = base_page(1);
        // Header created_at = 1_000, policy updated_at = 100, effective_pow = 0.

        // 1. Backdating before page header.created_at MUST be rejected even with 0 PoW!
        let pre_header = make_post(&member(), "before page header", 500, 1);
        assert!(page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![pre_header],
                    ..Default::default()
                },
            )
            .is_err());

        // 2. Backdating reply before its parent post MUST be rejected even with 0 PoW!
        let p1 = make_post(&member(), "parent post", 3_000, 2);
        let p1_id = p1.id();
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                posts: vec![p1],
                ..Default::default()
            },
        )
        .unwrap();
        let backdated_reply = AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: MemberId::from(&member().verifying_key()),
                parent: Some(p1_id),
                content: SealedBytes::public(b"backdated reply".to_vec()),
                images: Vec::new(),
                created_at: 2_000, // < parent's 3_000!
                nonce: [3u8; 16],
                post_pow_nonce: None,
            },
            &member(),
        );
        assert!(page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![backdated_reply],
                    ..Default::default()
                },
            )
            .is_err());

        // 3. Policy updated at t = 1_500 on page created at t = 2_000 cannot be bypassed
        //    by backdating post.created_at < 1_500.
        let mut pow_page = base_page(1);
        let mut h = pow_page.header.as_ref().unwrap().header.clone();
        h.created_at = 2_000;
        pow_page.header = Some(AuthorizedTopicPageHeaderV1::new(h, &owner()));
        let policy = TopicPolicyV1 {
            updated_at: 1_500,
            min_post_pow_bits: 8,
            ghostkey_bypasses_post_pow: true,
            ghostkey_bypass_min_usd: 10,
            ..Default::default()
        };
        pow_page.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));
        pow_page.authority.source_configuration = None;
        // Policy carries ghostkey_bypass_min_usd even when source_configuration is None!
        assert_eq!(pow_page.authority.effective_ghostkey_bypass_min_usd(), 10);

        // Backdated post (t=1_200 < header 2_000 and < policy 1_500) without PoW rejected!
        let backdated_no_pow = make_post(&member(), "bypass attempt", 1_200, 4);
        assert!(pow_page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![backdated_no_pow],
                    ..Default::default()
                },
            )
            .is_err());
        // Post at t=2_500 without PoW rejected!
        let normal_no_pow = make_post(&member(), "no pow", 2_500, 5);
        assert!(pow_page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![normal_no_pow],
                    ..Default::default()
                },
            )
            .is_err());
        // Post at t=2_500 WITH valid 8-bit PoW accepted!
        let nonce = [6u8; 16];
        let pow_nonce = fora_core::board_state::identity_proof::grind_post_pow_sync(
            &params.board_owner,
            &params.topic_id,
            &MemberId::from(&member().verifying_key()),
            2_500,
            &nonce,
            8,
        );
        let valid_pow = AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: MemberId::from(&member().verifying_key()),
                parent: None,
                content: SealedBytes::public(b"with pow".to_vec()),
                images: Vec::new(),
                created_at: 2_500,
                nonce,
                post_pow_nonce: Some(pow_nonce),
            },
            &member(),
        );
        pow_page
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![valid_pow],
                    ..Default::default()
                },
            )
            .unwrap();
        pow_page.verify(&params).unwrap();
    }

    #[test]
    fn concurrent_page_seals_converge_via_delta_sync_to_match_merge() {
        let params = page_params(1);
        let base = base_page(1);
        let p1 = make_post(&member(), "shared post", 2_000, 1);
        let pa = make_post(&member(), "branch A post", 65_000, 2);
        let pb = make_post(&member_b(), "branch B post", 65_000, 3);

        // Peer A has {p1, pa} and seals at sealed_at = 80_000 (loses tie-break on sealed_at).
        let mut peer_a = base.clone();
        peer_a
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![p1.clone(), pa],
                    ..Default::default()
                },
            )
            .unwrap();
        let seal_a = AuthorizedTopicPageSealV1::new(
            peer_a.build_seal(&params, 80_000).unwrap(),
            &owner(),
            None,
        );
        peer_a
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    seal: Some(seal_a),
                    ..Default::default()
                },
            )
            .unwrap();

        // Peer B has {p1, pb} and seals at sealed_at = 70_000 (wins tie-break on earlier sealed_at!).
        let mut peer_b = base;
        peer_b
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    participants: vec![participant(&member_b())],
                    posts: vec![p1, pb],
                    ..Default::default()
                },
            )
            .unwrap();
        let seal_b = AuthorizedTopicPageSealV1::new(
            peer_b.build_seal(&params, 70_000).unwrap(),
            &owner(),
            None,
        );
        peer_b
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    seal: Some(seal_b),
                    ..Default::default()
                },
            )
            .unwrap();

        // Reference full merge result.
        let mut merged_ab = peer_a.clone();
        merged_ab.merge(&params, &peer_b).unwrap();
        let mut merged_ba = peer_b.clone();
        merged_ba.merge(&params, &peer_a).unwrap();
        assert_eq!(merged_ab, merged_ba);

        // Bidirectional delta sync MUST succeed and match full merge!
        let delta_b_to_a = peer_b.delta(&peer_a.summarize()).expect("b->a delta");
        let delta_a_to_b = peer_a.delta(&peer_b.summarize()).expect("a->b delta");

        let mut synced_a = peer_a.clone();
        synced_a
            .apply_delta_incremental(&params, &delta_b_to_a)
            .unwrap();
        synced_a.verify(&params).unwrap();

        let mut synced_b = peer_b.clone();
        synced_b
            .apply_delta_incremental(&params, &delta_a_to_b)
            .unwrap();
        synced_b.verify(&params).unwrap();

        assert_eq!(synced_a, merged_ab);
        assert_eq!(synced_b, merged_ab);
        assert!(synced_a.delta(&synced_b.summarize()).is_none());
        assert!(synced_b.delta(&synced_a.summarize()).is_none());
    }

    #[test]
    fn concurrent_part_zero_posts_seals_converge_via_delta_sync_to_match_merge() {
        let params = page_params(0);
        let header = TopicHeaderV1 {
            topic_id: [9u8; 32],
            author: MemberId::from(&owner().verifying_key()),
            author_key: owner().verifying_key(),
            section: None,
            section_chain: Vec::new(),
            title: SealedBytes::public(b"Concurrent Seal Topic".to_vec()),
            body: SealedBytes::public(b"Body".to_vec()),
            images: Vec::new(),
            auto_moderated: false,
            created_at: 1_000,
            nonce: [1u8; 16],
            initial_post_pow_bits: 0,
            post_pow_nonce: None,
        };
        let base = TopicStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(AuthorizedTopicHeaderV1::new(header, &owner())),
            section: None,
            authority: authority_with_policy(),
            participants: vec![participant(&member()), participant(&member_b())],
            trust: Vec::new(),
            posts: BTreeMap::new(),
            actions: Vec::new(),
            approvals: Vec::new(),
            generation: TopicGenerationV1::new(0),
            posts_seal: None,
        };
        let p1 = make_post(&member(), "shared", 2_000, 1);
        let pa = make_post(&member(), "only A", 65_000, 2);
        let pb1 = make_post(&member_b(), "only B 1", 65_000, 3);
        let pb2 = make_post(&member_b(), "only B 2", 130_000, 4);

        // Peer A seals 2 posts {p1, pa}.
        let mut peer_a = base.clone();
        peer_a.posts.insert(p1.id(), p1.clone());
        peer_a.posts.insert(pa.id(), pa);
        peer_a.normalize();
        let seal_a = AuthorizedTopicPageSealV1::new(
            peer_a.build_posts_seal(&params, 70_000).unwrap(),
            &owner(),
            None,
        );
        peer_a
            .apply_delta_incremental(
                &params,
                &TopicDeltaV1 {
                    posts_seal: Some(seal_a),
                    ..Default::default()
                },
            )
            .unwrap();

        // Peer B seals 3 posts {p1, pb1, pb2} -> wins because higher post_count (3 > 2)!
        let mut peer_b = base;
        peer_b.posts.insert(p1.id(), p1);
        peer_b.posts.insert(pb1.id(), pb1);
        peer_b.posts.insert(pb2.id(), pb2);
        peer_b.normalize();
        let seal_b = AuthorizedTopicPageSealV1::new(
            peer_b.build_posts_seal(&params, 140_000).unwrap(),
            &owner(),
            None,
        );
        peer_b
            .apply_delta_incremental(
                &params,
                &TopicDeltaV1 {
                    posts_seal: Some(seal_b),
                    ..Default::default()
                },
            )
            .unwrap();

        let mut merged = peer_a.clone();
        merged.merge(&params, &peer_b).unwrap();

        let delta_b_to_a = peer_b.delta(&peer_a.summarize()).expect("b->a delta");
        let delta_a_to_b = peer_a.delta(&peer_b.summarize()).expect("a->b delta");

        let mut synced_a = peer_a.clone();
        synced_a
            .apply_delta_incremental(&params, &delta_b_to_a)
            .unwrap();
        synced_a.verify(&params).unwrap();

        let mut synced_b = peer_b.clone();
        synced_b
            .apply_delta_incremental(&params, &delta_a_to_b)
            .unwrap();
        synced_b.verify(&params).unwrap();

        assert_eq!(synced_a, merged);
        assert_eq!(synced_b, merged);
        assert!(synced_a.delta(&synced_b.summarize()).is_none());
        assert!(synced_b.delta(&synced_a.summarize()).is_none());
    }

    #[test]
    fn purged_unsealed_page_post_is_canonical_and_merge_is_commutative() {
        // #16 High (pages): forged erased metadata is rejected and merges commute to canonical state.
        let params = page_params(1);
        let mut page = base_page(1);
        let p1 = make_post(&member(), "secret reply", 2_000, 1);
        let p1_id = p1.id();
        page.posts.insert(p1_id, p1);
        page.normalize();
        page.verify(&params).unwrap();

        let purge = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Purge,
                target: p1_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 3_000,
                signer: owner().member_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        );
        let mut canonical = page.clone();
        canonical
            .apply_delta(
                &params,
                &TopicPageDeltaV1 {
                    actions: vec![purge],
                    ..Default::default()
                },
            )
            .unwrap();
        canonical.verify(&params).unwrap();
        assert!(canonical.posts.get(&p1_id).unwrap().is_canonical_erased(p1_id));

        let mut forged = canonical.clone();
        let fp = forged.posts.get_mut(&p1_id).unwrap();
        fp.post.author = member().member_id();
        fp.post.created_at = 999_999;
        assert!(forged.verify(&params).is_err());

        let mut ab = canonical.clone();
        ab.merge(&params, &forged).unwrap();
        let mut ba = forged.clone();
        ba.merge(&params, &canonical).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab, canonical);
    }

    #[test]
    fn page_enforce_caps_protects_react_signers_from_truncation() {
        // #17 High (pages): React signer survives MAX_TOPIC_PAGE_PARTICIPANTS truncation.
        let mut page = base_page(1);
        let p1 = make_post(&owner(), "reply", 2_000, 1);
        let p1_id = p1.id();
        page.posts.insert(p1_id, p1);

        let mut reactor = participant(&member());
        reactor.record.joined_at = 999_999;
        page.participants = vec![reactor];
        page.actions.push(AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::React,
                target: p1_id,
                payload: SealedBytes::public(b"+1".to_vec()),
                generation: 1,
                created_at: 2_500,
                signer: member().member_id(),
                replaces_images: false,
            },
            &member(),
            None,
        ));

        let template = participant(&member_b());
        for i in 0..MAX_TOPIC_PAGE_PARTICIPANTS {
            let mut filler = template.clone();
            let mut id_bytes = [0u8; 32];
            id_bytes[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
            filler.record.member_id = MemberId::from_bytes(id_bytes);
            filler.record.joined_at = i as i64 + 1;
            page.participants.push(filler);
        }
        assert!(page.participants.len() > MAX_TOPIC_PAGE_PARTICIPANTS);
        page.enforce_caps();
        assert_eq!(page.participants.len(), MAX_TOPIC_PAGE_PARTICIPANTS);
        assert!(page
            .participants
            .iter()
            .any(|entry| entry.record.member_id == member().member_id()));
    }

    #[test]
    fn page_temporal_role_revocation_preserves_historical_posts_and_blocks_later_ones() {
        // #18 High (pages): revoking role after post timestamp keeps historical page valid.
        let params = page_params(1);
        let mut page = base_page(1);
        let role_id: RoleId = [7u8; 16];
        let mut hdr = page.header.as_ref().unwrap().header.clone();
        hdr.allowed_roles = vec![role_id];
        page.header = Some(AuthorizedTopicPageHeaderV1::new(hdr, &owner()));
        let policy = TopicPolicyV1 {
            updated_at: 100,
            min_post_pow_bits: 8,
            ..Default::default()
        };
        page.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));

        // Role had Delete power and was deleted at t=5_000; assignment revoked at t=5_000.
        page.authority.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "ModVIP".to_string(),
                generation: 2,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: true,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: true,
                signed_at: system_time_from_ms(5_000),
            },
            &owner(),
        ));
        page.authority
            .roles
            .assignments
            .push(AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id,
                    member_id: member().member_id(),
                    generation: 2,
                    revoked: true,
                    signed_at: system_time_from_ms(5_000),
                },
                &owner(),
            ));

        // Historical post at t=2_000 (before deletion/revocation at 5_000) passes both ACL and mod PoW exemption!
        let hist = make_post(&member(), "before revoke", 2_000, 1);
        page.posts.insert(hist.id(), hist);
        page.normalize();
        page.verify(&params).unwrap();

        // Post at t=6_000 (after revocation) is rejected!
        let late = make_post(&member(), "after revoke", 6_000, 2);
        assert!(page
            .clone()
            .apply_delta_incremental(
                &params,
                &TopicPageDeltaV1 {
                    posts: vec![late],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn unsealed_page_close_stays_valid_after_purge_reduces_size() {
        // #48 Medium (pages): unsealed close remains valid when a Purge action is present.
        let params = page_params(1);
        let mut page = base_page(1);
        let p1 = make_post(&member(), "reply before purge", 2_000, 1);
        let p1_id = p1.id();
        page.posts.insert(p1_id, p1);
        let proof = crate::AuthorizedTopicCloseV1::new(
            crate::TopicCloseV1 {
                topic_id: params.topic_id,
                part: 1,
                next_part: 2,
                signer: member().member_id(),
            },
            &member(),
        );
        page.generation = TopicGenerationV1 {
            part: 1,
            closed_at: Some(page.deterministic_closed_at()),
            next_part: Some(2),
            previous_hash: Some([0x22u8; 32]),
            close_proof: Some(proof),
        };
        assert!(page.verify(&params).is_err());

        page.actions.push(AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Purge,
                target: p1_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 3_000,
                signer: owner().member_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        ));
        page.normalize();
        page.verify(&params).unwrap();
    }

    #[test]
    fn sealed_page_bootstrap_preserves_distinct_purged_pre_seal_edits() {
        // #49 Medium: two distinct pre-seal edits with identical metadata (different payloads)
        // share the same action.id() once purged, and bootstrap via delta must preserve both!
        let params = page_params(1);
        let mut page = base_page(1);
        let p1 = make_post(&member(), "post body", 2_000, 1);
        let p1_id = p1.id();

        let e1_val = TopicActionV1 {
            kind: TopicActionKind::Edit,
            target: p1_id,
            payload: SealedBytes::public(b"edit variant A".to_vec()),
            generation: 1,
            created_at: 2_500,
            signer: member().member_id(),
            replaces_images: false,
        };
        let e2_val = TopicActionV1 {
            kind: TopicActionKind::Edit,
            target: p1_id,
            payload: SealedBytes::public(b"edit variant B".to_vec()),
            generation: 1,
            created_at: 2_500,
            signer: member().member_id(),
            replaces_images: false,
        };
        let e1 = AuthorizedTopicActionV1::new(e1_val, &member(), None)
            .with_signer_key(member().verifying_key());
        let e2 = AuthorizedTopicActionV1::new(e2_val, &member(), None)
            .with_signer_key(member().verifying_key());

        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                posts: vec![p1],
                actions: vec![e1, e2],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(page.actions.len(), 2);

        // Seal the page (action_count == 2).
        let seal = AuthorizedTopicPageSealV1::new(
            page.build_seal(&params, 4_000).unwrap(),
            &owner(),
            None,
        );
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                seal: Some(seal),
                ..Default::default()
            },
        )
        .unwrap();

        // Post-seal Purge erases both edit payloads -> both now have the same action.id(),
        // differing only in signature!
        let purge = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Purge,
                target: p1_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 5_000,
                signer: owner().member_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        )
        .with_signer_key(owner().verifying_key());
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                post_seal_actions: vec![purge],
                ..Default::default()
            },
        )
        .unwrap();
        page.verify(&params).unwrap();
        assert_eq!(page.actions.len(), 2);
        assert_eq!(page.actions[0].id(), page.actions[1].id());

        // Fresh peer bootstraps via delta without collapsing the two purged pre-seal edits!
        let bootstrap = page
            .delta(&TopicPageSummaryV1::default())
            .expect("bootstrap delta");
        let mut fresh = TopicPageStateV1::default();
        fresh.apply_delta_incremental(&params, &bootstrap).unwrap();
        fresh.verify(&params).unwrap();
        assert_eq!(fresh, page);
    }

    #[test]
    fn page_header_rejects_tiny_max_posts_unknown_roles_and_read_only_member() {
        // #50 Medium: prevent continuation griefing and page header restriction bypass.
        let params = page_params(1);

        // 1) max_posts < MIN_TOPIC_PAGE_SIZE rejected.
        let mut tiny = base_page(1);
        let mut h = tiny.header.as_ref().unwrap().header.clone();
        h.max_posts = 1;
        tiny.header = Some(AuthorizedTopicPageHeaderV1::new(h, &owner()));
        assert!(tiny.verify(&params).is_err());

        // 2) Nonexistent role in allowed_roles rejected.
        let mut bogus_role = base_page(1);
        let mut h = bogus_role.header.as_ref().unwrap().header.clone();
        h.allowed_roles = vec![[0xaa; 16]];
        bogus_role.header = Some(AuthorizedTopicPageHeaderV1::new(h, &owner()));
        assert!(bogus_role.verify(&params).is_err());

        // 3) Regular member cannot open a page on a read_only board.
        let mut ro = base_page(1);
        let part0_header = sample_part0_header();
        let mut h = ro.header.as_ref().unwrap().header.clone();
        h.header_hash = part0_header.hash();
        h.creator = member().member_id();
        ro.header = Some(AuthorizedTopicPageHeaderV1::new(h, &member()));
        ro.head_proof = Some(Box::new(TopicPageHeadProofV1 {
            topic_header: part0_header,
            topic_author_participant: None,
            section_snapshot: None,
            move_action: None,
            post_pow_action: None,
        }));
        let policy = TopicPolicyV1 {
            updated_at: 100,
            read_only: true,
            ..Default::default()
        };
        ro.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));
        assert!(ro.verify(&params).is_err());
    }

    #[test]
    fn verify_sealed_rejects_next_part_above_max_parts() {
        // #99 Low: verify_sealed must reject seal.next_part > MAX_PARTS.
        let params = page_params(MAX_PARTS);
        let mut page = base_page(MAX_PARTS);
        let seal_val = TopicPageSealV1 {
            topic_id: params.topic_id,
            part: MAX_PARTS,
            post_count: 0,
            action_count: 0,
            approval_count: 0,
            content_digest: page.content_digest().unwrap(),
            next_part: MAX_PARTS + 1,
            sealed_at: 5_000,
        };
        let seal = AuthorizedTopicPageSealV1::new(seal_val, &owner(), None);
        page.seal = Some(seal);
        page.compact_for_seal();
        assert!(page.verify(&params).is_err());
    }

    #[test]
    fn sealing_page_with_custom_required_sig_algs_and_non_participant_moderator_action_verifies() {
        // #12 High: sealing a TopicPageStateV1 on a board with custom required_sig_algs
        // (SLH-DSA) and a pre-seal Edit action by a non-participant moderator whose
        // key came from authority.member_proofs must remain verifiable after compaction.
        use fora_core::board_state::authority::{AuthorityTreeV1, AuthorizedAuthorityRootV1};
        use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
        use fora_core::crypto::{REQUIRED_GOVERNANCE, SIGNING_DOMAIN_BOARD};

        let algs = REQUIRED_GOVERNANCE;
        let params = page_params(1);
        let mod_sk = key(42);
        let mod_id = mod_sk.member_id();
        let role_id = [0x12u8; 16];

        let cfg = Configuration {
            owner_member_id: owner().member_id(),
            configuration_version: 2,
            updated_at: system_time_from_ms(10),
            required_sig_algs: algs.iter().map(|a| a.0).collect(),
            ..Default::default()
        };
        let auth_cfg = AuthorizedConfigurationV1::new_with_algs(cfg, &owner(), algs);

        // Build board members + role so mod_sk's key & edit power live in member_proofs
        // (NOT in page.participants!).
        let make_board_member = |sk: &ForaSigningKey| {
            let m = Member {
                owner_member_id: owner().member_id(),
                invited_by: owner().member_id(),
                member_vk: sk.verifying_key(),
                join_proof: None,
                open_join: None,
            };
            let sig = owner().sign_cbor_with_algs(SIGNING_DOMAIN_BOARD, &m, algs);
            AuthorizedMember::with_signature(m, sig)
        };
        let member_rec = make_board_member(&member());
        let mod_rec = make_board_member(&mod_sk);
        let mod_role_payload = Role {
            id: role_id,
            name: "Editor".to_string(),
            generation: 1,
            can_manage_access: false,
            can_distribute_keys: false,
            can_edit_posts: true,
            can_delete_posts: false,
            can_close_posts: false,
            can_pin_posts: false,
            can_move_posts: false,
            can_manage_trash: false,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted: false,
            signed_at: system_time_from_ms(10),
        };
        let mod_role = AuthorizedRole {
            signature: owner().sign_cbor_with_algs(SIGNING_DOMAIN_BOARD, &mod_role_payload, algs),
            role: mod_role_payload,
            signer: None,
            signer_key: None,
            authority: None,
        };
        let mod_assign_payload = RoleAssignment {
            role_id,
            member_id: mod_id,
            generation: 1,
            revoked: false,
            signed_at: system_time_from_ms(10),
        };
        let mod_assign = AuthorizedRoleAssignment {
            signature: owner().sign_cbor_with_algs(SIGNING_DOMAIN_BOARD, &mod_assign_payload, algs),
            assignment: mod_assign_payload,
            signer: None,
            signer_key: None,
            authority: None,
        };

        let mut board = ChatBoardStateV1::default();
        board.members.members.push(member_rec.clone());
        board.members.members.push(mod_rec);
        board.roles.roles.push(mod_role);
        board.roles.assignments.push(mod_assign);
        let tree = AuthorityTreeV1::from_board(&board);
        let mut root_payload = tree.root(10);
        root_payload.board = params.board_owner;
        let auth_root = AuthorizedAuthorityRootV1 {
            signature: owner().sign_cbor_with_algs(SIGNING_DOMAIN_BOARD, &root_payload, algs),
            root: root_payload,
            signer: owner().member_id(),
            signer_key: Some(owner().verifying_key()),
        };
        let mod_proofs = tree.proofs_for([&mod_id]);

        let page_header = AuthorizedTopicPageHeaderV1::new_with_algs(
            TopicPageHeaderV1 {
                topic_id: params.topic_id,
                part: 1,
                header_hash: [0x11u8; 32],
                previous_hash: [0x22u8; 32],
                topic_author: owner().member_id(),
                auto_moderated: false,
                initial_post_pow_bits: 0,
                section_chain: Vec::new(),
                allowed_roles: Vec::new(),
                images_allowed: true,
                max_posts: DEFAULT_TOPIC_PAGE_SIZE as u32,
                creator: owner().member_id(),
                created_at: 100,
            },
            &owner(),
            algs,
        );
        let participant = AuthorizedParticipantV1::new_with_algs(
            ParticipantRecordV1 {
                member_id: member().member_id(),
                member_vk: member().verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: member_rec,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 50,
            },
            &member(),
            algs,
        );
        let post = AuthorizedTopicPostV1::new_with_algs(
            TopicPostV1 {
                author: member().member_id(),
                parent: None,
                content: SealedBytes::public(b"original".to_vec()),
                images: Vec::new(),
                post_pow_nonce: None,
                created_at: 200,
                nonce: [1u8; 16],
            },
            &member(),
            algs,
        );
        let post_id = post.id();

        // Non-participant moderator edits the post with signer_key: None!
        let mut mod_edit = AuthorizedTopicActionV1::new_with_algs(
            TopicActionV1 {
                kind: TopicActionKind::Edit,
                target: post_id,
                payload: SealedBytes::public(
                    encode(&PostEditV1 {
                        content: SealedBytes::public(b"moderated".to_vec()),
                        images: None,
                    })
                    .unwrap(),
                ),
                generation: 1,
                created_at: 300,
                signer: mod_id,
                replaces_images: false,
            },
            &mod_sk,
            None,
            algs,
        );
        mod_edit.signer_key = None;

        let mut page = TopicPageStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(page_header),
            authority: TopicAuthorityV1 {
                source_configuration: Some(auth_cfg),
                root: Some(auth_root),
                member_proofs: mod_proofs,
                ..Default::default()
            },
            participants: vec![participant],
            posts: BTreeMap::from([(post_id, post)]),
            actions: vec![mod_edit],
            generation: TopicGenerationV1 {
                part: 1,
                closed_at: None,
                next_part: None,
                previous_hash: Some([0x22u8; 32]),
                close_proof: None,
            },
            ..Default::default()
        };
        page.normalize();
        page.verify(&params)
            .expect("unsealed SLH-DSA page with non-participant moderator edit must verify");

        // Owner seals the page with SLH-DSA.
        let seal = AuthorizedTopicPageSealV1::new_with_algs(
            page.build_seal(&params, 400).unwrap(),
            &owner(),
            None,
            algs,
        );
        page.apply_delta_incremental(
            &params,
            &TopicPageDeltaV1 {
                seal: Some(seal),
                ..Default::default()
            },
        )
        .expect("sealing SLH-DSA page with non-participant moderator edit must succeed");

        page.verify(&params)
            .expect("sealed SLH-DSA page must pass full verify()");
        assert!(page.authority.source_configuration.is_some());
        assert!(page.authority.member_proofs.is_empty());
        assert!(page.actions[0].signer_key.is_some());

        // Fresh peer delta bootstrap must also verify cleanly and match byte-for-byte.
        let bootstrap = page
            .delta(&TopicPageSummaryV1::default())
            .expect("bootstrap delta");
        let mut fresh = TopicPageStateV1::default();
        fresh.apply_delta_incremental(&params, &bootstrap).unwrap();
        fresh.verify(&params).unwrap();
        assert_eq!(fresh, page);
    }
}
