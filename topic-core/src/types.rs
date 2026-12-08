//! Data model types for `plaza-topic` contract state, deltas, and summaries.

use crate::merge::merge_authority;
use crate::pages::AuthorizedTopicPageSealV1;
use crate::{
    default_true, sign_topic_struct, sign_topic_struct_with_algs, value_hash,
    verify_topic_struct_with_algs, AuthorizedAuthorityRootV1, MemberStatusProofV1, SectionId,
    MAX_BODY_BYTES, MAX_PARTS, MAX_POST_BYTES, MAX_TITLE_BYTES, PROTOCOL_VERSION,
};
use fora_core::board_state::admin::AdminsV1;
use fora_core::board_state::ban::{BanRevocationsV1, BansV1};
use fora_core::board_state::configuration::{
    AuthorizedConfigurationV1, Configuration, EditHistoryPolicy, DEFAULT_MAX_ANIMATED_IMAGE_BYTES,
    DEFAULT_MAX_IMAGE_BYTES,
};
use fora_core::board_state::content::PollContentV1;
use fora_core::board_state::identity_proof::MAX_POST_POW_BITS;
use fora_core::board_state::images::ImageRef;
use fora_core::board_state::invites::{AuthorizedInviteToken, JoinProof};
use fora_core::board_state::member::{AuthorizedMember, MemberId};
use fora_core::board_state::member_moderation::SuspensionsV1;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::ownership::OwnershipV1;
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::rate_limit::{system_time_from_ms, system_time_ms};
use fora_core::board_state::roles::{AuthorityProof, ModerationPower, RoleId, RolesV1};
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::crypto::{
    payload_id_hash, sig_tie_hash, AlgId, ForaSigningKey, KeySetId, SignatureSet, VerifyingKeySet,
    REQUIRED_DEFAULT,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const ACTION_ID_DOMAIN: &[u8] = b"fora-topic-action-v2";

pub(crate) fn empty_signature_set() -> SignatureSet {
    SignatureSet::new(Vec::new()).expect("empty signature set")
}

/// Contract parameters. They never change, so the key is derivable by anyone.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicParamsV1 {
    pub protocol_version: u16,
    /// Founding owner of the board (32-byte `KeySetId`). Ownership transfers travel in the state.
    pub board_owner: KeySetId,
    pub topic_id: [u8; 32],
    /// Part of a long topic; 0 for the first contract.
    pub part: u32,
}

impl TopicParamsV1 {
    pub fn new(board_owner: KeySetId, topic_id: [u8; 32], part: u32) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            board_owner,
            topic_id,
            part,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported topic protocol version {}",
                self.protocol_version
            ));
        }
        if self.part > MAX_PARTS {
            return Err("topic part is out of range".to_string());
        }
        Ok(())
    }

    pub fn owner_id(&self) -> MemberId {
        self.board_owner.to_member_id()
    }

    pub fn board_parameters(&self) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: self.board_owner,
        }
    }
}

/// The topic itself: title, body and the section it belongs to.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicHeaderV1 {
    pub topic_id: [u8; 32],
    pub author: MemberId,
    pub author_key: VerifyingKeySet,
    pub section: Option<SectionId>,
    #[serde(default)]
    pub section_chain: Vec<SectionId>,
    pub title: SealedBytes,
    pub body: SealedBytes,
    #[serde(default)]
    pub images: Vec<ImageRef>,
    #[serde(default)]
    pub auto_moderated: bool,
    /// Optional initial reply PoW difficulty set by the OP on an auto-moderated
    /// topic (0..=MAX_POST_POW_BITS). Only valid when `auto_moderated == true`.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub initial_post_pow_bits: u8,
    /// Optional posting PoW nonce for creating this topic when the board sets
    /// `min_post_pow_bits > 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_pow_nonce: Option<u64>,
    pub created_at: i64,
    pub nonce: [u8; 16],
}

impl TopicHeaderV1 {
    pub fn verify(&self, params: &TopicParamsV1) -> Result<(), String> {
        if self.topic_id != params.topic_id {
            return Err("header topic id does not match the parameters".to_string());
        }
        if MemberId::from(&self.author_key) != self.author {
            return Err("header author key does not match the author".to_string());
        }
        if self.author_key.get(AlgId::ED25519).is_none()
            || self.author_key.get(AlgId::ML_DSA_65).is_none()
        {
            return Err(
                "header author key must include Ed25519 and ML-DSA-65 verifying keys".to_string(),
            );
        }
        if self.created_at < 0 || self.created_at == i64::MAX {
            return Err("topic header timestamp is out of range".to_string());
        }
        if self.title.declared_len() > MAX_TITLE_BYTES {
            return Err("topic title is too large".to_string());
        }
        if self.body.declared_len() > MAX_BODY_BYTES {
            return Err("topic body is too large".to_string());
        }
        if self.section.is_some() && !self.section_chain.contains(&self.section.unwrap()) {
            return Err("topic section is not in its chain".to_string());
        }
        if self.initial_post_pow_bits > MAX_POST_POW_BITS {
            return Err(format!(
                "topic initial_post_pow_bits {} exceeds maximum {}",
                self.initial_post_pow_bits, MAX_POST_POW_BITS
            ));
        }
        if self.initial_post_pow_bits > 0 && !self.auto_moderated {
            return Err(
                "initial_post_pow_bits is only allowed on auto-moderated topics".to_string(),
            );
        }
        for image in &self.images {
            image.validate(DEFAULT_MAX_IMAGE_BYTES, DEFAULT_MAX_ANIMATED_IMAGE_BYTES)?;
        }
        Ok(())
    }

    pub fn hash(&self) -> [u8; 32] {
        value_hash(self)
    }

    pub fn id(&self) -> MessageId {
        MessageId::from_bytes(self.topic_id)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicHeaderV1 {
    pub header: TopicHeaderV1,
    pub signature: SignatureSet,
    /// True when `title`/`body` (and superseded `images`) were physically erased
    /// under `EditHistoryPolicy::PurgedOnNetwork` because a verified `Edit`
    /// action supersedes the original content.
    #[serde(default, skip_serializing_if = "is_false")]
    pub edit_history_erased: bool,
    /// Monotonic floor: any `TopicActionKind::Edit` targeting this header with
    /// `generation < purged_edits_below_gen` was purged and must stay dropped.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub purged_edits_below_gen: u64,
}

impl AuthorizedTopicHeaderV1 {
    pub fn new(header: TopicHeaderV1, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_topic_struct(&header, signing_key),
            header,
            edit_history_erased: false,
            purged_edits_below_gen: 0,
        }
    }

    pub fn new_with_algs(
        header: TopicHeaderV1,
        signing_key: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_topic_struct_with_algs(&header, signing_key, algs),
            header,
            edit_history_erased: false,
            purged_edits_below_gen: 0,
        }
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
        verify_topic_struct_with_algs(
            &self.header,
            &self.signature,
            &self.header.author_key,
            required,
        )
        .map_err(|error| format!("invalid topic header signature: {error}"))
    }

    pub fn canonical_erased(
        topic_id: [u8; 32],
        owner_keys: &VerifyingKeySet,
        section: Option<&SectionSnapshotV1>,
    ) -> Self {
        Self {
            header: TopicHeaderV1 {
                topic_id,
                author: MemberId::from(owner_keys),
                author_key: owner_keys.clone(),
                section: section.map(|s| s.section),
                section_chain: section.map(|s| s.chain.clone()).unwrap_or_default(),
                title: SealedBytes::public(Vec::new()),
                body: SealedBytes::public(Vec::new()),
                images: Vec::new(),
                auto_moderated: false,
                initial_post_pow_bits: 0,
                post_pow_nonce: None,
                created_at: 0,
                nonce: [0u8; 16],
            },
            signature: empty_signature_set(),
            edit_history_erased: false,
            purged_edits_below_gen: 0,
        }
    }

    pub fn is_erased(&self) -> bool {
        self.header.title == SealedBytes::public(Vec::new())
            && self.header.body == SealedBytes::public(Vec::new())
            && self.header.images.is_empty()
            && !self.header.auto_moderated
            && self.header.initial_post_pow_bits == 0
            && self.header.post_pow_nonce.is_none()
            && self.header.created_at == 0
            && self.header.nonce == [0u8; 16]
            && self.signature == empty_signature_set()
            && !self.edit_history_erased
            && self.purged_edits_below_gen == 0
    }

    pub fn erase_content(&mut self) {
        self.header.title = SealedBytes::public(Vec::new());
        self.header.body = SealedBytes::public(Vec::new());
        self.header.images.clear();
        self.header.auto_moderated = false;
        self.header.initial_post_pow_bits = 0;
        self.header.post_pow_nonce = None;
        self.header.created_at = 0;
        self.header.nonce = [0u8; 16];
        self.signature = empty_signature_set();
        self.edit_history_erased = false;
        self.purged_edits_below_gen = 0;
    }

    pub fn erase_edit_history(&mut self, erase_images: bool, min_gen: u64) {
        self.header.title = SealedBytes::public(Vec::new());
        self.header.body = SealedBytes::public(Vec::new());
        if erase_images {
            self.header.images.clear();
        }
        self.edit_history_erased = true;
        self.purged_edits_below_gen = self.purged_edits_below_gen.max(min_gen);
    }

    pub fn hash(&self) -> [u8; 32] {
        self.header.hash()
    }
}

/// The section metadata a topic needs to enforce its access rules without
/// reading the board contract.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SectionSnapshotV1 {
    pub section: SectionId,
    pub parent: Option<SectionId>,
    pub chain: Vec<SectionId>,
    /// Empty means every board member may read and post here.
    #[serde(default)]
    pub allowed_roles: Vec<RoleId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_name: Option<SealedBytes>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default = "default_true")]
    pub images_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_moderated_topics: Option<bool>,
    pub generation: u64,
    pub signed_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedSectionSnapshotV1 {
    pub snapshot: SectionSnapshotV1,
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedSectionSnapshotV1 {
    pub fn new(
        snapshot: SectionSnapshotV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        Self::new_with_algs(snapshot, signing_key, authority, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        snapshot: SectionSnapshotV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
        algs: &[AlgId],
    ) -> Self {
        let signer = signing_key.member_id();
        Self {
            signature: sign_topic_struct_with_algs(&snapshot, signing_key, algs),
            snapshot,
            signer: Some(signer),
            signer_key: Some(signing_key.verifying_key()),
            authority: authority.map(Box::new),
        }
    }

    /// Omit `signer_key` when the signer can be resolved from `board_owner_keys`,
    /// `ownership`, or `participants` to avoid duplicating the key set.
    pub fn without_signer_key(mut self) -> Self {
        self.signer_key = None;
        self
    }

    pub fn hash(&self) -> [u8; 32] {
        value_hash(&self.snapshot)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicPolicyV1 {
    pub read_only: bool,
    pub approval_required: bool,
    pub rate_window_ms: u64,
    pub max_posts_per_window: u32,
    pub images_allowed: bool,
    pub auto_moderated_topics: bool,
    pub reactions_enabled: bool,
    pub max_post_size: usize,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub min_post_pow_bits: u8,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ghostkey_bypasses_post_pow: bool,
    /// Minimum GhostKey USD donation amount required to bypass posting PoW
    /// (0 defaults to $1, matching `Configuration::ghostkey_bypass_min_usd: None`).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub ghostkey_bypass_min_usd: u32,
    pub generation: u64,
    pub updated_at: i64,
    /// Optional board binding (`TopicParamsV1.board_owner`). When set, the
    /// contract rejects replaying this policy onto another board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_owner: Option<KeySetId>,
    /// Optional topic binding (`MessageId::from_bytes(TopicParamsV1.topic_id)`).
    /// When set, the contract rejects replaying this policy onto another topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_id: Option<MessageId>,
    /// Controls edit history visibility and on-network purging.
    #[serde(default, skip_serializing_if = "EditHistoryPolicy::is_default")]
    pub edit_history_policy: EditHistoryPolicy,
}

impl Default for TopicPolicyV1 {
    fn default() -> Self {
        Self {
            read_only: false,
            approval_required: false,
            rate_window_ms: 60_000,
            max_posts_per_window: 120,
            images_allowed: true,
            auto_moderated_topics: true,
            reactions_enabled: true,
            max_post_size: MAX_POST_BYTES,
            min_post_pow_bits: 0,
            ghostkey_bypasses_post_pow: false,
            ghostkey_bypass_min_usd: 0,
            generation: 1,
            updated_at: 0,
            board_owner: None,
            topic_id: None,
            edit_history_policy: EditHistoryPolicy::Visible,
        }
    }
}

impl TopicPolicyV1 {
    pub fn verify(&self) -> Result<(), String> {
        if self.generation == 0 {
            return Err("policy generation must be positive".to_string());
        }
        if self.max_post_size == 0 || self.max_post_size > MAX_POST_BYTES {
            return Err("policy post size is out of range".to_string());
        }
        if self.min_post_pow_bits > MAX_POST_POW_BITS {
            return Err(format!(
                "policy min_post_pow_bits {} exceeds maximum {}",
                self.min_post_pow_bits, MAX_POST_POW_BITS
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedTopicPolicyV1 {
    pub policy: TopicPolicyV1,
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    pub signature: SignatureSet,
}

impl AuthorizedTopicPolicyV1 {
    pub fn new(policy: TopicPolicyV1, owner_sk: &ForaSigningKey) -> Self {
        Self::new_with_algs(policy, owner_sk, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        policy: TopicPolicyV1,
        owner_sk: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_topic_struct_with_algs(&policy, owner_sk, algs),
            policy,
            signer: None,
            signer_key: None,
        }
    }

    pub fn verify(&self, owner_key: &VerifyingKeySet, owner_id: MemberId) -> Result<(), String> {
        self.verify_with_algs(owner_key, owner_id, REQUIRED_DEFAULT)
    }

    pub fn verify_with_algs(
        &self,
        owner_key: &VerifyingKeySet,
        owner_id: MemberId,
        required: &[AlgId],
    ) -> Result<(), String> {
        self.policy.verify()?;
        if let Some(signer) = self.signer {
            if signer != owner_id {
                return Err("only the board owner can change the topic policy".to_string());
            }
        }
        if let Some(key) = &self.signer_key {
            if key != owner_key {
                return Err("topic policy signer key does not match the board owner".to_string());
            }
        }
        verify_topic_struct_with_algs(&self.policy, &self.signature, owner_key, required)
            .map_err(|error| format!("invalid topic policy signature: {error}"))
    }
}

/// Authority records mirrored from the board. Only the entries a topic needs
/// are kept: all admins and role definitions, assignments and bans for the
/// participants and moderators.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct TopicAuthorityV1 {
    pub ownership: OwnershipV1,
    pub admins: AdminsV1,
    pub roles: RolesV1,
    pub bans: BansV1,
    pub ban_revocations: BanRevocationsV1,
    pub suspensions: SuspensionsV1,
    /// A policy signed by the owner for this topic. Owners use this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<AuthorizedTopicPolicyV1>,
    /// A board configuration signed by the owner, used by members who cannot
    /// sign a topic policy themselves. The topic derives its policy from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_configuration: Option<AuthorizedConfigurationV1>,
    /// Preserved owner-signed `PurgedOnNetwork` configuration witness kept only
    /// if the owner later switches away from `PurgedOnNetwork`, so already-erased
    /// records remain cryptographically verifiable without bricking the topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_purge_witness: Option<AuthorizedConfigurationV1>,
    /// Compact commitment to the board authority, signed by the owner. When
    /// present, the topic keeps only the proofs of the members it references.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<AuthorizedAuthorityRootV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_proofs: Vec<MemberStatusProofV1>,
}

impl TopicAuthorityV1 {
    pub fn effective_policy(&self) -> TopicPolicyV1 {
        match (&self.source_configuration, &self.policy) {
            (Some(source), Some(policy)) => {
                let from_config = policy_from_configuration(&source.configuration);
                let config_rank = (
                    self.ownership.epoch_at(source.configuration.updated_at),
                    from_config.updated_at,
                    from_config.generation,
                );
                let policy_rank = (
                    self.ownership
                        .epoch_at(system_time_from_ms(policy.policy.updated_at)),
                    policy.policy.updated_at,
                    policy.policy.generation,
                );
                if policy_rank >= config_rank {
                    policy.policy.clone()
                } else {
                    from_config
                }
            }
            (Some(source), None) => policy_from_configuration(&source.configuration),
            (None, Some(policy)) => policy.policy.clone(),
            (None, None) => TopicPolicyV1::default(),
        }
    }

    pub fn policy(&self) -> TopicPolicyV1 {
        self.effective_policy()
    }

    /// Required signature algorithms for ordinary operations on this topic,
    /// derived from `source_configuration` (or `REQUIRED_DEFAULT` if absent).
    pub fn required_sig_algs(&self) -> Result<Vec<AlgId>, String> {
        match &self.source_configuration {
            Some(cfg) => cfg.configuration.required_sig_algs(),
            None => Ok(REQUIRED_DEFAULT.to_vec()),
        }
    }

    /// Effective minimum GhostKey USD threshold for posting PoW bypass (>= $1),
    /// respecting owner-signed `TopicPolicyV1::ghostkey_bypass_min_usd` even
    /// when `source_configuration` is `None`.
    pub fn effective_ghostkey_bypass_min_usd(&self) -> u32 {
        let policy_min = self.effective_policy().ghostkey_bypass_min_usd;
        if policy_min > 0 {
            return policy_min;
        }
        self.source_configuration
            .as_ref()
            .and_then(|c| c.configuration.ghostkey_bypass_min_usd)
            .unwrap_or(1)
            .max(1)
    }

    /// Merge another authority snapshot without mutating either side. The
    /// client uses this to decide whether a propagated snapshot would change
    /// the topic before it sends an update.
    pub fn merged_with(&self, other: &TopicAuthorityV1) -> TopicAuthorityV1 {
        merge_authority(self, other)
    }

    /// Returns true when either the active policy or a preserved owner-signed
    /// witness authorizes edit-history erasure on this topic.
    pub fn has_edit_purge_authority(&self) -> bool {
        self.effective_policy().edit_history_policy == EditHistoryPolicy::PurgedOnNetwork
            || self.edit_purge_witness.as_ref().is_some_and(|cfg| {
                cfg.configuration.edit_history_policy == EditHistoryPolicy::PurgedOnNetwork
            })
    }

    /// Returns true when no authority records, policies, configs, or proofs are present.
    pub fn is_empty(&self) -> bool {
        self.ownership.transfers.is_empty()
            && self.ownership.deactivations.is_empty()
            && self.ownership.succession_votes.is_empty()
            && self.admins.admins.is_empty()
            && self.admins.revoked.is_empty()
            && self.roles.roles.is_empty()
            && self.roles.assignments.is_empty()
            && self.bans.0.is_empty()
            && self.ban_revocations.revocations.is_empty()
            && self.suspensions.suspensions.is_empty()
            && self.policy.is_none()
            && self.source_configuration.is_none()
            && self.edit_purge_witness.is_none()
            && self.root.is_none()
            && self.member_proofs.is_empty()
    }
}

pub(crate) fn policy_from_configuration(configuration: &Configuration) -> TopicPolicyV1 {
    TopicPolicyV1 {
        read_only: configuration.read_only,
        approval_required: configuration.approval_required,
        rate_window_ms: configuration.rate_window_ms,
        max_posts_per_window: configuration.max_posts_per_window,
        images_allowed: true,
        auto_moderated_topics: configuration.auto_moderated_topics,
        reactions_enabled: configuration.reactions_enabled,
        max_post_size: configuration.max_message_size,
        min_post_pow_bits: configuration.min_post_pow_bits,
        ghostkey_bypasses_post_pow: configuration.ghostkey_bypasses_post_pow,
        ghostkey_bypass_min_usd: configuration.ghostkey_bypass_min_usd.unwrap_or(0),
        generation: configuration.configuration_version as u64,
        updated_at: system_time_ms(configuration.updated_at),
        board_owner: None,
        topic_id: None,
        edit_history_policy: configuration.edit_history_policy,
    }
}

/// A participant proves board membership with an invite chain, token join, or
/// open public join.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ParticipantCertificateV1 {
    pub member: AuthorizedMember,
    /// Ancestors of `member`, excluding the owner.
    #[serde(default)]
    pub chain: Vec<AuthorizedMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<AuthorizedInviteToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_proof: Option<JoinProof>,
    /// Owner-signed board configuration snapshot needed to verify an open-join
    /// participant independently when `TopicAuthorityV1.source_configuration`
    /// is absent or predates open-join enablement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_config: Option<AuthorizedConfigurationV1>,
    /// Optional BLAKE3 Merkle inclusion proof proving an open-join participant
    /// is grandfathered under `Configuration::open_join_grandfathered_roots`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grandfathered_proof: Option<fora_core::board_state::identity_proof::OpenJoinMerkleProofV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ParticipantRecordV1 {
    pub member_id: MemberId,
    pub member_vk: VerifyingKeySet,
    pub certificate: ParticipantCertificateV1,
    pub joined_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedParticipantV1 {
    pub record: ParticipantRecordV1,
    pub signature: SignatureSet,
}

impl AuthorizedParticipantV1 {
    pub fn new(record: ParticipantRecordV1, member_sk: &ForaSigningKey) -> Self {
        Self::new_with_algs(record, member_sk, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        record: ParticipantRecordV1,
        member_sk: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_topic_struct_with_algs(&record, member_sk, algs),
            record,
        }
    }

    /// Summary change-detection digest (keyed by `record.member_id`, not a primary ID).
    pub fn hash(&self) -> [u8; 32] {
        value_hash(&(&self.record, sig_tie_hash(&self.signature)))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TrustV1 {
    pub member_id: MemberId,
    pub trusted: bool,
    pub generation: u64,
    pub signed_by: MemberId,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedTrustV1 {
    pub trust: TrustV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedTrustV1 {
    pub fn new(
        trust: TrustV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        Self {
            signature: sign_topic_struct(&trust, signing_key),
            trust,
            signer_key: authority.as_ref().map(|_| signing_key.verifying_key()),
            authority: authority.map(Box::new),
        }
    }

    pub fn with_signer_key(mut self, key: VerifyingKeySet) -> Self {
        self.signer_key = Some(key);
        self
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicEditV1 {
    pub title: SealedBytes,
    pub body: SealedBytes,
    /// `None` preserves existing images (backward-compatible with older edits);
    /// `Some(images)` replaces the topic's attached image list (may be empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<Vec<ImageRef>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct PostEditV1 {
    pub content: SealedBytes,
    /// `None` preserves existing images (backward-compatible with older edits);
    /// `Some(images)` replaces the post's attached image list (may be empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<Vec<ImageRef>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum TopicPostContentV1 {
    Text(String),
    Poll(PollContentV1),
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicPostV1 {
    pub author: MemberId,
    /// `None` replies to the topic itself; otherwise the target post id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<MessageId>,
    pub content: SealedBytes,
    #[serde(default)]
    pub images: Vec<ImageRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_pow_nonce: Option<u64>,
    pub created_at: i64,
    pub nonce: [u8; 16],
}

impl TopicPostV1 {
    pub fn id(&self) -> MessageId {
        MessageId::from_bytes(value_hash(self))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicPostV1 {
    pub post: TopicPostV1,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purged_id: Option<MessageId>,
    /// Original `MessageId` preserved when `post.content` (and superseded
    /// `post.images`) was erased under `EditHistoryPolicy::PurgedOnNetwork`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_erased_id: Option<MessageId>,
    /// Monotonic floor: any `TopicActionKind::Edit` targeting this post with
    /// `generation < purged_edits_below_gen` was purged and must stay dropped.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub purged_edits_below_gen: u64,
}

impl AuthorizedTopicPostV1 {
    pub fn new(post: TopicPostV1, signing_key: &ForaSigningKey) -> Self {
        Self::new_with_algs(post, signing_key, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        post: TopicPostV1,
        signing_key: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_topic_struct_with_algs(&post, signing_key, algs),
            post,
            purged_id: None,
            edit_erased_id: None,
            purged_edits_below_gen: 0,
        }
    }

    pub fn id(&self) -> MessageId {
        self.purged_id
            .or(self.edit_erased_id)
            .unwrap_or_else(|| self.post.id())
    }

    pub fn canonical_erased(original_id: MessageId) -> Self {
        Self {
            post: TopicPostV1 {
                author: MemberId::from_bytes([0u8; 32]),
                parent: None,
                content: SealedBytes::public(Vec::new()),
                images: Vec::new(),
                post_pow_nonce: None,
                created_at: 0,
                nonce: [0u8; 16],
            },
            signature: empty_signature_set(),
            purged_id: Some(original_id),
            edit_erased_id: None,
            purged_edits_below_gen: 0,
        }
    }

    pub fn is_canonical_erased(&self, original_id: MessageId) -> bool {
        *self == Self::canonical_erased(original_id)
    }

    pub fn is_erased(&self) -> bool {
        self.purged_id.is_some()
            && self.post.content == SealedBytes::public(Vec::new())
            && self.post.images.is_empty()
            && self.post.post_pow_nonce.is_none()
    }

    pub fn is_edit_history_erased(&self) -> bool {
        self.edit_erased_id.is_some()
    }

    pub fn erase_content(&mut self, original_id: MessageId) {
        self.purged_id = Some(original_id);
        self.edit_erased_id = None;
        self.purged_edits_below_gen = 0;
        self.post.content = SealedBytes::public(Vec::new());
        self.post.images.clear();
        self.post.post_pow_nonce = None;
    }

    pub fn erase_edit_history(&mut self, original_id: MessageId, erase_images: bool, min_gen: u64) {
        self.edit_erased_id = Some(original_id);
        self.post.content = SealedBytes::public(Vec::new());
        if erase_images {
            self.post.images.clear();
        }
        self.purged_edits_below_gen = self.purged_edits_below_gen.max(min_gen);
    }

    pub fn hash(&self) -> [u8; 32] {
        value_hash(&self.post)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum TopicActionKind {
    Edit,
    Delete,
    Hide,
    Restore,
    Purge,
    Pin,
    Unpin,
    Close,
    Open,
    Announce,
    Unannounce,
    Move,
    Merge,
    Split,
    Approve,
    Reject,
    EditPoll,
    React,
    Unreact,
    Vote,
    /// Update the dynamic reply PoW difficulty on an auto-moderated topic.
    SetPostPow,
}

/// Payload for `TopicActionKind::SetPostPow` (CBOR-encoded inside
/// `SealedBytes::Public`).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct TopicPowUpdateV1 {
    pub pow_bits: u8,
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl TopicActionKind {
    pub(crate) fn power(self) -> Option<ModerationPower> {
        match self {
            TopicActionKind::Edit => Some(ModerationPower::Edit),
            TopicActionKind::Delete
            | TopicActionKind::Hide
            | TopicActionKind::Restore
            | TopicActionKind::Approve
            | TopicActionKind::Reject => Some(ModerationPower::Delete),
            TopicActionKind::Pin
            | TopicActionKind::Unpin
            | TopicActionKind::Announce
            | TopicActionKind::Unannounce => Some(ModerationPower::Pin),
            TopicActionKind::Close | TopicActionKind::Open => {
                Some(ModerationPower::Close)
            }
            TopicActionKind::Move
            | TopicActionKind::Merge
            | TopicActionKind::Split => Some(ModerationPower::Move),
            TopicActionKind::Purge => None,
            TopicActionKind::EditPoll => Some(ModerationPower::Edit),
            TopicActionKind::SetPostPow => Some(ModerationPower::Close),
            TopicActionKind::React | TopicActionKind::Unreact | TopicActionKind::Vote => {
                None
            }
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicActionV1 {
    pub kind: TopicActionKind,
    pub target: MessageId,
    pub payload: SealedBytes,
    pub generation: u64,
    pub created_at: i64,
    pub signer: MemberId,
    /// True on `TopicActionKind::Edit` when the (possibly encrypted) edit payload
    /// carries an explicit replacement `images: Some(...)` list. Allows the contract
    /// to safely purge original `header.images`/`post.images` under
    /// `EditHistoryPolicy::PurgedOnNetwork` even on private boards.
    #[serde(default, skip_serializing_if = "is_false")]
    pub replaces_images: bool,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedTopicActionV1 {
    pub action: TopicActionV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedTopicActionV1 {
    pub fn new(
        action: TopicActionV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        Self::new_with_algs(action, signing_key, authority, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        action: TopicActionV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_topic_struct_with_algs(&action, signing_key, algs),
            action,
            signer_key: authority.as_ref().map(|_| signing_key.verifying_key()),
            authority: authority.map(Box::new),
        }
    }

    /// Attach `signer_key` explicitly (needed for post-seal author edits on
    /// sealed pages where `participants` was stripped, or for detached admin/mod
    /// actions not in `participants`).
    pub fn with_signer_key(mut self, key: VerifyingKeySet) -> Self {
        self.signer_key = Some(key);
        self
    }

    /// Canonical payload-only action identifier (independent of randomized
    /// PQ signature bytes and optional attached keys/proofs).
    pub fn id(&self) -> [u8; 32] {
        payload_id_hash(ACTION_ID_DOMAIN, &self.action)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicApprovalV1 {
    pub target: MessageId,
    pub approved: bool,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<SectionId>,
    pub signed_by: MemberId,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedTopicApprovalV1 {
    pub approval: TopicApprovalV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
    pub signature: SignatureSet,
}

impl AuthorizedTopicApprovalV1 {
    pub fn new(
        approval: TopicApprovalV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        Self {
            signature: sign_topic_struct(&approval, signing_key),
            approval,
            signer_key: authority.as_ref().map(|_| signing_key.verifying_key()),
            authority: authority.map(Box::new),
        }
    }

    pub fn with_signer_key(mut self, key: VerifyingKeySet) -> Self {
        self.signer_key = Some(key);
        self
    }
}

/// Signed authorization to close a topic part at capacity without a seal.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicCloseV1 {
    pub topic_id: [u8; 32],
    pub part: u32,
    pub next_part: u32,
    pub signer: MemberId,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedTopicCloseV1 {
    pub close: TopicCloseV1,
    pub signer_key: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl AuthorizedTopicCloseV1 {
    pub fn new(close: TopicCloseV1, signing_key: &ForaSigningKey) -> Self {
        Self::new_with_algs(close, signing_key, REQUIRED_DEFAULT)
    }

    pub fn new_with_algs(
        close: TopicCloseV1,
        signing_key: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_topic_struct_with_algs(&close, signing_key, algs),
            signer_key: signing_key.verifying_key(),
            close,
        }
    }

    pub fn verify_signature(&self) -> Result<(), String> {
        self.verify_signature_with_algs(REQUIRED_DEFAULT)
    }

    pub fn verify_signature_with_algs(&self, required: &[AlgId]) -> Result<(), String> {
        if MemberId::from(&self.signer_key) != self.close.signer {
            return Err("topic close signer key does not match signer".to_string());
        }
        verify_topic_struct_with_algs(&self.close, &self.signature, &self.signer_key, required)
            .map_err(|error| format!("invalid topic close signature: {error}"))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicGenerationV1 {
    pub part: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_part: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_hash: Option<[u8; 32]>,
    /// Member/owner signature authorizing an unsealed close at capacity.
    /// Omitted when open or when `posts_seal`/`seal` authorizes the close.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_proof: Option<AuthorizedTopicCloseV1>,
}

impl TopicGenerationV1 {
    pub fn new(part: u32) -> Self {
        Self {
            part,
            closed_at: None,
            next_part: None,
            previous_hash: None,
            close_proof: None,
        }
    }

    pub fn has_close_or_link(&self) -> bool {
        self.closed_at.is_some()
            || self.next_part.is_some()
            || self.previous_hash.is_some()
            || self.close_proof.is_some()
    }
}

impl Default for TopicGenerationV1 {
    fn default() -> Self {
        Self::new(0)
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TopicStateV1 {
    pub version: u16,
    /// Founding board owner's full hybrid [`VerifyingKeySet`], bound to `TopicParamsV1.board_owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_owner_keys: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<AuthorizedTopicHeaderV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<AuthorizedSectionSnapshotV1>,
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
    /// Optional owner/admin seal freezing `posts` on `part == 0` once closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posts_seal: Option<AuthorizedTopicPageSealV1>,
}

impl Default for TopicStateV1 {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            board_owner_keys: None,
            header: None,
            section: None,
            authority: TopicAuthorityV1::default(),
            participants: Vec::new(),
            trust: Vec::new(),
            posts: BTreeMap::new(),
            actions: Vec::new(),
            approvals: Vec::new(),
            generation: TopicGenerationV1::default(),
            posts_seal: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct TopicDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_owner_keys: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<AuthorizedTopicHeaderV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<AuthorizedSectionSnapshotV1>,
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
    pub posts_seal: Option<AuthorizedTopicPageSealV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct TopicStateSummaryV1 {
    pub version: u16,
    #[serde(default)]
    pub has_board_owner_keys: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_hash: Option<[u8; 32]>,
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
    pub posts_seal_hash: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub purged_targets: BTreeSet<MessageId>,
}

impl Default for TopicStateSummaryV1 {
    fn default() -> Self {
        Self {
            version: PROTOCOL_VERSION,
            has_board_owner_keys: false,
            header_hash: None,
            section_hash: None,
            authority_hash: None,
            participants: BTreeMap::new(),
            trust: BTreeMap::new(),
            posts: BTreeSet::new(),
            post_sig_ties: BTreeMap::new(),
            actions: BTreeSet::new(),
            action_sig_ties: BTreeMap::new(),
            approvals: BTreeMap::new(),
            generation: TopicGenerationV1::default(),
            posts_seal_hash: None,
            purged_targets: BTreeSet::new(),
        }
    }
}
