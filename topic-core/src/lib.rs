//! Core state for `plaza-topic`: one contract per discussion.
//!
//! Phase 1: header, section snapshot, mirrored authority, participants, trusted
//! participants, posts, moderation actions, approvals and the state envelope.
//! The client and the UI are Phase 3+.

mod merge;
pub mod pages;
mod types;
#[cfg(test)]
mod tests_suite;

pub(crate) use merge::*;
pub use pages::*;
pub use types::*;

pub use fora_core::board_state::authority::{
    AuthorityRootV1, AuthorityTreeV1, AuthorizedAuthorityRootV1, MemberStatusProofV1,
    MemberStatusV1, AUTHORITY_ROOT_VERSION,
};

use fora_core::board_state::configuration::{
    EditHistoryPolicy, DEFAULT_MAX_ANIMATED_IMAGE_BYTES, DEFAULT_MAX_IMAGE_BYTES,
};
use fora_core::board_state::identity_proof::{post_pow_bits, MAX_POST_POW_BITS};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_shards::{merge_owner_keys, verify_owner_keys_binding};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::rate_limit::system_time_from_ms;
use fora_core::board_state::roles::{
    resolve_signer_key, verify_moderation_authority, ModerationPower,
};
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::crypto::{
    sig_tie_hash, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, REQUIRED_DEFAULT,
    SIGNING_DOMAIN_TOPIC,
};
use fora_core::util::verify_struct_with_algs;
use fora_core::ChatBoardStateV1;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const PROTOCOL_VERSION: u16 = 1;
/// The contract returns the full state on every update and subscribers receive
/// it, so a part must stay small enough to broadcast. Clients continue a topic
/// at 7/8 of this budget.
pub const MAX_TOPIC_STATE_BYTES: usize = 1024 * 1024;
pub const MAX_POSTS: usize = 60;
pub const MAX_PARTICIPANTS: usize = 512;
pub const MAX_POST_BYTES: usize = 16 * 1024;
pub const MAX_PARTS: u32 = 512;
pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const MAX_REACTION_PAYLOAD_BYTES: usize = 1024;
pub const MAX_IMAGES_PER_POST: usize = 4;
pub const MAX_ACTIONS: usize = 150;
pub const MAX_APPROVALS: usize = 150;
pub const MAX_JOIN_DEPTH: usize = 64;

const _: () = assert!(1 + MAX_POSTS + 1 + 1 + MAX_ACTIONS + MAX_APPROVALS <= MAX_PARTICIPANTS);

pub type TopicId = MessageId;
pub type SectionId = MessageId;

/// Sign a CBOR-serializable topic payload under [`SIGNING_DOMAIN_TOPIC`] with
/// `HYBRID_DEFAULT` (`Ed25519 + ML-DSA-65`).
pub fn sign_topic_struct<T: Serialize>(value: &T, signing_key: &ForaSigningKey) -> SignatureSet {
    signing_key.sign_cbor(SIGNING_DOMAIN_TOPIC, value)
}

/// Sign a CBOR-serializable topic payload under [`SIGNING_DOMAIN_TOPIC`] with an
/// explicit algorithm list.
pub fn sign_topic_struct_with_algs<T: Serialize>(
    value: &T,
    signing_key: &ForaSigningKey,
    algs: &[AlgId],
) -> SignatureSet {
    signing_key.sign_cbor_with_algs(SIGNING_DOMAIN_TOPIC, value, algs)
}

/// Verify a hybrid signature set over a topic payload under [`SIGNING_DOMAIN_TOPIC`]
/// using [`REQUIRED_DEFAULT`] (`Ed25519 + ML-DSA-65`).
pub fn verify_topic_struct<T: Serialize>(
    value: &T,
    signature: &SignatureSet,
    verifying_key: &VerifyingKeySet,
) -> Result<(), String> {
    verify_topic_struct_with_algs(value, signature, verifying_key, REQUIRED_DEFAULT)
}

/// Verify a hybrid signature set over a topic payload under [`SIGNING_DOMAIN_TOPIC`]
/// with an explicit required algorithm list (`verify_exact`).
pub fn verify_topic_struct_with_algs<T: Serialize>(
    value: &T,
    signature: &SignatureSet,
    verifying_key: &VerifyingKeySet,
    required: &[AlgId],
) -> Result<(), String> {
    verify_struct_with_algs(SIGNING_DOMAIN_TOPIC, value, signature, verifying_key, required)
}


impl TopicStateV1 {
    pub fn is_posts_sealed(&self) -> bool {
        self.posts_seal.is_some()
    }

    pub fn is_closed_part(&self) -> bool {
        self.posts_seal.is_some() || self.generation.closed_at.is_some()
    }

    pub fn is_purged(&self, target: MessageId) -> bool {
        self.actions
            .iter()
            .any(|entry| entry.action.target == target && entry.action.kind == TopicActionKind::Purge)
    }

    /// Deterministic timestamp derived strictly from signed records in `self`
    /// (max `created_at` across header and posts), used for unsealed part closes.
    pub fn deterministic_closed_at(&self) -> i64 {
        let header_ts = self.header.as_ref().map(|h| h.header.created_at).unwrap_or(0);
        self.posts
            .values()
            .map(|p| p.post.created_at)
            .fold(header_ts, i64::max)
    }

    pub fn state_hash(&self) -> Result<[u8; 32], String> {
        let bytes = encode(self)?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }

    pub fn posts_digest(&self) -> Result<[u8; 32], String> {
        pages::canonical_posts_digest(&self.posts)
    }

    /// Build a `TopicPageSealV1` freezing the posts on `part == 0`.
    pub fn build_posts_seal(
        &self,
        params: &TopicParamsV1,
        sealed_at: i64,
    ) -> Result<TopicPageSealV1, String> {
        if params.part != 0 {
            return Err("posts_seal on TopicStateV1 is only for part 0".to_string());
        }
        Ok(TopicPageSealV1 {
            topic_id: params.topic_id,
            part: 0,
            post_count: self.posts.len() as u32,
            action_count: 0,
            approval_count: 0,
            content_digest: self.posts_digest()?,
            next_part: 1,
            sealed_at,
        })
    }

    fn verify_posts_seal_content(
        &self,
        seal: &AuthorizedTopicPageSealV1,
        params: &TopicParamsV1,
    ) -> Result<(), String> {
        if params.part != 0 || seal.seal.part != 0 {
            return Err("posts_seal is only valid on part 0".to_string());
        }
        if seal.seal.topic_id != params.topic_id || seal.seal.next_part != 1 {
            return Err("posts_seal does not match topic parameters".to_string());
        }
        if seal.seal.post_count as usize != self.posts.len()
            || seal.seal.action_count != 0
            || seal.seal.approval_count != 0
        {
            return Err("posts_seal counts do not match posts".to_string());
        }
        for (id, entry) in &self.posts {
            if self.is_purged(*id) {
                if !entry.is_erased() || entry.purged_id != Some(*id) {
                    return Err("purged post content must be erased".to_string());
                }
            } else if entry.edit_erased_id == Some(*id) {
                if !self.authority.has_edit_purge_authority() {
                    return Err("edit-history-erased post requires PurgedOnNetwork authority".to_string());
                }
                if entry.purged_id.is_some()
                    || entry.post.content != SealedBytes::public(Vec::new())
                {
                    return Err("edit-history-erased post content must be empty".to_string());
                }
                let Some(latest_edit) = self.latest_action(*id, TopicActionKind::Edit) else {
                    return Err("edit-history-erased post must have a verified Edit action".to_string());
                };
                if latest_edit.action.generation < entry.purged_edits_below_gen {
                    return Err("edit-history-erased post floor exceeds latest edit".to_string());
                }
                if latest_edit.action.replaces_images && !entry.post.images.is_empty() {
                    return Err("edit-history-erased post images must be cleared".to_string());
                }
            } else if entry.purged_id.is_some()
                || entry.edit_erased_id.is_some()
                || entry.purged_edits_below_gen > 0
                || entry.post.id() != *id
            {
                return Err("post id does not match its content".to_string());
            }
        }
        if seal.seal.content_digest != self.posts_digest()? {
            return Err("posts_seal digest mismatch".to_string());
        }
        Ok(())
    }

    fn verify_posts_seal(
        &self,
        seal: &AuthorizedTopicPageSealV1,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
    ) -> Result<(), String> {
        self.verify_posts_seal_content(seal, params)?;
        pages::verify_page_seal_authority(seal, view, board_params)
    }

    pub fn verify(&self, params: &TopicParamsV1) -> Result<(), String> {
        if !self.verify_shape(params)? {
            return Ok(());
        }
        let board_params = params.board_parameters();
        let view = self.board_view(params);
        self.verify_participants(&view, params, &board_params)?;

        let mut gk_cache = HashMap::new();
        self.verify_authority(&view, &board_params, params)?;
        self.verify_section(&view, &board_params, params)?;
        self.verify_header_author(&view, &board_params, params, &mut gk_cache)?;
        self.verify_trust(&view, &board_params)?;
        self.verify_actions(&view, &board_params, params)?;
        if let Some(seal) = &self.posts_seal {
            self.verify_posts_seal(seal, &view, &board_params, params)?;
        } else {
            self.verify_posts(&view, &board_params, params, &mut gk_cache)?;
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
        }
        self.verify_approvals(&view, &board_params)?;

        Ok(())
    }

    fn verify_header_author(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
        gk_cache: &mut HashMap<MemberId, bool>,
    ) -> Result<(), String> {
        let Some(header) = &self.header else {
            return Ok(());
        };
        if self.is_purged(header.header.id()) {
            return Ok(());
        }
        let author = header.header.author;
        let at_ms = header.header.created_at;
        let at = system_time_from_ms(at_ms);
        if view.ownership.is_deactivated_at(&author, at) {
            return Err("a deactivated key cannot create a topic".to_string());
        }
        let owner_at = self.authority.ownership.owner_at(board_params, at);
        if author == owner_at {
            let owner_key = self
                .authority
                .ownership
                .owner_key_at(view, board_params, system_time_from_ms(at_ms))?;
            if header.header.author_key != owner_key {
                return Err("the topic author key does not match the board owner".to_string());
            }
            return Ok(());
        }
        if self.is_banned(author, at_ms) {
            return Err("a banned member cannot create a topic".to_string());
        }
        if self.is_suspended(author, at_ms) {
            return Err("a suspended member cannot create a topic".to_string());
        }
        let policy = self.authority.policy();
        let policy_active = policy_applies_at(&policy, at_ms);
        if policy_active
            && policy.read_only
            && !is_owner_or_admin_at(view, board_params, &author, at_ms)
        {
            return Err("the topic is read-only".to_string());
        }
        if !self.section_allows(author, at_ms, view, board_params, params) {
            return Err("the topic author cannot write in this section".to_string());
        }
        let board_pow = if policy_active {
            policy.min_post_pow_bits
        } else {
            0
        };
        if board_pow > 0
            && !self.is_post_pow_exempt(author, at_ms, view, board_params, &policy, false, gk_cache)
        {
            let nonce = header.header.post_pow_nonce.ok_or_else(|| {
                format!("creating a topic on this board requires a {board_pow}-bit posting PoW")
            })?;
            let got = post_pow_bits(
                &params.board_owner,
                &params.topic_id,
                &author,
                at_ms,
                &header.header.nonce,
                nonce,
            );
            if got < board_pow {
                return Err(format!(
                    "topic creation PoW too low ({got} bits < {board_pow} bits required)"
                ));
            }
        }
        Ok(())
    }

    /// Resolve the topic-level reply PoW configured by the OP (for auto-moderated
    /// topics) active at `created_at`. Returns 0 for non-auto-moderated topics.
    pub fn topic_post_pow_at(&self, created_at: i64) -> u8 {
        let Some(header) = &self.header else {
            return 0;
        };
        if !header.header.auto_moderated {
            return 0;
        }
        let target = header.header.id();
        let header_author = header.header.author;
        let best = self
            .actions
            .iter()
            .filter(|a| {
                a.action.target == target
                    && a.action.kind == TopicActionKind::SetPostPow
                    && a.action.created_at <= created_at
            })
            .max_by(|a, b| {
                let a_mod = a.action.signer != header_author;
                let b_mod = b.action.signer != header_author;
                a_mod
                    .cmp(&b_mod)
                    .then_with(|| a.action.created_at.cmp(&b.action.created_at))
                    .then_with(|| a.action.generation.cmp(&b.action.generation))
                    .then_with(|| b.id().cmp(&a.id()))
                    .then_with(|| sig_tie_hash(&b.signature).cmp(&sig_tie_hash(&a.signature)))
            });
        if let Some(entry) = best {
            if let SealedBytes::Public { value } = &entry.action.payload {
                if let Ok(update) =
                    fora_core::cbor_de::decode_slice::<TopicPowUpdateV1>(value.as_slice())
                {
                    return update.pow_bits.min(MAX_POST_POW_BITS);
                }
            }
        }
        header.header.initial_post_pow_bits.min(MAX_POST_POW_BITS)
    }

    /// Returns `(board_min_pow, effective_pow)` active at `created_at`.
    /// `effective_pow` is always `max(board_min_pow, topic_post_pow_at(created_at))`.
    pub fn effective_post_pow_at(&self, created_at: i64) -> (u8, u8) {
        let policy = self.authority.policy();
        let board_pow = if policy_applies_at(&policy, created_at) {
            policy.min_post_pow_bits.min(MAX_POST_POW_BITS)
        } else {
            0
        };
        let topic_pow = self.topic_post_pow_at(created_at);
        (board_pow, board_pow.max(topic_pow))
    }

    /// Current effective `(board_min_pow, topic_override_pow, effective_pow)` for UI display.
    pub fn current_post_pow(&self) -> (u8, u8, u8) {
        let board_pow = self.authority.policy().min_post_pow_bits.min(MAX_POST_POW_BITS);
        let topic_pow = self.topic_post_pow_at(i64::MAX);
        (board_pow, topic_pow, board_pow.max(topic_pow))
    }

    /// Whether a participant carries a verified GhostKey credential meeting the
    /// board's minimum GhostKey donation amount (or >= $1 if unset).
    pub fn participant_has_valid_ghostkey(&self, member_id: MemberId) -> bool {
        participant_has_valid_ghostkey_cached(
            &self.authority,
            &self.participants,
            member_id,
            &mut HashMap::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn is_post_pow_exempt(
        &self,
        author: MemberId,
        at_ms: i64,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        policy: &TopicPolicyV1,
        include_mod_check: bool,
        gk_cache: &mut HashMap<MemberId, bool>,
    ) -> bool {
        if is_owner_or_admin_at(view, board_params, &author, at_ms) {
            return true;
        }
        if include_mod_check {
            let chain = self.section_chain_at(at_ms);
            if has_moderation_power_at(&view.roles, &author, ModerationPower::Delete, &chain, at_ms)
                || has_moderation_power_at(&view.roles, &author, ModerationPower::Close, &chain, at_ms)
            {
                return true;
            }
        }
        if policy.ghostkey_bypasses_post_pow
            && participant_has_valid_ghostkey_cached(
                &self.authority,
                &self.participants,
                author,
                gk_cache,
            )
        {
            return true;
        }
        false
    }

    /// Checks that do not depend on historical records. Returns `false` for an
    /// empty topic without a header.
    fn verify_shape(&self, params: &TopicParamsV1) -> Result<bool, String> {
        params.verify()?;
        if self.version != PROTOCOL_VERSION {
            return Err(format!("unsupported topic state version {}", self.version));
        }
        if self.generation.part != params.part {
            return Err("topic generation does not match the parameters".to_string());
        }
        if let Some(seal) = &self.posts_seal {
            if self.generation.closed_at != Some(seal.seal.sealed_at)
                || self.generation.next_part != Some(seal.seal.next_part)
                || self.generation.close_proof.is_some()
            {
                return Err("sealed topic generation does not match posts_seal".to_string());
            }
        } else if self.generation.closed_at.is_some()
            || self.generation.next_part.is_some()
            || self.generation.close_proof.is_some()
        {
            let proof = self
                .generation
                .close_proof
                .as_ref()
                .ok_or("unsealed topic close requires a signed close_proof")?;
            let required = self.authority.required_sig_algs()?;
            proof.verify_signature_with_algs(&required)?;
            if proof.close.topic_id != params.topic_id || proof.close.part != params.part {
                return Err("topic close proof does not match parameters".to_string());
            }
            if proof.close.next_part != params.part + 1 || proof.close.next_part > MAX_PARTS {
                return Err("the next topic part is invalid".to_string());
            }
            if self.generation.next_part != Some(proof.close.next_part) {
                return Err("topic generation next_part does not match close_proof".to_string());
            }
            if self.generation.closed_at != Some(self.deterministic_closed_at()) {
                return Err(
                    "unsealed topic closed_at must equal the deterministic state timestamp"
                        .to_string(),
                );
            }
            let has_purge = self
                .actions
                .iter()
                .any(|entry| entry.action.kind == TopicActionKind::Purge);
            let at_capacity = has_purge
                || self.posts.len() >= DEFAULT_TOPIC_PAGE_SIZE
                || self.actions.len() >= MAX_ACTIONS * 3 / 4
                || self.participants.len() >= MAX_PARTICIPANTS * 3 / 4
                || encode(self)
                    .map(|bytes| bytes.len() >= MAX_TOPIC_STATE_BYTES * 3 / 4)
                    .unwrap_or(false);
            if !at_capacity {
                return Err(
                    "an unsealed topic cannot be closed before reaching capacity".to_string(),
                );
            }
        }
        if params.part == 0 && self.generation.previous_hash.is_some() {
            return Err("the first topic part cannot have a previous hash".to_string());
        }
        if params.part > 0 && self.generation.previous_hash.is_none() {
            return Err("a continued topic part needs the previous state hash".to_string());
        }

        let Some(header) = &self.header else {
            if self.board_owner_keys.is_some()
                || self.section.is_some()
                || !self.authority.is_empty()
                || self.generation.has_close_or_link()
                || !self.participants.is_empty()
                || !self.trust.is_empty()
                || !self.posts.is_empty()
                || !self.actions.is_empty()
                || !self.approvals.is_empty()
                || self.posts_seal.is_some()
            {
                return Err("a topic without a header cannot carry content".to_string());
            }
            return Ok(false);
        };
        let owner_keys = self
            .board_owner_keys
            .as_ref()
            .ok_or("topic state is missing board_owner_keys")?;
        verify_owner_keys_binding(owner_keys, &params.board_owner)?;
        let required = self.authority.required_sig_algs()?;
        let header_purged = self.is_purged(header.header.id());
        if header_purged {
            let expected = AuthorizedTopicHeaderV1::canonical_erased(
                params.topic_id,
                owner_keys,
                self.section.as_ref().map(|s| &s.snapshot),
            );
            if *header != expected {
                return Err("purged topic header must match canonical erased state".to_string());
            }
        } else {
            if header.edit_history_erased {
                if !self.authority.has_edit_purge_authority() {
                    return Err(
                        "edit-history-erased header requires PurgedOnNetwork authority".to_string(),
                    );
                }
                if header.header.title != SealedBytes::public(Vec::new())
                    || header.header.body != SealedBytes::public(Vec::new())
                {
                    return Err(
                        "edit-history-erased header title and body must be empty".to_string(),
                    );
                }
                let Some(latest_edit) =
                    self.latest_action(header.header.id(), TopicActionKind::Edit)
                else {
                    return Err(
                        "edit-history-erased header must have a verified Edit action".to_string(),
                    );
                };
                if latest_edit.action.generation < header.purged_edits_below_gen {
                    return Err(
                        "edit-history-erased header floor exceeds latest edit".to_string(),
                    );
                }
                if latest_edit.action.replaces_images && !header.header.images.is_empty() {
                    return Err(
                        "edit-history-erased header images must be cleared".to_string(),
                    );
                }
                header.header.verify(params)?;
            } else {
                if header.purged_edits_below_gen > 0 {
                    return Err(
                        "non-erased header cannot carry purged_edits_below_gen".to_string(),
                    );
                }
                header.verify_with_algs(params, &required)?;
            }
            let header_owner = self.authority.ownership.owner_at(
                &params.board_parameters(),
                system_time_from_ms(header.header.created_at),
            );
            if header.header.author != header_owner {
                let author = self
                    .participants
                    .iter()
                    .find(|p| p.record.member_id == header.header.author)
                    .ok_or("the topic author is not a participant")?;
                if author.record.member_vk != header.header.author_key {
                    return Err("the topic author key does not match the participant".to_string());
                }
            }
        }

        let policy = self.authority.policy();
        let policy_active = policy_applies_at(&policy, header.header.created_at);
        if header.header.images.len() > MAX_IMAGES_PER_POST {
            return Err("too many images in topic header".to_string());
        }
        if !header.header.images.is_empty() && policy_active && !policy.images_allowed {
            return Err("images are disabled by the topic policy".to_string());
        }
        if !header.header.images.is_empty()
            && !self.section_images_allowed_at(header.header.created_at)
        {
            return Err("images are disabled in this section".to_string());
        }

        if header.header.auto_moderated {
            let allowed = self
                .section
                .as_ref()
                .and_then(|section| section.snapshot.auto_moderated_topics)
                .unwrap_or(!policy_active || policy.auto_moderated_topics);
            if !allowed {
                return Err("auto-moderated topics are disabled here".to_string());
            }
        }

        if self.participants.len() > MAX_PARTICIPANTS {
            return Err("too many participants".to_string());
        }
        if self.posts.len() > MAX_POSTS {
            return Err("too many posts".to_string());
        }
        if self.actions.len() > MAX_ACTIONS {
            return Err("too many actions".to_string());
        }
        if actions_would_compact(&self.actions, MAX_ACTIONS) {
            return Err("actions exceed per-bucket cap".to_string());
        }
        if self.approvals.len() > MAX_APPROVALS {
            return Err("too many approvals".to_string());
        }
        if self.trust.len() > self.participants.len() {
            return Err("too many trust records".to_string());
        }
        // Fixpoint check: collections must be canonically sorted and unique.
        if self
            .participants
            .windows(2)
            .any(|pair| pair[0].record.member_id.0 .0 >= pair[1].record.member_id.0 .0)
        {
            return Err("participants are not in canonical normalized order".to_string());
        }
        if self.trust.windows(2).any(|pair| {
            pair[0].trust.member_id.0 .0 >= pair[1].trust.member_id.0 .0
        }) {
            return Err("trust records are not in canonical normalized order".to_string());
        }
        if self.actions.windows(2).any(|pair| {
            let a = &pair[0];
            let b = &pair[1];
            (a.action.target.0 .0, a.action.kind, a.action.generation, a.action.signer.0 .0, a.id())
                >= (b.action.target.0 .0, b.action.kind, b.action.generation, b.action.signer.0 .0, b.id())
        }) {
            return Err("actions are not in canonical normalized order".to_string());
        }
        if self.approvals.windows(2).any(|pair| {
            pair[0].approval.target.0 .0 >= pair[1].approval.target.0 .0
        }) {
            return Err("approvals are not in canonical normalized order".to_string());
        }
        Ok(true)
    }

    fn verify_incremental(
        &self,
        params: &TopicParamsV1,
        delta: &TopicDeltaV1,
    ) -> Result<(), String> {
        if !self.verify_shape(params)? {
            return Ok(());
        }
        let has_purge = delta
            .actions
            .iter()
            .any(|entry| entry.action.kind == TopicActionKind::Purge);
        let need_close_proof_check = self.posts_seal.is_none()
            && self.generation.close_proof.is_some()
            && (delta.generation.is_some() || has_purge || !delta.posts.is_empty());

        if delta.section.is_some() || need_close_proof_check {
            let board_params = params.board_parameters();
            let view = self.board_view(params);
            if delta.section.is_some() {
                self.verify_section(&view, &board_params, params)?;
            }
            if need_close_proof_check {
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
            }
        }
        if let Some(seal) = &self.posts_seal {
            if delta.posts_seal.is_some() {
                // Seal authority was already verified during apply_delta_merge;
                // verify post-normalize counts, purge erasure, and digest.
                self.verify_posts_seal_content(seal, params)?;
            }
        }
        Ok(())
    }

    fn verify_participants(
        &self,
        view: &ChatBoardStateV1,
        params: &TopicParamsV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        verify_participants_list(&self.authority, &self.participants, view, params, board_params)
    }

    fn verify_authority(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
    ) -> Result<(), String> {
        verify_authority_records(&self.authority, view, board_params, params)
    }

    fn verify_section(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        _params: &TopicParamsV1,
    ) -> Result<(), String> {
        let header = self.header.as_ref().ok_or("missing header")?;
        for action in self.actions.iter().filter(|entry| {
            entry.action.target == header.header.id() && entry.action.kind == TopicActionKind::Move
        }) {
            match decode_move_snapshot(&action.action.payload)? {
                MoveSnapshotPayload::Authorized(auth_snap) => {
                    verify_authorized_section_snapshot(
                        &auth_snap,
                        header.header.id(),
                        &self.authority,
                        view,
                        board_params,
                    )?;
                }
                MoveSnapshotPayload::LegacyRaw(snapshot) => {
                    if !snapshot.chain.contains(&snapshot.section) {
                        return Err(
                            "section move chain does not include the section".to_string()
                        );
                    }
                    if snapshot.chain.len() > MAX_JOIN_DEPTH {
                        return Err("section move chain is too deep".to_string());
                    }
                    if snapshot.section == header.header.id() {
                        return Err("a topic cannot be its own section".to_string());
                    }
                    verify_owner_or_admin(
                        view,
                        board_params,
                        &action.action.signer,
                        action.authority.as_deref(),
                        system_time_from_ms(action.action.created_at),
                    )
                    .map_err(|_| {
                        "section move by a moderator requires an owner- or admin-signed section snapshot"
                            .to_string()
                    })?;
                }
            }
        }
        match (&header.header.section, &self.section) {
            (None, None) => {}
            (Some(section), Some(snapshot)) => {
                if snapshot.snapshot.section != *section {
                    return Err("section snapshot does not match the header".to_string());
                }
                verify_authorized_section_snapshot(
                    snapshot,
                    header.header.id(),
                    &self.authority,
                    view,
                    board_params,
                )?;
            }
            _ => return Err("header and section snapshot disagree".to_string()),
        }
        Ok(())
    }

    fn verify_trust(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        verify_trust_records(
            &self.trust,
            &self.participants,
            |at_ms| self.section_chain_at(at_ms),
            view,
            board_params,
        )
    }

    fn verify_posts(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
        gk_cache: &mut HashMap<MemberId, bool>,
    ) -> Result<(), String> {
        for (id, entry) in &self.posts {
            self.verify_post_record(id, entry, view, board_params, params, gk_cache)?;
        }
        Ok(())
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
        if !post.images.is_empty() && !self.section_images_allowed_at(post.created_at) {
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
            if !self.is_purged(header.header.id()) && post.created_at < header.header.created_at {
                return Err("post timestamp cannot predate its topic".to_string());
            }
        }

        let author_key = self.author_key(post.author, view, board_params, post.created_at, params)?;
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
        if self.is_banned(post.author, post.created_at) {
            return Err("a banned member cannot post".to_string());
        }
        if self.is_suspended(post.author, post.created_at) {
            return Err("a suspended member cannot post".to_string());
        }
        let is_admin = is_owner_or_admin_at(view, board_params, &post.author, post.created_at);
        if policy_active && policy.read_only && !is_admin {
            return Err("the topic is read-only".to_string());
        }
        if self.is_closed() && !is_admin {
            if let Some(header) = &self.header {
                if let Some(close) = self.latest_action(header.header.id(), TopicActionKind::Close)
                {
                    if post.created_at >= close.action.created_at {
                        return Err("the topic is closed".to_string());
                    }
                }
            }
        }
        if !self.section_allows(post.author, post.created_at, view, board_params, params) {
            return Err("the author cannot write in this section".to_string());
        }

        let board_pow = if policy_active {
            policy.min_post_pow_bits.min(MAX_POST_POW_BITS)
        } else {
            0
        };
        let topic_pow = self.topic_post_pow_at(post.created_at);
        let effective_pow = board_pow.max(topic_pow);
        let is_auto_mod_op = self
            .header
            .as_ref()
            .is_some_and(|h| h.header.auto_moderated && h.header.author == post.author);
        let required_pow = if self.is_post_pow_exempt(
            post.author,
            post.created_at,
            view,
            board_params,
            &policy,
            true,
            gk_cache,
        ) {
            0
        } else if is_auto_mod_op {
            // OP is exempt from their own extra topic PoW, but still pays board_pow.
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
        Ok(())
    }

    fn verify_actions(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
        params: &TopicParamsV1,
    ) -> Result<(), String> {
        for entry in &self.actions {
            self.verify_action_record(entry, view, board_params, params)?;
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
        let header = self.header.as_ref().ok_or("missing header")?;
        let action = &entry.action;
        if action.created_at < 0 || action.created_at == i64::MAX {
            return Err("action timestamp is out of range".to_string());
        }
        if action.generation == 0 || action.generation == u64::MAX {
            return Err("action generation is out of range".to_string());
        }
        if matches!(
            action.kind,
            TopicActionKind::Edit
                | TopicActionKind::EditPoll
                | TopicActionKind::Delete
                | TopicActionKind::SetPostPow
        ) && self.is_purged(action.target)
        {
            return Err("action targets a purged record".to_string());
        }
        if action.replaces_images && action.kind != TopicActionKind::Edit {
            return Err("replaces_images is only valid on Edit actions".to_string());
        }
        let max_payload_bytes = match action.kind {
            TopicActionKind::Edit | TopicActionKind::EditPoll => {
                if action.target == header.header.id() {
                    MAX_BODY_BYTES.saturating_add(4096)
                } else {
                    let policy = self.authority.policy();
                    let post_limit = if policy_applies_at(&policy, action.created_at) {
                        policy.max_post_size.min(MAX_POST_BYTES)
                    } else {
                        MAX_POST_BYTES
                    };
                    post_limit.saturating_add(4096)
                }
            }
            TopicActionKind::Move => 16 * 1024,
            _ => MAX_REACTION_PAYLOAD_BYTES,
        };
        if action.payload.declared_len() > max_payload_bytes {
            return Err("action payload is too large".to_string());
        }
        if action.kind == TopicActionKind::Edit {
            let floor = if action.target == header.header.id() {
                header.purged_edits_below_gen
            } else {
                self.posts
                    .get(&action.target)
                    .map(|p| p.purged_edits_below_gen)
                    .unwrap_or(0)
            };
            if floor > 0 && action.generation < floor {
                return Err("edit action generation was already purged".to_string());
            }
            if let SealedBytes::Public { value } = &action.payload {
                if !value.is_empty() {
                    let policy = self.authority.policy();
                    let policy_active = policy_applies_at(&policy, action.created_at);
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
                    let decoded_images: Option<Option<Vec<fora_core::board_state::images::ImageRef>>> =
                        if action.target == header.header.id() {
                            fora_core::cbor_de::decode_slice::<TopicEditV1>(value.as_slice())
                                .ok()
                                .map(|d| d.images)
                        } else {
                            fora_core::cbor_de::decode_slice::<PostEditV1>(value.as_slice())
                                .ok()
                                .map(|d| d.images)
                        };
                    if action.replaces_images && decoded_images.is_none() {
                        return Err(
                            "Edit action with replaces_images must carry a valid CBOR edit payload"
                                .to_string(),
                        );
                    }
                    if let Some(edit_images) = decoded_images {
                        let existing_images: &[fora_core::board_state::images::ImageRef] =
                            if action.target == header.header.id() {
                                header.header.images.as_slice()
                            } else {
                                self.posts
                                    .get(&action.target)
                                    .map(|p| p.post.images.as_slice())
                                    .unwrap_or(&[])
                            };
                        if action.replaces_images != edit_images.is_some() {
                            return Err(
                                "Edit action replaces_images flag does not match payload"
                                    .to_string(),
                            );
                        }
                        let target_edit_erased = if action.target == header.header.id() {
                            header.edit_history_erased
                        } else {
                            self.posts
                                .get(&action.target)
                                .is_some_and(AuthorizedTopicPostV1::is_edit_history_erased)
                        };
                        if let Some(imgs) = edit_images {
                            if imgs.len() > MAX_IMAGES_PER_POST {
                                return Err("too many images in edit".to_string());
                            }
                            let mut adds_new_image = false;
                            for img in &imgs {
                                img.validate(max_img_bytes, max_anim_bytes)?;
                                if !target_edit_erased
                                    && !existing_images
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
                                if !self.section_images_allowed_at(action.created_at) {
                                    return Err("images are disabled in this section".to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        let target_info = if action.target == header.header.id() {
            Some((header.header.author, header.header.created_at))
        } else {
            self.posts
                .get(&action.target)
                .map(|post| (post.post.author, post.post.created_at))
        };
        let (target_author, target_created_at) =
            target_info.ok_or("action target does not exist")?;
        if !self.is_purged(action.target) && action.created_at < target_created_at {
            return Err("action timestamp cannot predate its target".to_string());
        }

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
            let policy = self.authority.policy();
            let policy_active = policy_applies_at(&policy, action.created_at);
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
                if self.is_banned(signer, action.created_at)
                    || self.is_suspended(signer, action.created_at)
                {
                    return Err(
                        "a banned or suspended member cannot react or vote".to_string()
                    );
                }
                let is_admin =
                    is_owner_or_admin_at(view, board_params, &signer, action.created_at);
                if policy_active && policy.read_only && !is_admin {
                    return Err("the topic is read-only".to_string());
                }
                if self.is_closed() && !is_admin {
                    if let Some(close) =
                        self.latest_action(header.header.id(), TopicActionKind::Close)
                    {
                        if action.created_at >= close.action.created_at {
                            return Err("the topic is closed".to_string());
                        }
                    }
                }
                if !self.section_allows(signer, action.created_at, view, board_params, params) {
                    return Err("the member cannot participate in this section".to_string());
                }
            }
            return Ok(());
        }

        if action.kind == TopicActionKind::SetPostPow {
            if action.target != header.header.id() {
                return Err("SetPostPow must target the topic header".to_string());
            }
            if !header.header.auto_moderated {
                return Err(
                    "SetPostPow is only allowed on auto-moderated topics".to_string(),
                );
            }
            let SealedBytes::Public { value } = &action.payload else {
                return Err("SetPostPow payload must be public".to_string());
            };
            let update: TopicPowUpdateV1 = fora_core::cbor_de::decode_slice(value.as_slice())
                .map_err(|error| format!("decode SetPostPow payload: {error}"))?;
            if update.pow_bits > MAX_POST_POW_BITS {
                return Err(format!(
                    "topic PoW {} exceeds maximum {}",
                    update.pow_bits, MAX_POST_POW_BITS
                ));
            }
            if signer == header.header.author {
                if entry.authority.is_some() {
                    return Err(
                        "author SetPostPow action cannot carry an authority proof".to_string(),
                    );
                }
                let owner_at = self.authority.ownership.owner_at(board_params, at);
                if signer != owner_at
                    && (self.is_banned(signer, action.created_at)
                        || self.is_suspended(signer, action.created_at))
                {
                    return Err("a banned or suspended author cannot change topic PoW".to_string());
                }
                return Ok(());
            }
            let chain = self.section_chain_at(action.created_at);
            verify_moderation_authority(
                view,
                board_params,
                &signer,
                ModerationPower::Close,
                &chain,
                entry.authority.as_deref(),
                at,
            )?;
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
                && (self.is_banned(signer, action.created_at)
                    || self.is_suspended(signer, action.created_at))
            {
                return Err("a banned or suspended member cannot modify posts".to_string());
            }
            return Ok(());
        }

        let at = system_time_from_ms(action.created_at);
        if action.kind == TopicActionKind::Purge {
            verify_owner_or_admin(
                view,
                board_params,
                &signer,
                entry.authority.as_deref(),
                at,
            )?;
            return Ok(());
        }
        let power = action
            .kind
            .power()
            .ok_or("the action has no moderation power")?;
        if action.kind == TopicActionKind::Move {
            if action.target != header.header.id() {
                return Err("a section move must target the topic header".to_string());
            }
            let dest_payload = decode_move_snapshot(&action.payload)?;
            match &dest_payload {
                MoveSnapshotPayload::Authorized(auth_snap) => {
                    verify_authorized_section_snapshot(
                        auth_snap,
                        header.header.id(),
                        &self.authority,
                        view,
                        board_params,
                    )?;
                }
                MoveSnapshotPayload::LegacyRaw(dest) => {
                    if !dest.chain.contains(&dest.section) {
                        return Err(
                            "section move chain does not include the section".to_string()
                        );
                    }
                    if dest.chain.len() > MAX_JOIN_DEPTH {
                        return Err("section move chain is too deep".to_string());
                    }
                    if dest.section == header.header.id() {
                        return Err("a topic cannot be its own section".to_string());
                    }
                    verify_owner_or_admin(
                        view,
                        board_params,
                        &signer,
                        entry.authority.as_deref(),
                        at,
                    )
                    .map_err(|_| {
                        "section move by a moderator requires an owner- or admin-signed section snapshot"
                            .to_string()
                    })?;
                }
            }
            let dest = dest_payload.snapshot();
            let source_chain = self.source_section_chain_before_move(
                header.header.id(),
                action.generation,
            );
            verify_moderation_authority(
                view,
                board_params,
                &signer,
                power,
                &source_chain,
                entry.authority.as_deref(),
                at,
            )?;
            verify_moderation_authority(
                view,
                board_params,
                &signer,
                power,
                &dest.chain,
                entry.authority.as_deref(),
                at,
            )?;
            return Ok(());
        }
        let chain = self.section_chain_at(action.created_at);
        verify_moderation_authority(
            view,
            board_params,
            &signer,
            power,
            &chain,
            entry.authority.as_deref(),
            at,
        )?;
        Ok(())
    }

    fn verify_approvals(
        &self,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        for entry in &self.approvals {
            self.verify_approval_record(entry, view, board_params)?;
        }
        Ok(())
    }

    fn verify_approval_record(
        &self,
        entry: &AuthorizedTopicApprovalV1,
        view: &ChatBoardStateV1,
        board_params: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let header = self.header.as_ref().ok_or("missing header")?;
        let target_exists = entry.approval.target == header.header.id()
            || self.posts.contains_key(&entry.approval.target);
        let chain = self.section_chain_at(entry.approval.created_at);
        verify_approval_record_common(entry, target_exists, &chain, view, board_params)
    }

    fn apply_delta_merge(
        &mut self,
        params: &TopicParamsV1,
        delta: &TopicDeltaV1,
        full_verify_follows: bool,
    ) -> Result<bool, String> {
        merge_owner_keys(
            &mut self.board_owner_keys,
            &delta.board_owner_keys,
            &params.board_owner,
        )?;
        if let Some(header) = &delta.header {
            header.header.verify(params)?;
            let header_purged = self.is_purged(header.header.id())
                || delta.actions.iter().any(|entry| {
                    entry.action.kind == TopicActionKind::Purge
                        && entry.action.target == header.header.id()
                });
            match &self.header {
                None => self.header = Some(header.clone()),
                Some(existing) if existing == header => {}
                Some(existing)
                    if existing.header.topic_id == header.header.topic_id
                        && (header_purged || existing.is_erased() || header.is_erased()) =>
                {
                    if header.is_erased()
                        && (!existing.is_erased()
                            || (header.hash(), sig_tie_hash(&header.signature))
                                < (existing.hash(), sig_tie_hash(&existing.signature)))
                    {
                        self.header = Some(header.clone());
                    }
                }
                Some(existing)
                    if headers_same_identity(existing, header)
                        && (existing.edit_history_erased || header.edit_history_erased) =>
                {
                    let mut merged = existing.clone();
                    merge_edit_erased_header(&mut merged, header);
                    self.header = Some(merged);
                }
                Some(_) => return Err("topic header is immutable".to_string()),
            }
        }
        if self.header.is_none()
            && (self.board_owner_keys.is_some()
                || delta.section.is_some()
                || delta.authority.as_ref().is_some_and(|a| !a.is_empty())
                || delta
                    .generation
                    .as_ref()
                    .is_some_and(|g| g.has_close_or_link() || g.part != params.part)
                || !delta.participants.is_empty()
                || !delta.trust.is_empty()
                || !delta.posts.is_empty()
                || !delta.actions.is_empty()
                || !delta.approvals.is_empty()
                || delta.posts_seal.is_some())
        {
            return Err("a topic without a header cannot carry content".to_string());
        }
        let closing_without_seal = delta.posts_seal.is_none()
            && delta.generation.as_ref().is_some_and(|generation| {
                generation.closed_at.is_some()
                    || generation.next_part.is_some()
                    || generation.close_proof.is_some()
            });
        if closing_without_seal
            && self.posts_seal.is_none()
            && delta
                .generation
                .as_ref()
                .is_some_and(|generation| generation.close_proof.is_none())
        {
            return Err("unsealed topic close requires a signed close_proof".to_string());
        }
        // Only sealed topics reject incoming posts outright; unsealed closes
        // must converge commutatively with concurrent posts (matching `merge()`),
        // letting `enforce_caps()` trim deterministically and `normalize()`
        // recompute `deterministic_closed_at()`.
        if delta.posts_seal.is_none() && self.posts_seal.is_some() && !delta.posts.is_empty() {
            return Err("the topic is closed to new posts".to_string());
        }
        if let Some(section) = &delta.section {
            match &self.section {
                None => self.section = Some(section.clone()),
                Some(existing) if existing == section => {}
                Some(_) => return Err("topic section is immutable".to_string()),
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
        if let Some(incoming_seal) = &delta.posts_seal {
            let board_params = params.board_parameters();
            let view = self.board_view(params);
            let seal_outcome = match &self.posts_seal {
                None => std::cmp::Ordering::Greater,
                Some(existing) if existing == incoming_seal => std::cmp::Ordering::Equal,
                Some(existing) => pages::compare_seals(incoming_seal, existing),
            };
            match seal_outcome {
                std::cmp::Ordering::Equal => {
                    if !delta.posts.is_empty() {
                        return Err("the topic is closed to new posts".to_string());
                    }
                }
                std::cmp::Ordering::Less => {
                    // Incoming concurrent seal loses deterministic tie-break: verify its
                    // authority so forged seals are rejected, then keep our winning posts & seal.
                    pages::verify_page_seal_authority(incoming_seal, &view, &board_params)?;
                }
                std::cmp::Ordering::Greater => {
                    if params.part != 0 || incoming_seal.seal.part != 0 {
                        return Err("posts_seal is only valid on part 0".to_string());
                    }
                    if incoming_seal.seal.topic_id != params.topic_id
                        || incoming_seal.seal.next_part != 1
                    {
                        return Err("posts_seal does not match topic parameters".to_string());
                    }
                    if incoming_seal.seal.action_count != 0
                        || incoming_seal.seal.approval_count != 0
                    {
                        return Err("posts_seal counts do not match posts".to_string());
                    }
                    if !full_verify_follows {
                        pages::verify_page_seal_authority(incoming_seal, &view, &board_params)?;
                    }

                    // Candidate A: incremental merge of delta.posts into self.posts.
                    let mut merged_posts = self.posts.clone();
                    for post in &delta.posts {
                        merge_post_entry(&mut merged_posts, post);
                    }
                    let matches_merged = merged_posts.len() == incoming_seal.seal.post_count as usize
                        && pages::canonical_posts_digest(&merged_posts)?
                            == incoming_seal.seal.content_digest;
                    if matches_merged {
                        self.posts = merged_posts;
                    } else {
                        // Candidate B: complete sealed post set carried by delta.posts
                        // (replaces divergent local posts so delta-sync matches full merge()).
                        let mut replacement_posts: BTreeMap<MessageId, AuthorizedTopicPostV1> =
                            BTreeMap::new();
                        for post in &delta.posts {
                            merge_post_entry(&mut replacement_posts, post);
                        }
                        if replacement_posts.len() == incoming_seal.seal.post_count as usize
                            && pages::canonical_posts_digest(&replacement_posts)?
                                == incoming_seal.seal.content_digest
                        {
                            self.posts = replacement_posts;
                        } else {
                            return Err("posts_seal digest mismatch".to_string());
                        }
                    }
                    self.posts_seal = Some(incoming_seal.clone());
                    self.generation.closed_at = Some(incoming_seal.seal.sealed_at);
                    self.generation.next_part = Some(incoming_seal.seal.next_part);
                    self.generation.close_proof = None;
                }
            }
        } else {
            for post in &delta.posts {
                merge_post_entry(&mut self.posts, post);
            }
        }
        for action in &delta.actions {
            merge_action(&mut self.actions, action);
        }
        for approval in &delta.approvals {
            merge_approval(&mut self.approvals, approval);
        }
        if let Some(generation) = &delta.generation {
            self.generation = merge_generation(&self.generation, generation);
        }
        if let Some(seal) = &self.posts_seal {
            self.generation.closed_at = Some(seal.seal.sealed_at);
            self.generation.next_part = Some(seal.seal.next_part);
            self.generation.close_proof = None;
            let header_id = self.header.as_ref().map(|h| h.header.id());
            self.actions.retain(|entry| {
                Some(entry.action.target) == header_id
                    || self.posts.contains_key(&entry.action.target)
            });
            self.approvals.retain(|entry| {
                Some(entry.approval.target) == header_id
                    || self.posts.contains_key(&entry.approval.target)
            });
        }

        // Verify incoming records before deterministic cap/rate-limit trimming
        // so forged or unauthorized records are always rejected. When
        // `full_verify_follows` is true, records guaranteed to survive into
        // `next.verify(params)` are left for that single full pass so we avoid
        // redundant ML-DSA-65 verification.
        if self.header.is_some() && self.board_owner_keys.is_some() {
            let posts_may_trim = self.posts_seal.is_none()
                && (self.posts.len() > MAX_POSTS
                    || verify_posts_rate_limit_state(&self.authority, &self.posts).is_err());
            let actions_may_trim =
                actions_would_compact(&self.actions, MAX_ACTIONS) || posts_may_trim;
            let approvals_may_trim = self.approvals.len() > MAX_APPROVALS || posts_may_trim;
            let participants_may_trim = self.participants.len() > MAX_PARTICIPANTS;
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
                let header_id = self.header.as_ref().map(|h| h.header.id());
                let seal_sync = delta.posts_seal.is_some();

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
                    if !full_verify_follows || participants_may_trim {
                        verify_trust_records(
                            &delta.trust,
                            &self.participants,
                            |at_ms| self.section_chain_at(at_ms),
                            &view,
                            &board_params,
                        )?;
                    } else {
                        for entry in &delta.trust {
                            if !self.trust.contains(entry) {
                                verify_trust_records(
                                    std::slice::from_ref(entry),
                                    &self.participants,
                                    |at_ms| self.section_chain_at(at_ms),
                                    &view,
                                    &board_params,
                                )?;
                            }
                        }
                    }
                }
                for entry in &delta.actions {
                    if seal_sync
                        && Some(entry.action.target) != header_id
                        && !self.posts.contains_key(&entry.action.target)
                    {
                        continue;
                    }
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
                    if seal_sync
                        && Some(entry.action.target) != header_id
                        && !self.posts.contains_key(&entry.action.target)
                    {
                        continue;
                    }
                    if matches!(
                        entry.action.kind,
                        TopicActionKind::Edit
                            | TopicActionKind::EditPoll
                            | TopicActionKind::Delete
                            | TopicActionKind::SetPostPow
                    ) && self.is_purged(entry.action.target)
                    {
                        if entry.action.payload != SealedBytes::public(Vec::new())
                            || matches!(
                                entry.action.kind,
                                TopicActionKind::Delete | TopicActionKind::SetPostPow
                            )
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
                    if entry.action.kind == TopicActionKind::Edit {
                        let floor = if Some(entry.action.target) == header_id {
                            self.header
                                .as_ref()
                                .map(|h| h.purged_edits_below_gen)
                                .unwrap_or(0)
                        } else {
                            self.posts
                                .get(&entry.action.target)
                                .map(|p| p.purged_edits_below_gen)
                                .unwrap_or(0)
                        };
                        if floor > 0 && entry.action.generation < floor {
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
                            continue;
                        }
                    }
                    if !full_verify_follows || actions_may_trim || !self.actions.contains(entry) {
                        self.verify_action_record(entry, &view, &board_params, params)?;
                    }
                }
                if delta.posts_seal.is_none() && self.posts_seal.is_none() {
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
                }
                for entry in &delta.approvals {
                    if seal_sync
                        && Some(entry.approval.target) != header_id
                        && !self.posts.contains_key(&entry.approval.target)
                    {
                        continue;
                    }
                    if !full_verify_follows
                        || approvals_may_trim
                        || !self.approvals.contains(entry)
                    {
                        self.verify_approval_record(entry, &view, &board_params)?;
                    }
                }
            }
        }

        // Apply purges before caps so erased records and purged actions do not
        // consume cap slots or distort participant protection.
        let policy_actions_before: HashSet<[u8; 32]> = self
            .actions
            .iter()
            .filter(|a| {
                matches!(
                    a.action.kind,
                    TopicActionKind::Move | TopicActionKind::Close | TopicActionKind::SetPostPow
                )
            })
            .map(AuthorizedTopicActionV1::id)
            .collect();
        self.apply_purges();
        self.apply_edit_history_purges();
        self.enforce_caps();
        let policy_action_evicted = !policy_actions_before.is_empty()
            && policy_actions_before
                .iter()
                .any(|id| !self.actions.iter().any(|a| a.id() == *id));
        Ok(participant_replaced || policy_action_evicted)
    }

    fn enforce_caps(&mut self) {
        if self.posts_seal.is_none() {
            enforce_posts_rate_limit_and_cap(&self.authority, &mut self.posts, MAX_POSTS);
            let header_id = self.header.as_ref().map(|h| h.header.id());
            self.actions.retain(|entry| {
                Some(entry.action.target) == header_id
                    || self.posts.contains_key(&entry.action.target)
            });
            self.approvals.retain(|entry| {
                Some(entry.approval.target) == header_id
                    || self.posts.contains_key(&entry.approval.target)
            });
        }
        let mut target_authors: HashMap<MessageId, MemberId> =
            HashMap::with_capacity(self.posts.len() + 1);
        if let Some(header) = &self.header {
            target_authors.insert(header.header.id(), header.header.author);
        }
        for (id, post) in &self.posts {
            target_authors.insert(*id, post.post.author);
        }
        enforce_actions_cap(&mut self.actions, &target_authors, MAX_ACTIONS);
        enforce_approvals_cap(&mut self.approvals, MAX_APPROVALS);
        let mut core_protected: HashSet<MemberId> = HashSet::new();
        if let Some(header) = &self.header {
            core_protected.insert(header.header.author);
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
        if let Some(section) = &self.section {
            if let Some(signer) = section.signer {
                core_protected.insert(signer);
            }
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
            MAX_PARTICIPANTS,
        );
        let live_participants: HashSet<MemberId> = self
            .participants
            .iter()
            .map(|p| p.record.member_id)
            .collect();
        self.trust
            .retain(|entry| live_participants.contains(&entry.trust.member_id));
    }

    fn apply_purges(&mut self) {
        let purged: HashSet<MessageId> = self
            .actions
            .iter()
            .filter(|entry| entry.action.kind == TopicActionKind::Purge)
            .map(|entry| entry.action.target)
            .collect();
        if purged.is_empty() {
            return;
        }
        if let Some(header) = &mut self.header {
            if purged.contains(&header.header.id()) {
                if let Some(owner_keys) = &self.board_owner_keys {
                    *header = AuthorizedTopicHeaderV1::canonical_erased(
                        header.header.topic_id,
                        owner_keys,
                        self.section.as_ref().map(|s| &s.snapshot),
                    );
                } else {
                    header.erase_content();
                }
            }
        }
        let posts_sealed = self.posts_seal.is_some();
        for (id, post) in &mut self.posts {
            if purged.contains(id) {
                if posts_sealed {
                    post.erase_content(*id);
                } else {
                    *post = AuthorizedTopicPostV1::canonical_erased(*id);
                }
            }
        }
        self.actions.retain(|entry| {
            !(matches!(
                entry.action.kind,
                TopicActionKind::Edit
                    | TopicActionKind::EditPoll
                    | TopicActionKind::Delete
                    | TopicActionKind::SetPostPow
            ) && purged.contains(&entry.action.target))
        });
    }

    fn apply_edit_history_purges(&mut self) {
        // 1. Always enforce monotonic `purged_edits_below_gen` floors so stale
        //    peers cannot resurrect already-purged edit actions even if the
        //    owner later switches away from `PurgedOnNetwork`.
        let header_id = self.header.as_ref().map(|h| h.header.id());
        let header_floor = self
            .header
            .as_ref()
            .map(|h| h.purged_edits_below_gen)
            .unwrap_or(0);
        self.actions.retain(|entry| {
            if entry.action.kind != TopicActionKind::Edit {
                return true;
            }
            let floor = if Some(entry.action.target) == header_id {
                header_floor
            } else {
                self.posts
                    .get(&entry.action.target)
                    .map(|p| p.purged_edits_below_gen)
                    .unwrap_or(0)
            };
            floor == 0 || entry.action.generation >= floor
        });

        // 2. When `PurgedOnNetwork` is active, physically erase original
        //    header/post content (and superseded images) plus all superseded
        //    Edit/EditPoll actions, retaining only the latest winning Edit.
        if self.authority.effective_policy().edit_history_policy
            != EditHistoryPolicy::PurgedOnNetwork
        {
            return;
        }
        let mut keep_edit_ids: HashMap<MessageId, [u8; 32]> = HashMap::new();
        let mut keep_edit_meta: HashMap<MessageId, (u64, bool)> = HashMap::new();
        let mut keep_edit_poll_ids: HashMap<MessageId, [u8; 32]> = HashMap::new();

        let mut targets: Vec<MessageId> = self.posts.keys().copied().collect();
        if let Some(hid) = header_id {
            targets.push(hid);
        }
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
        if let Some(header) = &mut self.header {
            let hid = header.header.id();
            if let Some(&(gen, replaces_images)) = keep_edit_meta.get(&hid) {
                header.erase_edit_history(replaces_images, gen);
            }
        }
        for (id, post) in &mut self.posts {
            if let Some(&(gen, replaces_images)) = keep_edit_meta.get(id) {
                post.erase_edit_history(*id, replaces_images, gen);
            }
        }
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

    /// Apply a delta and verify the whole state.
    ///
    /// Callers that already validated the previous state can use
    /// [`Self::apply_delta_incremental`], which verifies only the records in
    /// the delta.
    pub fn apply_delta(
        &mut self,
        params: &TopicParamsV1,
        delta: &TopicDeltaV1,
    ) -> Result<(), String> {
        let mut next = self.clone();
        let _ = next.apply_delta_merge(params, delta, true)?;
        next.normalize();
        next.verify(params)?;
        *self = next;
        Ok(())
    }

    /// Apply a delta and verify only its records plus the invariants they can
    /// change. The previous state is assumed to have been validated when it
    /// was stored.
    pub fn apply_delta_incremental(
        &mut self,
        params: &TopicParamsV1,
        delta: &TopicDeltaV1,
    ) -> Result<(), String> {
        let needs_full_verify = delta.header.is_some()
            || delta.board_owner_keys.is_some()
            || delta.authority.is_some()
            || delta.actions.iter().any(|entry| {
                matches!(
                    entry.action.kind,
                    TopicActionKind::Move | TopicActionKind::Close | TopicActionKind::SetPostPow
                )
            });
        let mut next = self.clone();
        let force_full_verify = next.apply_delta_merge(params, delta, needs_full_verify)?;
        next.normalize();
        if needs_full_verify || force_full_verify {
            next.verify(params)?;
        } else {
            next.verify_incremental(params, delta)?;
        }
        *self = next;
        Ok(())
    }

    pub fn merge(&mut self, params: &TopicParamsV1, other: &TopicStateV1) -> Result<(), String> {
        if other.header.is_none() {
            other.verify_shape(params)?;
            return self.verify(params);
        }
        if self.header.is_none() {
            self.verify_shape(params)?;
        }
        merge_owner_keys(
            &mut self.board_owner_keys,
            &other.board_owner_keys,
            &params.board_owner,
        )?;
        if let Some(header) = &other.header {
            let header_purged =
                self.is_purged(header.header.id()) || other.is_purged(header.header.id());
            match &self.header {
                None => self.header = Some(header.clone()),
                Some(existing) if existing == header => {}
                Some(existing)
                    if existing.header.topic_id == header.header.topic_id
                        && (header_purged || existing.is_erased() || header.is_erased()) =>
                {
                    if header.is_erased()
                        && (!existing.is_erased()
                            || (header.hash(), sig_tie_hash(&header.signature))
                                < (existing.hash(), sig_tie_hash(&existing.signature)))
                    {
                        self.header = Some(header.clone());
                    }
                }
                Some(existing)
                    if headers_same_identity(existing, header)
                        && (existing.edit_history_erased || header.edit_history_erased) =>
                {
                    let mut merged = existing.clone();
                    merge_edit_erased_header(&mut merged, header);
                    self.header = Some(merged);
                }
                Some(_) => return Err("cannot merge two different topic headers".to_string()),
            }
        }
        if let Some(section) = &other.section {
            match &self.section {
                None => self.section = Some(section.clone()),
                Some(existing) if existing == section => {}
                Some(_) => return Err("cannot merge two different topic sections".to_string()),
            }
        }
        self.authority = merge_authority(&self.authority, &other.authority);
        for participant in &other.participants {
            merge_participant(&mut self.participants, participant);
        }
        for trust in &other.trust {
            merge_trust(&mut self.trust, trust);
        }
        match (&self.posts_seal, &other.posts_seal) {
            (None, None) => {
                for post in other.posts.values() {
                    merge_post_entry(&mut self.posts, post);
                }
            }
            (Some(_), None) => {}
            (None, Some(other_seal)) => {
                self.posts = other.posts.clone();
                self.posts_seal = Some(other_seal.clone());
            }
            (Some(left), Some(right)) => {
                if pages::compare_seals(right, left) == std::cmp::Ordering::Greater {
                    self.posts = other.posts.clone();
                    self.posts_seal = Some(right.clone());
                }
            }
        }
        for action in &other.actions {
            merge_action(&mut self.actions, action);
        }
        for approval in &other.approvals {
            merge_approval(&mut self.approvals, approval);
        }
        if self.posts_seal.is_some() {
            let header_id = self.header.as_ref().map(|h| h.header.id());
            self.actions.retain(|entry| {
                Some(entry.action.target) == header_id
                    || self.posts.contains_key(&entry.action.target)
            });
            self.approvals.retain(|entry| {
                Some(entry.approval.target) == header_id
                    || self.posts.contains_key(&entry.approval.target)
            });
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
        self.actions.sort_by_cached_key(|a| {
            (
                a.action.target.0 .0,
                a.action.kind,
                a.action.generation,
                a.action.signer.0 .0,
                a.id(),
                sig_tie_hash(&a.signature),
            )
        });
        self.actions.dedup_by_key(|a| a.id());
        normalize_approvals(&mut self.approvals);
        if let Some(seal) = &self.posts_seal {
            self.generation.closed_at = Some(seal.seal.sealed_at);
            self.generation.next_part = Some(seal.seal.next_part);
            self.generation.close_proof = None;
        } else if let Some(proof) = &self.generation.close_proof {
            self.generation.closed_at = Some(self.deterministic_closed_at());
            self.generation.next_part = Some(proof.close.next_part);
        }
    }

    pub fn summarize(&self) -> TopicStateSummaryV1 {
        let participants = summarize_participants(&self.participants);
        let trust = summarize_trust(&self.trust);
        let approvals = summarize_approvals(&self.approvals);
        let purged_targets: BTreeSet<MessageId> = self
            .actions
            .iter()
            .filter(|entry| entry.action.kind == TopicActionKind::Purge)
            .map(|entry| entry.action.target)
            .collect();
        TopicStateSummaryV1 {
            version: self.version,
            has_board_owner_keys: self.board_owner_keys.is_some(),
            header_hash: self.header.as_ref().map(AuthorizedTopicHeaderV1::hash),
            section_hash: self.section.as_ref().map(AuthorizedSectionSnapshotV1::hash),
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
            posts_seal_hash: self.posts_seal.as_ref().map(pages::seal_summary_hash),
            purged_targets,
        }
    }

    pub fn delta(&self, summary: &TopicStateSummaryV1) -> Option<TopicDeltaV1> {
        let mut delta = TopicDeltaV1::default();
        if self.board_owner_keys.is_some() && !summary.has_board_owner_keys {
            delta.board_owner_keys = self.board_owner_keys.clone();
        }
        if let Some(header) = &self.header {
            let header_hash = Some(header.hash());
            let peer_purged_header = summary.header_hash.is_some()
                && summary.purged_targets.contains(&header.header.id());
            if summary.header_hash != header_hash && !peer_purged_header {
                delta.header = Some(header.clone());
            }
        }
        let section_hash = self.section.as_ref().map(AuthorizedSectionSnapshotV1::hash);
        if summary.section_hash != section_hash {
            delta.section = self.section.clone();
        }
        if self.header.is_some() && summary.authority_hash != Some(value_hash(&self.authority)) {
            delta.authority = Some(self.authority.clone());
        }
        for participant in &self.participants {
            if summary
                .participants
                .get(&participant.record.member_id)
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
        let seal_hash = self.posts_seal.as_ref().map(pages::seal_summary_hash);
        let self_has_unseen_post_purge = self.actions.iter().any(|entry| {
            entry.action.kind == TopicActionKind::Purge
                && self.posts.contains_key(&entry.action.target)
                && !summary.purged_targets.contains(&entry.action.target)
        });
        let post_sig_mismatch = self.posts.iter().any(|(id, post)| {
            summary
                .post_sig_ties
                .get(id)
                .is_some_and(|&tie| tie != hash_prefix_bytes(sig_tie_hash(&post.signature)))
        });
        let send_all_sealed_posts = self.posts_seal.is_some()
            && summary.posts_seal_hash != seal_hash
            && (summary.posts_seal_hash.is_some()
                || self_has_unseen_post_purge
                || post_sig_mismatch
                || summary.posts.iter().any(|id| !self.posts.contains_key(id))
                || summary
                    .purged_targets
                    .iter()
                    .any(|id| self.posts.contains_key(id)));
        for (id, post) in &self.posts {
            let sig_tie_better = !summary.purged_targets.contains(id)
                && summary
                    .post_sig_ties
                    .get(id)
                    .is_some_and(|&tie| hash_prefix_bytes(sig_tie_hash(&post.signature)) < tie);
            if send_all_sealed_posts || !summary.posts.contains(id) || sig_tie_better {
                delta.posts.push(post.clone());
            }
        }
        for action in &self.actions {
            if matches!(
                action.action.kind,
                TopicActionKind::Edit
                    | TopicActionKind::EditPoll
                    | TopicActionKind::Delete
                    | TopicActionKind::SetPostPow
            ) && summary.purged_targets.contains(&action.action.target)
            {
                continue;
            }
            let action_id = action.id();
            let sig_tie_better = summary
                .action_sig_ties
                .get(&action_id)
                .is_some_and(|&tie| hash_prefix_bytes(sig_tie_hash(&action.signature)) < tie);
            if !summary.actions.contains(&action_id) || sig_tie_better {
                delta.actions.push(action.clone());
            }
        }
        for entry in &self.approvals {
            let send = match summary.approvals.get(&entry.approval.target).copied() {
                None => true,
                Some((gen, approved, tie)) => {
                    entry.approval.generation > gen
                        || (entry.approval.generation == gen && !entry.approval.approved && approved)
                        || (entry.approval.generation == gen
                            && entry.approval.approved == approved
                            && approval_tie_u64(entry) < tie)
                }
            };
            if send {
                delta.approvals.push(entry.clone());
            }
        }
        if summary.generation != self.generation {
            delta.generation = Some(self.generation.clone());
        }
        if summary.posts_seal_hash != seal_hash {
            delta.posts_seal = self.posts_seal.clone();
        }
        if delta.board_owner_keys.is_none()
            && delta.header.is_none()
            && delta.section.is_none()
            && delta.authority.is_none()
            && delta.participants.is_empty()
            && delta.trust.is_empty()
            && delta.posts.is_empty()
            && delta.actions.is_empty()
            && delta.approvals.is_empty()
            && delta.generation.is_none()
            && delta.posts_seal.is_none()
        {
            None
        } else {
            Some(delta)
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

    fn source_section_chain_before_move(
        &self,
        target: MessageId,
        generation: u64,
    ) -> Vec<MessageId> {
        let prior = self
            .actions
            .iter()
            .filter(|entry| {
                entry.action.target == target
                    && entry.action.kind == TopicActionKind::Move
                    && entry.action.generation < generation
            })
            .max_by(|a, b| {
                a.action
                    .generation
                    .cmp(&b.action.generation)
                    .then_with(|| a.action.created_at.cmp(&b.action.created_at))
                    .then_with(|| b.id().cmp(&a.id()))
                    .then_with(|| sig_tie_hash(&b.signature).cmp(&sig_tie_hash(&a.signature)))
            });
        if let Some(action) = prior {
            if let Ok(dest) = decode_move_snapshot(&action.action.payload) {
                return dest.snapshot().chain.clone();
            }
        }
        self.section
            .as_ref()
            .map(|section| section.snapshot.chain.clone())
            .unwrap_or_default()
    }

    /// Section active at `at_ms`: latest `Move` with `created_at <= at_ms`, or
    /// the creation snapshot.
    pub fn section_at(&self, at_ms: i64) -> Option<SectionSnapshotV1> {
        if let Some(header) = &self.header {
            let target = header.header.id();
            let mv = self
                .actions
                .iter()
                .filter(|entry| {
                    entry.action.target == target
                        && entry.action.kind == TopicActionKind::Move
                        && entry.action.created_at <= at_ms
                })
                .max_by(|a, b| {
                    a.action
                        .generation
                        .cmp(&b.action.generation)
                        .then_with(|| a.action.created_at.cmp(&b.action.created_at))
                        .then_with(|| b.id().cmp(&a.id()))
                        .then_with(|| sig_tie_hash(&b.signature).cmp(&sig_tie_hash(&a.signature)))
                });
            if let Some(action) = mv {
                if let Ok(dest) = decode_move_snapshot(&action.action.payload) {
                    return Some(dest.snapshot().clone());
                }
            }
        }
        self.section
            .as_ref()
            .map(|section| section.snapshot.clone())
    }

    fn section_chain_at(&self, at_ms: i64) -> Vec<MessageId> {
        self.section_at(at_ms)
            .map(|section| section.chain)
            .unwrap_or_default()
    }

    fn section_images_allowed_at(&self, at_ms: i64) -> bool {
        self.section_at(at_ms)
            .map(|section| section.images_allowed)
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
        let Some(section) = self.section_at(at_ms) else {
            return true;
        };
        if section.allowed_roles.is_empty() {
            return true;
        }
        if is_owner_or_admin_at(view, board_params, &author, at_ms) {
            return true;
        }
        active_roles_of_at(&view.roles, &author, at_ms)
            .iter()
            .any(|role| section.allowed_roles.contains(&role.id))
    }

    fn is_banned(&self, member: MemberId, at_ms: i64) -> bool {
        is_participant_or_ancestor_banned(&self.authority, &self.participants, member, at_ms)
    }

    fn is_suspended(&self, member: MemberId, at_ms: i64) -> bool {
        is_member_suspended(&self.authority, member, at_ms)
    }

    pub fn is_banned_member(&self, member: MemberId, at_ms: i64) -> bool {
        self.is_banned(member, at_ms)
    }

    pub fn is_suspended_member(&self, member: MemberId, at_ms: i64) -> bool {
        self.is_suspended(member, at_ms)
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

    /// Section after an owner/moderator move, or the creation snapshot.
    pub fn effective_section(&self) -> Option<SectionSnapshotV1> {
        self.section_at(i64::MAX)
    }

    pub fn merged_into(&self) -> Option<MessageId> {
        let header = self.header.as_ref()?;
        let action = self.latest_action(header.header.id(), TopicActionKind::Merge)?;
        let SealedBytes::Public { value } = &action.action.payload else {
            return None;
        };
        let bytes: [u8; 32] = value.as_slice().try_into().ok()?;
        Some(MessageId::from_bytes(bytes))
    }

    pub fn is_split(&self, post_id: MessageId) -> bool {
        self.latest_action(post_id, TopicActionKind::Split).is_some()
    }

    pub fn split_target(&self, post_id: MessageId) -> Option<MessageId> {
        let action = self.latest_action(post_id, TopicActionKind::Split)?;
        let SealedBytes::Public { value } = &action.action.payload else {
            return None;
        };
        let bytes: [u8; 32] = value.as_slice().try_into().ok()?;
        Some(MessageId::from_bytes(bytes))
    }

    pub fn latest_action(
        &self,
        target: MessageId,
        kind: TopicActionKind,
    ) -> Option<&AuthorizedTopicActionV1> {
        self.actions
            .iter()
            .filter(|entry| entry.action.target == target && entry.action.kind == kind)
            .max_by(|a, b| {
                a.action
                    .generation
                    .cmp(&b.action.generation)
                    .then_with(|| b.id().cmp(&a.id()))
            })
    }

    fn flag_state(
        &self,
        kind_on: TopicActionKind,
        kind_off: TopicActionKind,
    ) -> bool {
        let target = self.header.as_ref().map(|h| h.header.id());
        let Some(target) = target else {
            return false;
        };
        let on = self
            .latest_action(target, kind_on)
            .map(|entry| (entry.action.generation, std::cmp::Reverse(entry.id())));
        let off = self
            .latest_action(target, kind_off)
            .map(|entry| (entry.action.generation, std::cmp::Reverse(entry.id())));
        match (on, off) {
            (Some(on), Some(off)) => on > off,
            (Some(_), None) => true,
            _ => false,
        }
    }

    pub fn is_pinned(&self) -> bool {
        self.flag_state(TopicActionKind::Pin, TopicActionKind::Unpin)
    }

    pub fn is_closed(&self) -> bool {
        self.flag_state(TopicActionKind::Close, TopicActionKind::Open)
    }

    pub fn is_announced(&self) -> bool {
        self.flag_state(TopicActionKind::Announce, TopicActionKind::Unannounce)
    }

    pub fn is_hidden(&self) -> bool {
        let Some(header) = &self.header else {
            return false;
        };
        let target = header.header.id();
        let hide = self.latest_action(target, TopicActionKind::Hide);
        let restore = self.latest_action(target, TopicActionKind::Restore);
        match (hide, restore) {
            (Some(hide), Some(restore)) => {
                (hide.action.generation, std::cmp::Reverse(hide.id()))
                    > (restore.action.generation, std::cmp::Reverse(restore.id()))
            }
            (Some(_), None) => true,
            _ => false,
        }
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

    pub fn post_is_visible(&self, post: &AuthorizedTopicPostV1) -> bool {
        let author = post.post.author;
        !self.is_deleted(post.id())
            && (self.is_trusted(author)
                || !self.authority.policy().approval_required
                || self
                    .approval_for(post.id())
                    .map(|entry| entry.approval.approved)
                    .unwrap_or(false)
                || author == self.header.as_ref().map(|h| h.header.author).unwrap_or(author))
    }
}

pub(crate) fn value_hash<T: Serialize>(value: &T) -> [u8; 32] {
    let bytes = fora_core::util::encode_cbor(value).unwrap_or_default();
    *blake3::hash(&bytes).as_bytes()
}

pub(crate) fn default_true() -> bool {
    true
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    fora_core::util::encode_cbor(value)
}

pub fn decode_params(bytes: &[u8]) -> Result<TopicParamsV1, String> {
    fora_core::util::decode_cbor(bytes)
}

pub fn decode_state(bytes: &[u8]) -> Result<TopicStateV1, String> {
    fora_core::util::decode_cbor(bytes)
}

pub fn decode_delta(bytes: &[u8]) -> Result<TopicDeltaV1, String> {
    fora_core::util::decode_cbor(bytes)
}

pub fn decode_summary(bytes: &[u8]) -> Result<TopicStateSummaryV1, String> {
    fora_core::util::decode_cbor(bytes)
}
