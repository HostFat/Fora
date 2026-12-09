//! Community Fork manifest, censorship-resistant pre-fork topic snapshots,
//! 1-click inherited member claims, copy-on-write topic continuations, and
//! author-signed pre-fork post overlays for Fora.
//!
//! Architecture:
//! - One isolated Freenet contract per forked public board, addressed by
//!   `ForkParametersV1 { fork_owner }`.
//! - Zero modifications to existing board/topic/member/profile/directory
//!   contracts so existing live forums keep identical contract keys.
//! - `genesis` is strictly write-once (immutable once published): nobody — not
//!   even the fork owner — can alter or erase `origin_board_id` or the
//!   `Fork of [Origin]` provenance link.
//! - Every pre-fork member in `genesis.inherited_members` can sign a
//!   `ForkMemberClaimV1` with their own private key (`sk`) to prove continuity
//!   and reclaim control over their archived pre-fork posts on the fork via
//!   `ForkPostOverlayV1` without ever mutating the original forum.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
fn contract_getrandom_unsupported(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
getrandom::register_custom_getrandom!(contract_getrandom_unsupported);

/// Identity key derivation domain (matches `common::crypto::IDENTITY_KEY_DOMAIN`).
pub const FORK_IDENTITY_DOMAIN: &[u8] = b"fora-v2-identity";

const FORK_GENESIS_SIG_DOMAIN: &[u8] = b"fora-fork-genesis-v1";
const FORK_CLAIM_SIG_DOMAIN: &[u8] = b"fora-fork-claim-v1";
const FORK_CONTINUATION_SIG_DOMAIN: &[u8] = b"fora-fork-continuation-v1";
const FORK_OVERLAY_SIG_DOMAIN: &[u8] = b"fora-fork-overlay-v1";

/// Upper sanity bound on timestamps (year 3000 UTC in ms).
pub const MAX_TIMESTAMP_MS: i64 = 32_503_680_000_000;

/// Hard serialized CBOR byte cap on fork contract state, summaries, and deltas (2 MiB).
pub const MAX_FORK_STATE_BYTES: usize = 2 * 1024 * 1024;

pub const MAX_BOARD_NAME_BYTES: usize = 100;
pub const MAX_NICKNAME_BYTES: usize = 64;
pub const MAX_SECTION_NAME_BYTES: usize = 80;
pub const MAX_SECTION_DESC_BYTES: usize = 240;
pub const MAX_TOPIC_TITLE_BYTES: usize = 200;
pub const MAX_TOPIC_BODY_BYTES: usize = 16 * 1024;
pub const MAX_REPLY_TEXT_BYTES: usize = 8 * 1024;
pub const MAX_INVITE_CODE_BYTES: usize = 2048;

pub const MAX_INHERITED_MEMBERS: usize = 512;
pub const MAX_INHERITED_SECTIONS: usize = 64;
pub const MAX_ARCHIVED_TOPICS: usize = 256;
pub const MAX_ARCHIVED_REPLIES_PER_TOPIC: usize = 64;
pub const MAX_CONTINUATIONS: usize = 256;
pub const MAX_POST_OVERLAYS: usize = 512;

/// Derive the canonical 32-byte KeySetId for a [`VerifyingKeySet`] under [`FORK_IDENTITY_DOMAIN`].
pub fn fork_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(FORK_IDENTITY_DOMAIN, keys).expect("non-empty static domain")
}

fn cbor_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| format!("CBOR encode failed: {e}"))?;
    Ok(buf)
}

fn blake3_cbor<T: Serialize>(value: &T) -> [u8; 32] {
    match cbor_bytes(value) {
        Ok(bytes) => *blake3::hash(&bytes).as_bytes(),
        Err(_) => [0xff; 32],
    }
}

fn is_zero_id(id: &[u8; 32]) -> bool {
    id.iter().all(|&b| b == 0)
}

fn verify_hybrid_signature(
    keys: &VerifyingKeySet,
    domain: &[u8],
    payload: &[u8],
    sig: &SignatureSet,
) -> Result<(), String> {
    keys.verify_exact(HYBRID_DEFAULT, domain, payload, sig)
        .map_err(|e| format!("signature verification failed: {e:?}"))
}

/// Parameters addressing the fork manifest contract for a forked board.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ForkParametersV1 {
    /// 32-byte KeySetId of the forked board's founding owner (`fork_board_vk`).
    pub fork_owner: [u8; 32],
}

impl ForkParametersV1 {
    pub fn new(fork_owner: [u8; 32]) -> Self {
        Self { fork_owner }
    }

    pub fn verify(&self) -> Result<(), String> {
        if is_zero_id(&self.fork_owner) {
            return Err("fork_owner cannot be all zeros".to_string());
        }
        Ok(())
    }
}

/// One member captured in the pre-fork public snapshot of the origin forum.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InheritedMemberV1 {
    pub member_id: [u8; 32],
    pub nickname: String,
    #[serde(default)]
    pub was_owner: bool,
    #[serde(default)]
    pub topic_count: u32,
    #[serde(default)]
    pub reply_count: u32,
}

impl InheritedMemberV1 {
    pub fn verify(&self) -> Result<(), String> {
        if is_zero_id(&self.member_id) {
            return Err("inherited member_id cannot be all zeros".to_string());
        }
        if self.nickname.len() > MAX_NICKNAME_BYTES {
            return Err("inherited member nickname exceeds limit".to_string());
        }
        Ok(())
    }
}

/// Mapping of one origin forum section to its created counterpart section in the fork.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InheritedSectionV1 {
    pub origin_section_id: [u8; 32],
    pub fork_section_id: [u8; 32],
    pub name: String,
    #[serde(default)]
    pub description: String,
}

impl InheritedSectionV1 {
    pub fn verify(&self) -> Result<(), String> {
        if is_zero_id(&self.origin_section_id) || is_zero_id(&self.fork_section_id) {
            return Err("inherited section IDs cannot be all zeros".to_string());
        }
        if self.name.trim().is_empty() || self.name.len() > MAX_SECTION_NAME_BYTES {
            return Err("inherited section name is empty or exceeds limit".to_string());
        }
        if self.description.len() > MAX_SECTION_DESC_BYTES {
            return Err("inherited section description exceeds limit".to_string());
        }
        Ok(())
    }
}

/// One archived pre-fork reply stored inside an [`InheritedTopicSnapshotV1`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ArchivedPostV1 {
    pub origin_post_id: [u8; 32],
    pub author_id: [u8; 32],
    pub author_name: String,
    pub created_at_ms: i64,
    pub text: String,
    #[serde(default)]
    pub edited: bool,
}

impl ArchivedPostV1 {
    pub fn verify(&self, fork_timestamp_ms: i64) -> Result<(), String> {
        if is_zero_id(&self.origin_post_id) || is_zero_id(&self.author_id) {
            return Err("archived post IDs cannot be all zeros".to_string());
        }
        if self.author_name.len() > MAX_NICKNAME_BYTES {
            return Err("archived post author_name exceeds limit".to_string());
        }
        if self.created_at_ms < 0
            || self.created_at_ms > MAX_TIMESTAMP_MS
            || self.created_at_ms > fork_timestamp_ms.saturating_add(86_400_000)
        {
            return Err("archived post timestamp out of bounds".to_string());
        }
        if self.text.len() > MAX_REPLY_TEXT_BYTES {
            return Err("archived post text exceeds limit".to_string());
        }
        Ok(())
    }
}

/// Censorship-resistant snapshot of an origin public topic frozen at fork time (Option A).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InheritedTopicSnapshotV1 {
    pub origin_topic_id: [u8; 32],
    pub fork_section_id: [u8; 32],
    pub author_id: [u8; 32],
    pub author_name: String,
    pub title: String,
    pub body: String,
    pub created_at_ms: i64,
    pub last_activity_ms: i64,
    #[serde(default)]
    pub edited: bool,
    #[serde(default)]
    pub replies: Vec<ArchivedPostV1>,
}

impl InheritedTopicSnapshotV1 {
    pub fn verify(&self, fork_timestamp_ms: i64) -> Result<(), String> {
        if is_zero_id(&self.origin_topic_id)
            || is_zero_id(&self.fork_section_id)
            || is_zero_id(&self.author_id)
        {
            return Err("archived topic IDs cannot be all zeros".to_string());
        }
        if self.author_name.len() > MAX_NICKNAME_BYTES {
            return Err("archived topic author_name exceeds limit".to_string());
        }
        if self.title.trim().is_empty() || self.title.len() > MAX_TOPIC_TITLE_BYTES {
            return Err("archived topic title is empty or exceeds limit".to_string());
        }
        if self.body.len() > MAX_TOPIC_BODY_BYTES {
            return Err("archived topic body exceeds limit".to_string());
        }
        if self.created_at_ms < 0
            || self.created_at_ms > MAX_TIMESTAMP_MS
            || self.last_activity_ms < self.created_at_ms
            || self.last_activity_ms > MAX_TIMESTAMP_MS
        {
            return Err("archived topic timestamps out of bounds".to_string());
        }
        if self.replies.len() > MAX_ARCHIVED_REPLIES_PER_TOPIC {
            return Err("archived topic replies exceed per-topic cap".to_string());
        }
        let mut seen = HashSet::with_capacity(self.replies.len());
        for reply in &self.replies {
            reply.verify(fork_timestamp_ms)?;
            if !seen.insert(reply.origin_post_id) {
                return Err("duplicate origin_post_id in archived topic".to_string());
            }
        }
        Ok(())
    }
}

/// Immutable write-once genesis payload recording the exact origin forum and
/// frozen snapshot at fork time.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ForkGenesisV1 {
    pub origin_board_id: [u8; 32],
    pub origin_board_name: String,
    pub origin_owner_id: [u8; 32],
    pub origin_owner_name: String,
    pub fork_timestamp_ms: i64,
    #[serde(default)]
    pub inherited_members: Vec<InheritedMemberV1>,
    #[serde(default)]
    pub inherited_sections: Vec<InheritedSectionV1>,
    #[serde(default)]
    pub archived_topics: Vec<InheritedTopicSnapshotV1>,
    /// Optional reusable owner-signed invite code for inherited members to join
    /// the fork in 1 click even if the fork disables Open Join for outsiders.
    #[serde(default)]
    pub claim_invite_code: Option<String>,
}

impl ForkGenesisV1 {
    pub fn canonicalize(&mut self) {
        self.inherited_members
            .sort_by(|a, b| a.member_id.cmp(&b.member_id));
        self.inherited_members.dedup_by_key(|m| m.member_id);
        self.inherited_sections
            .sort_by(|a, b| a.origin_section_id.cmp(&b.origin_section_id));
        self.inherited_sections
            .dedup_by_key(|s| s.origin_section_id);
        self.archived_topics
            .sort_by(|a, b| a.origin_topic_id.cmp(&b.origin_topic_id));
        self.archived_topics.dedup_by_key(|t| t.origin_topic_id);
        for topic in &mut self.archived_topics {
            topic
                .replies
                .sort_by(|a, b| (a.created_at_ms, a.origin_post_id).cmp(&(b.created_at_ms, b.origin_post_id)));
            topic.replies.dedup_by_key(|r| r.origin_post_id);
        }
    }

    pub fn verify(&self, params: &ForkParametersV1) -> Result<(), String> {
        if is_zero_id(&self.origin_board_id) || is_zero_id(&self.origin_owner_id) {
            return Err("origin_board_id and origin_owner_id cannot be all zeros".to_string());
        }
        if self.origin_board_id == params.fork_owner {
            return Err("a forum cannot fork itself".to_string());
        }
        if self.origin_board_name.trim().is_empty()
            || self.origin_board_name.len() > MAX_BOARD_NAME_BYTES
        {
            return Err("origin_board_name is empty or exceeds limit".to_string());
        }
        if self.origin_owner_name.len() > MAX_NICKNAME_BYTES {
            return Err("origin_owner_name exceeds limit".to_string());
        }
        if self.fork_timestamp_ms <= 0 || self.fork_timestamp_ms > MAX_TIMESTAMP_MS {
            return Err("fork_timestamp_ms out of bounds".to_string());
        }
        if let Some(code) = &self.claim_invite_code {
            if code.len() > MAX_INVITE_CODE_BYTES {
                return Err("claim_invite_code exceeds limit".to_string());
            }
        }
        if self.inherited_members.len() > MAX_INHERITED_MEMBERS {
            return Err("inherited_members exceeds cap".to_string());
        }
        let mut member_ids = HashSet::with_capacity(self.inherited_members.len());
        for member in &self.inherited_members {
            member.verify()?;
            if !member_ids.insert(member.member_id) {
                return Err("duplicate inherited member_id".to_string());
            }
        }
        if self.inherited_sections.len() > MAX_INHERITED_SECTIONS {
            return Err("inherited_sections exceeds cap".to_string());
        }
        let mut sec_ids = HashSet::with_capacity(self.inherited_sections.len());
        for sec in &self.inherited_sections {
            sec.verify()?;
            if !sec_ids.insert(sec.origin_section_id) {
                return Err("duplicate inherited origin_section_id".to_string());
            }
        }
        if self.archived_topics.len() > MAX_ARCHIVED_TOPICS {
            return Err("archived_topics exceeds cap".to_string());
        }
        let mut topic_ids = HashSet::with_capacity(self.archived_topics.len());
        for topic in &self.archived_topics {
            topic.verify(self.fork_timestamp_ms)?;
            if !topic_ids.insert(topic.origin_topic_id) {
                return Err("duplicate archived origin_topic_id".to_string());
            }
        }
        Ok(())
    }

    pub fn has_inherited_member(&self, member_id: &[u8; 32]) -> bool {
        self.inherited_members
            .iter()
            .any(|m| &m.member_id == member_id)
    }

    pub fn archived_topic(&self, origin_topic_id: &[u8; 32]) -> Option<&InheritedTopicSnapshotV1> {
        self.archived_topics
            .iter()
            .find(|t| &t.origin_topic_id == origin_topic_id)
    }
}

/// Owner-signed wrapper around [`ForkGenesisV1`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedForkGenesisV1 {
    pub owner_keys: VerifyingKeySet,
    pub genesis: ForkGenesisV1,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct GenesisSigningPayload<'a> {
    fork_owner: &'a [u8; 32],
    genesis: &'a ForkGenesisV1,
}

impl AuthorizedForkGenesisV1 {
    pub fn sign(
        params: &ForkParametersV1,
        mut genesis: ForkGenesisV1,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        genesis.canonicalize();
        genesis.verify(params)?;
        if fork_key_set_id(&owner_keys) != params.fork_owner {
            return Err("signing key does not match fork_owner parameter".to_string());
        }
        let payload = cbor_bytes(&GenesisSigningPayload {
            fork_owner: &params.fork_owner,
            genesis: &genesis,
        })?;
        let signature = owner_sk
            .sign(FORK_GENESIS_SIG_DOMAIN, &payload)
            .map_err(|e| format!("failed to sign fork genesis: {e:?}"))?;
        let result = Self {
            owner_keys,
            genesis,
            signature,
        };
        result.verify(params)?;
        Ok(result)
    }

    pub fn verify(&self, params: &ForkParametersV1) -> Result<(), String> {
        if fork_key_set_id(&self.owner_keys) != params.fork_owner {
            return Err("genesis owner_keys does not match fork_owner".to_string());
        }
        self.genesis.verify(params)?;
        let payload = cbor_bytes(&GenesisSigningPayload {
            fork_owner: &params.fork_owner,
            genesis: &self.genesis,
        })?;
        verify_hybrid_signature(&self.owner_keys, FORK_GENESIS_SIG_DOMAIN, &payload, &self.signature)
    }
}

/// Self-signed 1-click claim proving an inherited member chose to continue on this fork.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ForkMemberClaimV1 {
    pub member_keys: VerifyingKeySet,
    pub member_id: [u8; 32],
    pub claimed_at_ms: i64,
    pub display_name: String,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct ClaimSigningPayload<'a> {
    fork_owner: &'a [u8; 32],
    origin_board_id: &'a [u8; 32],
    member_id: &'a [u8; 32],
    claimed_at_ms: i64,
    display_name: &'a str,
}

impl ForkMemberClaimV1 {
    pub fn sign(
        params: &ForkParametersV1,
        origin_board_id: [u8; 32],
        member_keys: VerifyingKeySet,
        member_sk: &SigningKeySet,
        claimed_at_ms: i64,
        display_name: String,
    ) -> Result<Self, String> {
        if display_name.len() > MAX_NICKNAME_BYTES {
            return Err("claim display_name exceeds limit".to_string());
        }
        let member_id = fork_key_set_id(&member_keys);
        let payload = cbor_bytes(&ClaimSigningPayload {
            fork_owner: &params.fork_owner,
            origin_board_id: &origin_board_id,
            member_id: &member_id,
            claimed_at_ms,
            display_name: &display_name,
        })?;
        let signature = member_sk
            .sign(FORK_CLAIM_SIG_DOMAIN, &payload)
            .map_err(|e| format!("failed to sign fork claim: {e:?}"))?;
        Ok(Self {
            member_keys,
            member_id,
            claimed_at_ms,
            display_name,
            signature,
        })
    }

    pub fn verify(&self, params: &ForkParametersV1, genesis: &ForkGenesisV1) -> Result<(), String> {
        if fork_key_set_id(&self.member_keys) != self.member_id {
            return Err("claim member_keys does not match member_id".to_string());
        }
        if !genesis.has_inherited_member(&self.member_id) {
            return Err("claim member_id is not in genesis inherited_members".to_string());
        }
        if self.display_name.len() > MAX_NICKNAME_BYTES {
            return Err("claim display_name exceeds limit".to_string());
        }
        if self.claimed_at_ms < genesis.fork_timestamp_ms.saturating_sub(86_400_000)
            || self.claimed_at_ms > MAX_TIMESTAMP_MS
        {
            return Err("claim timestamp out of bounds".to_string());
        }
        let payload = cbor_bytes(&ClaimSigningPayload {
            fork_owner: &params.fork_owner,
            origin_board_id: &genesis.origin_board_id,
            member_id: &self.member_id,
            claimed_at_ms: self.claimed_at_ms,
            display_name: &self.display_name,
        })?;
        verify_hybrid_signature(
            &self.member_keys,
            FORK_CLAIM_SIG_DOMAIN,
            &payload,
            &self.signature,
        )
    }
}

/// Copy-on-write link from an archived pre-fork topic to its live continuation
/// `topic-contract` inside the fork board.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ForkTopicContinuationV1 {
    pub origin_topic_id: [u8; 32],
    pub fork_topic_id: [u8; 32],
    pub fork_section_id: [u8; 32],
    pub linked_by_keys: VerifyingKeySet,
    pub linked_by_id: [u8; 32],
    pub linked_at_ms: i64,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct ContinuationSigningPayload<'a> {
    fork_owner: &'a [u8; 32],
    origin_topic_id: &'a [u8; 32],
    fork_topic_id: &'a [u8; 32],
    fork_section_id: &'a [u8; 32],
    linked_by_id: &'a [u8; 32],
    linked_at_ms: i64,
}

impl ForkTopicContinuationV1 {
    pub fn sign(
        params: &ForkParametersV1,
        origin_topic_id: [u8; 32],
        fork_topic_id: [u8; 32],
        fork_section_id: [u8; 32],
        linked_by_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
        linked_at_ms: i64,
    ) -> Result<Self, String> {
        let linked_by_id = fork_key_set_id(&linked_by_keys);
        let payload = cbor_bytes(&ContinuationSigningPayload {
            fork_owner: &params.fork_owner,
            origin_topic_id: &origin_topic_id,
            fork_topic_id: &fork_topic_id,
            fork_section_id: &fork_section_id,
            linked_by_id: &linked_by_id,
            linked_at_ms,
        })?;
        let signature = signer_sk
            .sign(FORK_CONTINUATION_SIG_DOMAIN, &payload)
            .map_err(|e| format!("failed to sign continuation link: {e:?}"))?;
        Ok(Self {
            origin_topic_id,
            fork_topic_id,
            fork_section_id,
            linked_by_keys,
            linked_by_id,
            linked_at_ms,
            signature,
        })
    }

    pub fn verify(&self, params: &ForkParametersV1, genesis: &ForkGenesisV1) -> Result<(), String> {
        if is_zero_id(&self.fork_topic_id) || is_zero_id(&self.fork_section_id) {
            return Err("continuation topic/section IDs cannot be all zeros".to_string());
        }
        if genesis.archived_topic(&self.origin_topic_id).is_none() {
            return Err("continuation origin_topic_id is not in genesis archived_topics".to_string());
        }
        if fork_key_set_id(&self.linked_by_keys) != self.linked_by_id {
            return Err("continuation linked_by_keys does not match linked_by_id".to_string());
        }
        if self.linked_at_ms < genesis.fork_timestamp_ms.saturating_sub(86_400_000)
            || self.linked_at_ms > MAX_TIMESTAMP_MS
        {
            return Err("continuation timestamp out of bounds".to_string());
        }
        let payload = cbor_bytes(&ContinuationSigningPayload {
            fork_owner: &params.fork_owner,
            origin_topic_id: &self.origin_topic_id,
            fork_topic_id: &self.fork_topic_id,
            fork_section_id: &self.fork_section_id,
            linked_by_id: &self.linked_by_id,
            linked_at_ms: self.linked_at_ms,
        })?;
        verify_hybrid_signature(
            &self.linked_by_keys,
            FORK_CONTINUATION_SIG_DOMAIN,
            &payload,
            &self.signature,
        )
    }
}

/// Author-only mutation applied to an archived pre-fork topic or reply **only
/// inside this fork** (never mutating the origin forum).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum ForkOverlayKind {
    EditTopic { title: String, body: String },
    DeleteTopic,
    EditPost { text: String },
    DeletePost,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ForkPostOverlayV1 {
    pub origin_topic_id: [u8; 32],
    /// `None` targets the archived topic OP; `Some(post_id)` targets an archived reply.
    pub origin_post_id: Option<[u8; 32]>,
    pub author_keys: VerifyingKeySet,
    pub author_id: [u8; 32],
    pub revision: u32,
    pub updated_at_ms: i64,
    pub kind: ForkOverlayKind,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct OverlaySigningPayload<'a> {
    fork_owner: &'a [u8; 32],
    origin_topic_id: &'a [u8; 32],
    origin_post_id: &'a Option<[u8; 32]>,
    author_id: &'a [u8; 32],
    revision: u32,
    updated_at_ms: i64,
    kind: &'a ForkOverlayKind,
}

impl ForkPostOverlayV1 {
    pub fn sign(
        params: &ForkParametersV1,
        origin_topic_id: [u8; 32],
        origin_post_id: Option<[u8; 32]>,
        author_keys: VerifyingKeySet,
        author_sk: &SigningKeySet,
        revision: u32,
        updated_at_ms: i64,
        kind: ForkOverlayKind,
    ) -> Result<Self, String> {
        let author_id = fork_key_set_id(&author_keys);
        let payload = cbor_bytes(&OverlaySigningPayload {
            fork_owner: &params.fork_owner,
            origin_topic_id: &origin_topic_id,
            origin_post_id: &origin_post_id,
            author_id: &author_id,
            revision,
            updated_at_ms,
            kind: &kind,
        })?;
        let signature = author_sk
            .sign(FORK_OVERLAY_SIG_DOMAIN, &payload)
            .map_err(|e| format!("failed to sign fork post overlay: {e:?}"))?;
        Ok(Self {
            origin_topic_id,
            origin_post_id,
            author_keys,
            author_id,
            revision,
            updated_at_ms,
            kind,
            signature,
        })
    }

    pub fn target_key(&self) -> ([u8; 32], Option<[u8; 32]>) {
        (self.origin_topic_id, self.origin_post_id)
    }

    pub fn verify(&self, params: &ForkParametersV1, genesis: &ForkGenesisV1) -> Result<(), String> {
        if self.revision == 0 {
            return Err("overlay revision must be >= 1".to_string());
        }
        if self.updated_at_ms < genesis.fork_timestamp_ms.saturating_sub(86_400_000)
            || self.updated_at_ms > MAX_TIMESTAMP_MS
        {
            return Err("overlay timestamp out of bounds".to_string());
        }
        if fork_key_set_id(&self.author_keys) != self.author_id {
            return Err("overlay author_keys does not match author_id".to_string());
        }
        let topic = genesis
            .archived_topic(&self.origin_topic_id)
            .ok_or_else(|| "overlay targets unknown archived topic".to_string())?;
        match (&self.origin_post_id, &self.kind) {
            (None, ForkOverlayKind::EditTopic { title, body }) => {
                if topic.author_id != self.author_id {
                    return Err("only the original topic author can edit it on the fork".to_string());
                }
                if title.trim().is_empty() || title.len() > MAX_TOPIC_TITLE_BYTES {
                    return Err("overlay topic title is empty or exceeds limit".to_string());
                }
                if body.len() > MAX_TOPIC_BODY_BYTES {
                    return Err("overlay topic body exceeds limit".to_string());
                }
            }
            (None, ForkOverlayKind::DeleteTopic) => {
                if topic.author_id != self.author_id {
                    return Err("only the original topic author can delete it on the fork".to_string());
                }
            }
            (Some(pid), ForkOverlayKind::EditPost { text }) => {
                let post = topic
                    .replies
                    .iter()
                    .find(|r| &r.origin_post_id == pid)
                    .ok_or_else(|| "overlay targets unknown archived reply".to_string())?;
                if post.author_id != self.author_id {
                    return Err("only the original reply author can edit it on the fork".to_string());
                }
                if text.trim().is_empty() || text.len() > MAX_REPLY_TEXT_BYTES {
                    return Err("overlay reply text is empty or exceeds limit".to_string());
                }
            }
            (Some(pid), ForkOverlayKind::DeletePost) => {
                let post = topic
                    .replies
                    .iter()
                    .find(|r| &r.origin_post_id == pid)
                    .ok_or_else(|| "overlay targets unknown archived reply".to_string())?;
                if post.author_id != self.author_id {
                    return Err("only the original reply author can delete it on the fork".to_string());
                }
            }
            _ => {
                return Err("overlay kind does not match target (topic vs reply)".to_string());
            }
        }
        let payload = cbor_bytes(&OverlaySigningPayload {
            fork_owner: &params.fork_owner,
            origin_topic_id: &self.origin_topic_id,
            origin_post_id: &self.origin_post_id,
            author_id: &self.author_id,
            revision: self.revision,
            updated_at_ms: self.updated_at_ms,
            kind: &self.kind,
        })?;
        verify_hybrid_signature(
            &self.author_keys,
            FORK_OVERLAY_SIG_DOMAIN,
            &payload,
            &self.signature,
        )
    }
}

/// Full replicated CRDT state of a board's fork manifest contract.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkStateV1 {
    pub genesis: Option<AuthorizedForkGenesisV1>,
    #[serde(default)]
    pub claims: Vec<ForkMemberClaimV1>,
    #[serde(default)]
    pub continuations: Vec<ForkTopicContinuationV1>,
    #[serde(default)]
    pub overlays: Vec<ForkPostOverlayV1>,
}

/// Incremental delta for [`ForkStateV1`].
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkDeltaV1 {
    pub genesis: Option<AuthorizedForkGenesisV1>,
    #[serde(default)]
    pub claims: Vec<ForkMemberClaimV1>,
    #[serde(default)]
    pub continuations: Vec<ForkTopicContinuationV1>,
    #[serde(default)]
    pub overlays: Vec<ForkPostOverlayV1>,
}

impl ForkDeltaV1 {
    pub fn is_empty(&self) -> bool {
        self.genesis.is_none()
            && self.claims.is_empty()
            && self.continuations.is_empty()
            && self.overlays.is_empty()
    }
}

/// Compact summary for Freenet anti-entropy synchronization.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkSummaryV1 {
    pub genesis_hash: Option<[u8; 32]>,
    /// `(member_id, claimed_at_ms, sig_hash_prefix)`
    #[serde(default)]
    pub claims: Vec<([u8; 32], i64, [u8; 8])>,
    /// `(origin_topic_id, fork_topic_id, linked_at_ms)`
    #[serde(default)]
    pub continuations: Vec<([u8; 32], [u8; 32], i64)>,
    /// `(origin_topic_id, origin_post_id, revision, updated_at_ms, sig_hash_prefix)`
    #[serde(default)]
    pub overlays: Vec<([u8; 32], Option<[u8; 32]>, u32, i64, [u8; 8])>,
}

fn sig_prefix(sig: &SignatureSet) -> [u8; 8] {
    let h = blake3_cbor(sig);
    let mut out = [0u8; 8];
    out.copy_from_slice(&h[..8]);
    out
}

fn claim_beats(candidate: &ForkMemberClaimV1, current: &ForkMemberClaimV1) -> bool {
    let cand_key = (candidate.claimed_at_ms, std::cmp::Reverse(blake3_cbor(&candidate.signature)));
    let curr_key = (current.claimed_at_ms, std::cmp::Reverse(blake3_cbor(&current.signature)));
    cand_key > curr_key
}

fn continuation_beats(
    candidate: &ForkTopicContinuationV1,
    current: &ForkTopicContinuationV1,
) -> bool {
    let cand_key = (
        candidate.linked_at_ms,
        candidate.fork_topic_id,
        blake3_cbor(&candidate.signature),
    );
    let curr_key = (
        current.linked_at_ms,
        current.fork_topic_id,
        blake3_cbor(&current.signature),
    );
    cand_key < curr_key
}

fn overlay_beats(candidate: &ForkPostOverlayV1, current: &ForkPostOverlayV1) -> bool {
    let cand_key = (
        candidate.revision,
        candidate.updated_at_ms,
        std::cmp::Reverse(blake3_cbor(&candidate.signature)),
    );
    let curr_key = (
        current.revision,
        current.updated_at_ms,
        std::cmp::Reverse(blake3_cbor(&current.signature)),
    );
    cand_key > curr_key
}

impl ForkStateV1 {
    pub fn is_empty(&self) -> bool {
        self.genesis.is_none()
            && self.claims.is_empty()
            && self.continuations.is_empty()
            && self.overlays.is_empty()
    }

    pub fn verify(&self, params: &ForkParametersV1) -> Result<(), String> {
        params.verify()?;
        let Some(auth_genesis) = &self.genesis else {
            if !self.claims.is_empty()
                || !self.continuations.is_empty()
                || !self.overlays.is_empty()
            {
                return Err("fork state has records without genesis".to_string());
            }
            return Ok(());
        };
        auth_genesis.verify(params)?;
        let genesis = &auth_genesis.genesis;

        if self.claims.len() > MAX_INHERITED_MEMBERS {
            return Err("claims exceed cap".to_string());
        }
        let mut seen_claims = HashSet::with_capacity(self.claims.len());
        for c in &self.claims {
            c.verify(params, genesis)?;
            if !seen_claims.insert(c.member_id) {
                return Err("duplicate member_id in claims".to_string());
            }
        }

        if self.continuations.len() > MAX_CONTINUATIONS {
            return Err("continuations exceed cap".to_string());
        }
        let mut seen_conts = HashSet::with_capacity(self.continuations.len());
        for cont in &self.continuations {
            cont.verify(params, genesis)?;
            if !seen_conts.insert(cont.origin_topic_id) {
                return Err("duplicate origin_topic_id in continuations".to_string());
            }
        }

        if self.overlays.len() > MAX_POST_OVERLAYS {
            return Err("overlays exceed cap".to_string());
        }
        let mut seen_overlays = HashSet::with_capacity(self.overlays.len());
        for ov in &self.overlays {
            ov.verify(params, genesis)?;
            if !seen_overlays.insert(ov.target_key()) {
                return Err("duplicate target in overlays".to_string());
            }
        }

        let encoded = cbor_bytes(self)?;
        if encoded.len() > MAX_FORK_STATE_BYTES {
            return Err(format!(
                "fork state exceeds {} byte cap ({} bytes)",
                MAX_FORK_STATE_BYTES,
                encoded.len()
            ));
        }
        Ok(())
    }

    fn canonicalize_and_prune(&mut self) {
        self.claims.sort_by(|a, b| a.member_id.cmp(&b.member_id));
        self.continuations
            .sort_by(|a, b| a.origin_topic_id.cmp(&b.origin_topic_id));
        if self.overlays.len() > MAX_POST_OVERLAYS {
            // Deterministic eviction: retain highest updated_at_ms (tie-break by target_key).
            self.overlays.sort_by(|a, b| {
                (b.updated_at_ms, b.target_key()).cmp(&(a.updated_at_ms, a.target_key()))
            });
            self.overlays.truncate(MAX_POST_OVERLAYS);
        }
        self.overlays
            .sort_by(|a, b| a.target_key().cmp(&b.target_key()));
    }

    pub fn apply_delta(
        &mut self,
        params: &ForkParametersV1,
        delta: &ForkDeltaV1,
    ) -> Result<bool, String> {
        params.verify()?;
        if delta.is_empty() {
            return Ok(false);
        }

        let mut next = self.clone();

        // 1. Write-once genesis merge (deterministic hash tie-break only on concurrent creation race).
        if let Some(inc_gen) = &delta.genesis {
            inc_gen.verify(params)?;
            match &next.genesis {
                None => {
                    next.genesis = Some(inc_gen.clone());
                }
                Some(existing) if existing == inc_gen => {}
                Some(existing) => {
                    if blake3_cbor(&inc_gen.genesis) < blake3_cbor(&existing.genesis) {
                        next.genesis = Some(inc_gen.clone());
                        // Re-filter existing child records against winning genesis
                        let g = &inc_gen.genesis;
                        next.claims.retain(|c| c.verify(params, g).is_ok());
                        next.continuations.retain(|c| c.verify(params, g).is_ok());
                        next.overlays.retain(|o| o.verify(params, g).is_ok());
                    }
                }
            }
        }

        let Some(active_genesis) = next.genesis.as_ref().map(|g| g.genesis.clone()) else {
            return Err("cannot apply fork claims/continuations/overlays before genesis".to_string());
        };

        // 2. Claims merge
        let mut claim_map: BTreeMap<[u8; 32], ForkMemberClaimV1> = next
            .claims
            .into_iter()
            .map(|c| (c.member_id, c))
            .collect();
        for inc in &delta.claims {
            inc.verify(params, &active_genesis)?;
            match claim_map.get(&inc.member_id) {
                None => {
                    claim_map.insert(inc.member_id, inc.clone());
                }
                Some(curr) if claim_beats(inc, curr) => {
                    claim_map.insert(inc.member_id, inc.clone());
                }
                _ => {}
            }
        }
        next.claims = claim_map.into_values().collect();

        // 3. Continuations merge
        let mut cont_map: BTreeMap<[u8; 32], ForkTopicContinuationV1> = next
            .continuations
            .into_iter()
            .map(|c| (c.origin_topic_id, c))
            .collect();
        for inc in &delta.continuations {
            inc.verify(params, &active_genesis)?;
            match cont_map.get(&inc.origin_topic_id) {
                None => {
                    cont_map.insert(inc.origin_topic_id, inc.clone());
                }
                Some(curr) if continuation_beats(inc, curr) => {
                    cont_map.insert(inc.origin_topic_id, inc.clone());
                }
                _ => {}
            }
        }
        next.continuations = cont_map.into_values().collect();

        // 4. Overlays merge
        let mut ov_map: BTreeMap<([u8; 32], Option<[u8; 32]>), ForkPostOverlayV1> = next
            .overlays
            .into_iter()
            .map(|o| (o.target_key(), o))
            .collect();
        for inc in &delta.overlays {
            inc.verify(params, &active_genesis)?;
            let key = inc.target_key();
            match ov_map.get(&key) {
                None => {
                    ov_map.insert(key, inc.clone());
                }
                Some(curr) if overlay_beats(inc, curr) => {
                    ov_map.insert(key, inc.clone());
                }
                _ => {}
            }
        }
        next.overlays = ov_map.into_values().collect();

        next.canonicalize_and_prune();

        let encoded = cbor_bytes(&next)?;
        if encoded.len() > MAX_FORK_STATE_BYTES {
            return Err(format!(
                "merged fork state exceeds {} byte cap ({} bytes)",
                MAX_FORK_STATE_BYTES,
                encoded.len()
            ));
        }

        let changed = next != *self;
        *self = next;
        Ok(changed)
    }

    pub fn merge_state(
        &mut self,
        params: &ForkParametersV1,
        other: &ForkStateV1,
    ) -> Result<bool, String> {
        if other.is_empty() {
            return Ok(false);
        }
        other.verify(params)?;
        let delta = ForkDeltaV1 {
            genesis: other.genesis.clone(),
            claims: other.claims.clone(),
            continuations: other.continuations.clone(),
            overlays: other.overlays.clone(),
        };
        self.apply_delta(params, &delta)
    }

    pub fn summarize(&self) -> ForkSummaryV1 {
        ForkSummaryV1 {
            genesis_hash: self.genesis.as_ref().map(|g| blake3_cbor(&g.genesis)),
            claims: self
                .claims
                .iter()
                .map(|c| (c.member_id, c.claimed_at_ms, sig_prefix(&c.signature)))
                .collect(),
            continuations: self
                .continuations
                .iter()
                .map(|c| (c.origin_topic_id, c.fork_topic_id, c.linked_at_ms))
                .collect(),
            overlays: self
                .overlays
                .iter()
                .map(|o| {
                    (
                        o.origin_topic_id,
                        o.origin_post_id,
                        o.revision,
                        o.updated_at_ms,
                        sig_prefix(&o.signature),
                    )
                })
                .collect(),
        }
    }

    pub fn delta_against(&self, summary: &ForkSummaryV1) -> Option<ForkDeltaV1> {
        let mut delta = ForkDeltaV1::default();

        if let Some(auth_gen) = &self.genesis {
            let my_hash = blake3_cbor(&auth_gen.genesis);
            if summary.genesis_hash != Some(my_hash) {
                delta.genesis = Some(auth_gen.clone());
            }
        }

        let peer_claims: BTreeMap<[u8; 32], (i64, [u8; 8])> = summary
            .claims
            .iter()
            .map(|&(id, ts, sp)| (id, (ts, sp)))
            .collect();
        for c in &self.claims {
            let mine = (c.claimed_at_ms, sig_prefix(&c.signature));
            if peer_claims.get(&c.member_id) != Some(&mine) {
                delta.claims.push(c.clone());
            }
        }

        let peer_conts: BTreeMap<[u8; 32], ([u8; 32], i64)> = summary
            .continuations
            .iter()
            .map(|&(orig, fork_id, ts)| (orig, (fork_id, ts)))
            .collect();
        for cont in &self.continuations {
            let mine = (cont.fork_topic_id, cont.linked_at_ms);
            if peer_conts.get(&cont.origin_topic_id) != Some(&mine) {
                delta.continuations.push(cont.clone());
            }
        }

        let peer_overlays: BTreeMap<([u8; 32], Option<[u8; 32]>), (u32, i64, [u8; 8])> = summary
            .overlays
            .iter()
            .map(|&(tid, pid, rev, ts, sp)| ((tid, pid), (rev, ts, sp)))
            .collect();
        for ov in &self.overlays {
            let mine = (ov.revision, ov.updated_at_ms, sig_prefix(&ov.signature));
            if peer_overlays.get(&ov.target_key()) != Some(&mine) {
                delta.overlays.push(ov.clone());
            }
        }

        if delta.is_empty() {
            None
        } else {
            Some(delta)
        }
    }

    pub fn has_claimed(&self, member_id: &[u8; 32]) -> bool {
        self.claims.iter().any(|c| &c.member_id == member_id)
    }

    pub fn continuation_for(&self, origin_topic_id: &[u8; 32]) -> Option<&ForkTopicContinuationV1> {
        self.continuations
            .iter()
            .find(|c| &c.origin_topic_id == origin_topic_id)
    }

    pub fn continuation_by_fork_topic(
        &self,
        fork_topic_id: &[u8; 32],
    ) -> Option<&ForkTopicContinuationV1> {
        self.continuations
            .iter()
            .find(|c| &c.fork_topic_id == fork_topic_id)
    }

    pub fn overlay_for(
        &self,
        origin_topic_id: &[u8; 32],
        origin_post_id: Option<[u8; 32]>,
    ) -> Option<&ForkPostOverlayV1> {
        self.overlays
            .iter()
            .find(|o| &o.origin_topic_id == origin_topic_id && o.origin_post_id == origin_post_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sk(seed: u8) -> SigningKeySet {
        SigningKeySet::from_seed(&[seed; 32], HYBRID_DEFAULT).expect("signing key")
    }

    fn sample_setup() -> (
        ForkParametersV1,
        SigningKeySet,
        SigningKeySet,
        SigningKeySet,
        ForkGenesisV1,
    ) {
        let fork_owner_sk = test_sk(1);
        let origin_owner_sk = test_sk(2);
        let marco_sk = test_sk(3);

        let fork_owner = fork_key_set_id(&fork_owner_sk.verifying_keys());
        let origin_owner = fork_key_set_id(&origin_owner_sk.verifying_keys());
        let marco_id = fork_key_set_id(&marco_sk.verifying_keys());

        let params = ForkParametersV1::new(fork_owner);
        let genesis = ForkGenesisV1 {
            origin_board_id: origin_owner,
            origin_board_name: "Origin Plaza".to_string(),
            origin_owner_id: origin_owner,
            origin_owner_name: "Alice".to_string(),
            fork_timestamp_ms: 1_750_000_000_000,
            inherited_members: vec![
                InheritedMemberV1 {
                    member_id: origin_owner,
                    nickname: "Alice".to_string(),
                    was_owner: true,
                    topic_count: 1,
                    reply_count: 0,
                },
                InheritedMemberV1 {
                    member_id: marco_id,
                    nickname: "Marco".to_string(),
                    was_owner: false,
                    topic_count: 1,
                    reply_count: 1,
                },
            ],
            inherited_sections: vec![InheritedSectionV1 {
                origin_section_id: [10u8; 32],
                fork_section_id: [20u8; 32],
                name: "General".to_string(),
                description: "Main discussion".to_string(),
            }],
            archived_topics: vec![InheritedTopicSnapshotV1 {
                origin_topic_id: [30u8; 32],
                fork_section_id: [20u8; 32],
                author_id: marco_id,
                author_name: "Marco".to_string(),
                title: "Original Topic".to_string(),
                body: "Hello from Forum A".to_string(),
                created_at_ms: 1_749_999_000_000,
                last_activity_ms: 1_749_999_500_000,
                edited: false,
                replies: vec![ArchivedPostV1 {
                    origin_post_id: [31u8; 32],
                    author_id: marco_id,
                    author_name: "Marco".to_string(),
                    created_at_ms: 1_749_999_500_000,
                    text: "Marco's archived reply".to_string(),
                    edited: false,
                }],
            }],
            claim_invite_code: Some("invite-test-code".to_string()),
        };

        (params, fork_owner_sk, origin_owner_sk, marco_sk, genesis)
    }

    #[test]
    fn genesis_is_verified_and_write_once_immutable() {
        let (params, fork_owner_sk, _, _, genesis) = sample_setup();
        let auth1 = AuthorizedForkGenesisV1::sign(
            &params,
            genesis.clone(),
            fork_owner_sk.verifying_keys(),
            &fork_owner_sk,
        )
        .expect("sign genesis");

        let mut alt = genesis.clone();
        alt.origin_board_name = "Tampered Origin Name".to_string();
        let auth2 = AuthorizedForkGenesisV1::sign(
            &params,
            alt,
            fork_owner_sk.verifying_keys(),
            &fork_owner_sk,
        )
        .expect("sign alt genesis");

        let mut s_ab = ForkStateV1::default();
        s_ab.apply_delta(
            &params,
            &ForkDeltaV1 {
                genesis: Some(auth1.clone()),
                ..Default::default()
            },
        )
        .expect("apply 1");
        s_ab.apply_delta(
            &params,
            &ForkDeltaV1 {
                genesis: Some(auth2.clone()),
                ..Default::default()
            },
        )
        .expect("apply 2");

        let mut s_ba = ForkStateV1::default();
        s_ba.apply_delta(
            &params,
            &ForkDeltaV1 {
                genesis: Some(auth2),
                ..Default::default()
            },
        )
        .expect("apply 2");
        s_ba.apply_delta(
            &params,
            &ForkDeltaV1 {
                genesis: Some(auth1),
                ..Default::default()
            },
        )
        .expect("apply 1");

        // Commutative & deterministic write-once convergence regardless of order.
        assert_eq!(s_ab, s_ba);
        s_ab.verify(&params).expect("valid");
    }

    #[test]
    fn inherited_member_claim_and_author_only_overlay() {
        let (params, fork_owner_sk, origin_owner_sk, marco_sk, genesis) = sample_setup();
        let auth_gen = AuthorizedForkGenesisV1::sign(
            &params,
            genesis.clone(),
            fork_owner_sk.verifying_keys(),
            &fork_owner_sk,
        )
        .expect("sign genesis");

        let mut state = ForkStateV1::default();
        state
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    genesis: Some(auth_gen),
                    ..Default::default()
                },
            )
            .expect("apply genesis");

        // Outsider cannot claim
        let outsider_sk = test_sk(99);
        let bad_claim = ForkMemberClaimV1::sign(
            &params,
            genesis.origin_board_id,
            outsider_sk.verifying_keys(),
            &outsider_sk,
            1_750_000_010_000,
            "Mallory".to_string(),
        )
        .expect("sign bad claim");
        assert!(state
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    claims: vec![bad_claim],
                    ..Default::default()
                },
            )
            .is_err());

        // Marco (inherited member) can claim in 1 click
        let marco_claim = ForkMemberClaimV1::sign(
            &params,
            genesis.origin_board_id,
            marco_sk.verifying_keys(),
            &marco_sk,
            1_750_000_010_000,
            "Marco".to_string(),
        )
        .expect("sign marco claim");
        state
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    claims: vec![marco_claim],
                    ..Default::default()
                },
            )
            .expect("marco claim accepted");
        assert!(state.has_claimed(&fork_key_set_id(&marco_sk.verifying_keys())));

        // Even the fork owner CANNOT forge an edit to Marco's pre-fork topic!
        let forged_edit = ForkPostOverlayV1::sign(
            &params,
            [30u8; 32],
            None,
            fork_owner_sk.verifying_keys(),
            &fork_owner_sk,
            1,
            1_750_000_020_000,
            ForkOverlayKind::EditTopic {
                title: "Forged".to_string(),
                body: "Forged body".to_string(),
            },
        )
        .expect("sign forged");
        assert!(state
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    overlays: vec![forged_edit],
                    ..Default::default()
                },
            )
            .is_err());

        // Original owner Alice also CANNOT edit Marco's pre-fork reply!
        let alice_forged = ForkPostOverlayV1::sign(
            &params,
            [30u8; 32],
            Some([31u8; 32]),
            origin_owner_sk.verifying_keys(),
            &origin_owner_sk,
            1,
            1_750_000_020_000,
            ForkOverlayKind::DeletePost,
        )
        .expect("sign alice forged");
        assert!(state
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    overlays: vec![alice_forged],
                    ..Default::default()
                },
            )
            .is_err());

        // Marco CAN edit his own pre-fork reply ONLY on the fork!
        let marco_edit = ForkPostOverlayV1::sign(
            &params,
            [30u8; 32],
            Some([31u8; 32]),
            marco_sk.verifying_keys(),
            &marco_sk,
            1,
            1_750_000_030_000,
            ForkOverlayKind::EditPost {
                text: "Updated by Marco on the fork!".to_string(),
            },
        )
        .expect("sign marco edit");
        state
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    overlays: vec![marco_edit],
                    ..Default::default()
                },
            )
            .expect("marco edit accepted");
        assert!(state.overlay_for(&[30u8; 32], Some([31u8; 32])).is_some());
    }

    #[test]
    fn merge_is_commutative_idempotent_and_delta_converges() {
        let (params, fork_owner_sk, origin_owner_sk, marco_sk, genesis) = sample_setup();
        let auth_gen = AuthorizedForkGenesisV1::sign(
            &params,
            genesis.clone(),
            fork_owner_sk.verifying_keys(),
            &fork_owner_sk,
        )
        .expect("sign genesis");

        let claim_alice = ForkMemberClaimV1::sign(
            &params,
            genesis.origin_board_id,
            origin_owner_sk.verifying_keys(),
            &origin_owner_sk,
            1_750_000_005_000,
            "Alice".to_string(),
        )
        .unwrap();
        let claim_marco = ForkMemberClaimV1::sign(
            &params,
            genesis.origin_board_id,
            marco_sk.verifying_keys(),
            &marco_sk,
            1_750_000_006_000,
            "Marco".to_string(),
        )
        .unwrap();
        let cont1 = ForkTopicContinuationV1::sign(
            &params,
            [30u8; 32],
            [51u8; 32],
            [20u8; 32],
            fork_owner_sk.verifying_keys(),
            &fork_owner_sk,
            1_750_000_010_000,
        )
        .unwrap();
        let cont2 = ForkTopicContinuationV1::sign(
            &params,
            [30u8; 32],
            [52u8; 32],
            [20u8; 32],
            marco_sk.verifying_keys(),
            &marco_sk,
            1_750_000_012_000,
        )
        .unwrap();

        let mut peer_a = ForkStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    genesis: Some(auth_gen.clone()),
                    claims: vec![claim_alice],
                    continuations: vec![cont1],
                    overlays: vec![],
                },
            )
            .unwrap();

        let mut peer_b = ForkStateV1::default();
        peer_b
            .apply_delta(
                &params,
                &ForkDeltaV1 {
                    genesis: Some(auth_gen),
                    claims: vec![claim_marco],
                    continuations: vec![cont2],
                    overlays: vec![],
                },
            )
            .unwrap();

        // Sync via summary + delta in both orders
        let d_a_to_b = peer_a.delta_against(&peer_b.summarize()).expect("delta");
        let d_b_to_a = peer_b.delta_against(&peer_a.summarize()).expect("delta");

        let mut merged_ab = peer_a.clone();
        merged_ab.apply_delta(&params, &d_b_to_a).unwrap();

        let mut merged_ba = peer_b.clone();
        merged_ba.apply_delta(&params, &d_a_to_b).unwrap();

        assert_eq!(merged_ab, merged_ba);
        // Earliest continuation wins deterministically
        assert_eq!(
            merged_ab.continuation_for(&[30u8; 32]).unwrap().fork_topic_id,
            [51u8; 32]
        );
        // Idempotent
        let snapshot = merged_ab.clone();
        assert!(!merged_ab.merge_state(&params, &snapshot).unwrap());
        assert!(merged_ab.delta_against(&merged_ba.summarize()).is_none());
    }

    #[test]
    fn self_fork_is_rejected() {
        let (params, fork_owner_sk, _, _, mut genesis) = sample_setup();
        genesis.origin_board_id = params.fork_owner;
        assert!(AuthorizedForkGenesisV1::sign(
            &params,
            genesis,
            fork_owner_sk.verifying_keys(),
            &fork_owner_sk
        )
        .is_err());
    }
}
