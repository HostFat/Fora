//! Isolated CRDT core for contract-enforced ephemeral forums, sections, and
//! individual topics (`fora-ephemeral-contract`).
//!
//! Uses a single WASM contract with two immutable parameter scopes:
//! 1. `EphemeralScopeV1::Board { board_owner }`:
//!    - Owner/admin-signed forum & per-section ephemeral policies (`default_ttl_ms`,
//!      `max_ttl_ms`, `mode`, `keep_op_forever`, `allow_author_opt_in`).
//!    - Board registry of active ephemeral topics with deterministic expiration pruning.
//! 2. `EphemeralScopeV1::Topic { board_owner, topic_id, ttl_ms, mode, keep_op_forever }`:
//!    - Immutable contract-enforced TTL rules baked into the contract parameters!
//!    - Supports all 3 modes:
//!      - `TopicFromCreation`: entire topic expires `ttl_ms` after OP creation.
//!      - `TopicFromInactivity`: entire topic expires `ttl_ms` after last activity.
//!      - `PerMessage`: each reply expires `ttl_ms` after its creation; if
//!        `keep_op_forever == false` (default), the OP also expires after `ttl_ms`
//!        of total inactivity; if `keep_op_forever == true`, the OP stays forever!
//!    - Deterministic monotonic clock (`clock_ms`) advanced only by signed posts
//!      or owner/OP-signed cleanup ticks so outsiders can never jump the clock.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL_VERSION: u16 = 1;
pub const IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-identity";
pub const POLICY_SIG_DOMAIN: &[u8] = b"fora-v1-ephemeral-policy";
pub const REG_SIG_DOMAIN: &[u8] = b"fora-v1-ephemeral-reg";
pub const OP_SIG_DOMAIN: &[u8] = b"fora-v1-ephemeral-op";
pub const REPLY_SIG_DOMAIN: &[u8] = b"fora-v1-ephemeral-reply";
pub const TICK_SIG_DOMAIN: &[u8] = b"fora-v1-ephemeral-tick";

pub const MIN_TTL_MS: i64 = 60 * 60 * 1000; // 1 hour
pub const MAX_TTL_MS: i64 = 365 * 24 * 60 * 60 * 1000; // 365 days
pub const MAX_POLICIES: usize = 128;
pub const MAX_REGISTRY_TOPICS: usize = 512;
pub const MAX_REPLIES_PER_TOPIC: usize = 500;
pub const MAX_STATE_BYTES: usize = 1024 * 1024;
pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_BODY_BYTES: usize = 32 * 1024;

pub fn identity_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(IDENTITY_KEY_DOMAIN, keys).expect("static domain")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EphemeralModeV1 {
    /// Whole topic expires `ttl_ms` after OP creation.
    TopicFromCreation,
    /// Whole topic expires `ttl_ms` after the last reply (or OP creation).
    TopicFromInactivity,
    /// Each reply expires `ttl_ms` after creation; OP expires after `ttl_ms` of
    /// total inactivity unless `keep_op_forever == true`.
    PerMessage,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EphemeralScopeV1 {
    Board {
        board_owner: [u8; 32],
    },
    Topic {
        board_owner: [u8; 32],
        topic_id: [u8; 32],
        ttl_ms: i64,
        mode: EphemeralModeV1,
        #[serde(default)]
        keep_op_forever: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralParametersV1 {
    pub protocol_version: u16,
    pub scope: EphemeralScopeV1,
}

impl EphemeralParametersV1 {
    pub fn board(board_owner: [u8; 32]) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            scope: EphemeralScopeV1::Board { board_owner },
        }
    }

    pub fn topic(
        board_owner: [u8; 32],
        topic_id: [u8; 32],
        ttl_ms: i64,
        mode: EphemeralModeV1,
        keep_op_forever: bool,
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            scope: EphemeralScopeV1::Topic {
                board_owner,
                topic_id,
                ttl_ms,
                mode,
                keep_op_forever,
            },
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported ephemeral protocol version {}",
                self.protocol_version
            ));
        }
        if let EphemeralScopeV1::Topic { ttl_ms, .. } = self.scope {
            if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl_ms) {
                return Err("ephemeral ttl_ms out of allowed bounds".to_string());
            }
        }
        Ok(())
    }
}

/// Text payload that can be plaintext (public forum) or AES-GCM sealed (private forum).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EphemeralTextV1 {
    Public(String),
    Sealed {
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
        nonce: [u8; 12],
        secret_version: u32,
    },
}

impl EphemeralTextV1 {
    pub fn byte_len(&self) -> usize {
        match self {
            Self::Public(s) => s.len(),
            Self::Sealed { ciphertext, .. } => ciphertext.len(),
        }
    }
}

#[derive(Serialize)]
struct PolicyToSign {
    board_owner: [u8; 32],
    section_id: Option<[u8; 32]>,
    enabled: bool,
    default_ttl_ms: Option<i64>,
    max_ttl_ms: Option<i64>,
    mode: EphemeralModeV1,
    keep_op_forever: bool,
    allow_author_opt_in: bool,
    revision: u64,
    updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralPolicyRecordV1 {
    /// `None` = board-wide policy; `Some(id)` = section-specific policy override.
    pub section_id: Option<[u8; 32]>,
    pub enabled: bool,
    pub default_ttl_ms: Option<i64>,
    pub max_ttl_ms: Option<i64>,
    pub mode: EphemeralModeV1,
    #[serde(default)]
    pub keep_op_forever: bool,
    #[serde(default)]
    pub allow_author_opt_in: bool,
    pub revision: u64,
    pub updated_at_ms: i64,
    pub signer_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl EphemeralPolicyRecordV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        board_owner: [u8; 32],
        section_id: Option<[u8; 32]>,
        enabled: bool,
        default_ttl_ms: Option<i64>,
        max_ttl_ms: Option<i64>,
        mode: EphemeralModeV1,
        keep_op_forever: bool,
        allow_author_opt_in: bool,
        revision: u64,
        updated_at_ms: i64,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let to_sign = PolicyToSign {
            board_owner,
            section_id,
            enabled,
            default_ttl_ms,
            max_ttl_ms,
            mode,
            keep_op_forever,
            allow_author_opt_in,
            revision,
            updated_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let signature = signer_sk
            .sign(POLICY_SIG_DOMAIN, &msg)
            .map_err(|e| format!("policy sign failed: {e:?}"))?;
        let rec = Self {
            section_id,
            enabled,
            default_ttl_ms,
            max_ttl_ms,
            mode,
            keep_op_forever,
            allow_author_opt_in,
            revision,
            updated_at_ms,
            signer_keys,
            signature,
        };
        rec.verify(board_owner)?;
        Ok(rec)
    }

    pub fn signer_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.signer_keys)
    }

    pub fn verify(&self, board_owner: [u8; 32]) -> Result<(), String> {
        if let Some(ttl) = self.default_ttl_ms {
            if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl) {
                return Err("policy default_ttl_ms out of bounds".to_string());
            }
        }
        if let Some(max_ttl) = self.max_ttl_ms {
            if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&max_ttl) {
                return Err("policy max_ttl_ms out of bounds".to_string());
            }
        }
        let to_sign = PolicyToSign {
            board_owner,
            section_id: self.section_id,
            enabled: self.enabled,
            default_ttl_ms: self.default_ttl_ms,
            max_ttl_ms: self.max_ttl_ms,
            mode: self.mode,
            keep_op_forever: self.keep_op_forever,
            allow_author_opt_in: self.allow_author_opt_in,
            revision: self.revision,
            updated_at_ms: self.updated_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.signer_keys
            .verify_exact(HYBRID_DEFAULT, POLICY_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid policy signature: {e:?}"))?;
        Ok(())
    }
}

#[derive(Serialize)]
struct RegEntryToSign<'a> {
    board_owner: [u8; 32],
    topic_id: [u8; 32],
    section_id: Option<[u8; 32]>,
    ttl_ms: i64,
    mode: EphemeralModeV1,
    keep_op_forever: bool,
    title: &'a EphemeralTextV1,
    created_at_ms: i64,
    last_activity_ms: i64,
    reply_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralTopicRegEntryV1 {
    pub topic_id: [u8; 32],
    pub section_id: Option<[u8; 32]>,
    pub author_id: [u8; 32],
    pub ttl_ms: i64,
    pub mode: EphemeralModeV1,
    #[serde(default)]
    pub keep_op_forever: bool,
    pub title: EphemeralTextV1,
    pub created_at_ms: i64,
    pub last_activity_ms: i64,
    pub reply_count: u32,
    pub signer_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl EphemeralTopicRegEntryV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        board_owner: [u8; 32],
        topic_id: [u8; 32],
        section_id: Option<[u8; 32]>,
        ttl_ms: i64,
        mode: EphemeralModeV1,
        keep_op_forever: bool,
        title: EphemeralTextV1,
        created_at_ms: i64,
        last_activity_ms: i64,
        reply_count: u32,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let author_id = identity_key_set_id(&signer_keys);
        let to_sign = RegEntryToSign {
            board_owner,
            topic_id,
            section_id,
            ttl_ms,
            mode,
            keep_op_forever,
            title: &title,
            created_at_ms,
            last_activity_ms,
            reply_count,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let signature = signer_sk
            .sign(REG_SIG_DOMAIN, &msg)
            .map_err(|e| format!("reg entry sign failed: {e:?}"))?;
        let entry = Self {
            topic_id,
            section_id,
            author_id,
            ttl_ms,
            mode,
            keep_op_forever,
            title,
            created_at_ms,
            last_activity_ms,
            reply_count,
            signer_keys,
            signature,
        };
        entry.verify(board_owner)?;
        Ok(entry)
    }

    pub fn verify(&self, board_owner: [u8; 32]) -> Result<(), String> {
        if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&self.ttl_ms) {
            return Err("reg entry ttl_ms out of bounds".to_string());
        }
        if self.title.byte_len() > MAX_TITLE_BYTES {
            return Err("reg entry title too large".to_string());
        }
        if identity_key_set_id(&self.signer_keys) != self.author_id {
            return Err("reg entry signer_keys mismatch".to_string());
        }
        let to_sign = RegEntryToSign {
            board_owner,
            topic_id: self.topic_id,
            section_id: self.section_id,
            ttl_ms: self.ttl_ms,
            mode: self.mode,
            keep_op_forever: self.keep_op_forever,
            title: &self.title,
            created_at_ms: self.created_at_ms,
            last_activity_ms: self.last_activity_ms,
            reply_count: self.reply_count,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.signer_keys
            .verify_exact(HYBRID_DEFAULT, REG_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid reg entry signature: {e:?}"))?;
        Ok(())
    }

    pub fn is_expired_at(&self, clock_ms: i64) -> bool {
        match self.mode {
            EphemeralModeV1::TopicFromCreation => {
                clock_ms >= self.created_at_ms.saturating_add(self.ttl_ms)
            }
            EphemeralModeV1::TopicFromInactivity => {
                clock_ms >= self.last_activity_ms.saturating_add(self.ttl_ms)
            }
            EphemeralModeV1::PerMessage => {
                if self.keep_op_forever {
                    false
                } else {
                    clock_ms >= self.last_activity_ms.saturating_add(self.ttl_ms)
                }
            }
        }
    }
}

#[derive(Serialize)]
struct TickToSign {
    board_owner: [u8; 32],
    topic_id: Option<[u8; 32]>,
    now_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralCleanupTickV1 {
    pub now_ms: i64,
    pub signer_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl EphemeralCleanupTickV1 {
    pub fn sign(
        board_owner: [u8; 32],
        topic_id: Option<[u8; 32]>,
        now_ms: i64,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let to_sign = TickToSign {
            board_owner,
            topic_id,
            now_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let signature = signer_sk
            .sign(TICK_SIG_DOMAIN, &msg)
            .map_err(|e| format!("cleanup tick sign failed: {e:?}"))?;
        let tick = Self {
            now_ms,
            signer_keys,
            signature,
        };
        tick.verify(board_owner, topic_id)?;
        Ok(tick)
    }

    pub fn signer_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.signer_keys)
    }

    pub fn verify(&self, board_owner: [u8; 32], topic_id: Option<[u8; 32]>) -> Result<(), String> {
        let to_sign = TickToSign {
            board_owner,
            topic_id,
            now_ms: self.now_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.signer_keys
            .verify_exact(HYBRID_DEFAULT, TICK_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid cleanup tick signature: {e:?}"))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralBoardStateV1 {
    pub policies: Vec<EphemeralPolicyRecordV1>,
    pub topics: Vec<EphemeralTopicRegEntryV1>,
    pub clock_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_tick: Option<EphemeralCleanupTickV1>,
}

impl EphemeralBoardStateV1 {
    pub fn verify(&self, board_owner: [u8; 32]) -> Result<(), String> {
        if self.policies.len() > MAX_POLICIES || self.topics.len() > MAX_REGISTRY_TOPICS {
            return Err("ephemeral board state cap exceeded".to_string());
        }
        for p in &self.policies {
            p.verify(board_owner)?;
        }
        for t in &self.topics {
            t.verify(board_owner)?;
        }
        if let Some(ref tick) = self.latest_tick {
            tick.verify(board_owner, None)?;
            if tick.signer_id() != board_owner {
                return Err("board cleanup tick must be signed by founding board owner".to_string());
            }
        }
        Ok(())
    }

    pub fn prune_expired(&mut self) {
        let mut max_clock = self.clock_ms;
        if let Some(ref tick) = self.latest_tick {
            max_clock = max_clock.max(tick.now_ms);
        }
        for t in &self.topics {
            max_clock = max_clock.max(t.last_activity_ms).max(t.created_at_ms);
        }
        self.clock_ms = max_clock;
        self.topics.retain(|t| !t.is_expired_at(max_clock));
    }

    pub fn merge(&mut self, board_owner: [u8; 32], other: &Self) -> Result<(), String> {
        self.verify(board_owner)?;
        other.verify(board_owner)?;

        // Policies keyed by (section_id, signer_id) so outsiders can never overwrite owner/admin policies.
        let mut pol_map: BTreeMap<(Option<[u8; 32]>, [u8; 32]), EphemeralPolicyRecordV1> = self
            .policies
            .drain(..)
            .map(|p| ((p.section_id, p.signer_id()), p))
            .collect();
        for p in &other.policies {
            let key = (p.section_id, p.signer_id());
            let take = match pol_map.get(&key) {
                None => true,
                Some(cur) => (p.revision, p.updated_at_ms) > (cur.revision, cur.updated_at_ms),
            };
            if take {
                pol_map.insert(key, p.clone());
            }
        }
        let mut policies: Vec<_> = pol_map.into_values().collect();
        policies.sort_by_key(|p| (p.section_id, p.signer_id()));
        policies.truncate(MAX_POLICIES);
        self.policies = policies;

        // Topics keyed by topic_id (higher reply_count / last_activity_ms wins).
        let mut top_map: BTreeMap<[u8; 32], EphemeralTopicRegEntryV1> = self
            .topics
            .drain(..)
            .map(|t| (t.topic_id, t))
            .collect();
        for t in &other.topics {
            let take = match top_map.get(&t.topic_id) {
                None => true,
                Some(cur) => {
                    t.author_id == cur.author_id
                        && (t.last_activity_ms, t.reply_count)
                            > (cur.last_activity_ms, cur.reply_count)
                }
            };
            if take {
                top_map.insert(t.topic_id, t.clone());
            }
        }
        let mut topics: Vec<_> = top_map.into_values().collect();
        topics.sort_by(|a, b| {
            b.last_activity_ms
                .cmp(&a.last_activity_ms)
                .then_with(|| a.topic_id.cmp(&b.topic_id))
        });
        topics.truncate(MAX_REGISTRY_TOPICS);
        topics.sort_by_key(|t| t.topic_id);
        self.topics = topics;

        if let Some(ref other_tick) = other.latest_tick {
            let take = self
                .latest_tick
                .as_ref()
                .is_none_or(|cur| other_tick.now_ms > cur.now_ms);
            if take {
                self.latest_tick = Some(other_tick.clone());
            }
        }
        self.clock_ms = self.clock_ms.max(other.clock_ms);
        self.prune_expired();
        Ok(())
    }
}

#[derive(Serialize)]
struct EphemeralOpToSign<'a> {
    board_owner: [u8; 32],
    topic_id: [u8; 32],
    ttl_ms: i64,
    mode: EphemeralModeV1,
    keep_op_forever: bool,
    title: &'a EphemeralTextV1,
    body: &'a EphemeralTextV1,
    created_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralTopicOpV1 {
    pub author_id: [u8; 32],
    pub title: EphemeralTextV1,
    pub body: EphemeralTextV1,
    pub created_at_ms: i64,
    pub author_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl EphemeralTopicOpV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        params: &EphemeralParametersV1,
        title: EphemeralTextV1,
        body: EphemeralTextV1,
        created_at_ms: i64,
        author_keys: VerifyingKeySet,
        author_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let EphemeralScopeV1::Topic {
            board_owner,
            topic_id,
            ttl_ms,
            mode,
            keep_op_forever,
        } = params.scope
        else {
            return Err("expected topic scope".to_string());
        };
        let author_id = identity_key_set_id(&author_keys);
        let to_sign = EphemeralOpToSign {
            board_owner,
            topic_id,
            ttl_ms,
            mode,
            keep_op_forever,
            title: &title,
            body: &body,
            created_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let signature = author_sk
            .sign(OP_SIG_DOMAIN, &msg)
            .map_err(|e| format!("ephemeral op sign failed: {e:?}"))?;
        let op = Self {
            author_id,
            title,
            body,
            created_at_ms,
            author_keys,
            signature,
        };
        op.verify(params)?;
        Ok(op)
    }

    pub fn verify(&self, params: &EphemeralParametersV1) -> Result<(), String> {
        let EphemeralScopeV1::Topic {
            board_owner,
            topic_id,
            ttl_ms,
            mode,
            keep_op_forever,
        } = params.scope
        else {
            return Err("expected topic scope".to_string());
        };
        if self.title.byte_len() > MAX_TITLE_BYTES || self.body.byte_len() > MAX_BODY_BYTES {
            return Err("ephemeral OP exceeds size bounds".to_string());
        }
        if identity_key_set_id(&self.author_keys) != self.author_id {
            return Err("ephemeral OP author_keys mismatch".to_string());
        }
        let to_sign = EphemeralOpToSign {
            board_owner,
            topic_id,
            ttl_ms,
            mode,
            keep_op_forever,
            title: &self.title,
            body: &self.body,
            created_at_ms: self.created_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.author_keys
            .verify_exact(HYBRID_DEFAULT, OP_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid ephemeral OP signature: {e:?}"))?;
        Ok(())
    }
}

#[derive(Serialize)]
struct EphemeralReplyToSign<'a> {
    board_owner: [u8; 32],
    topic_id: [u8; 32],
    reply_id: [u8; 32],
    body: &'a EphemeralTextV1,
    created_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralReplyV1 {
    pub reply_id: [u8; 32],
    pub author_id: [u8; 32],
    pub body: EphemeralTextV1,
    pub created_at_ms: i64,
    pub author_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl EphemeralReplyV1 {
    pub fn sign(
        params: &EphemeralParametersV1,
        reply_id: [u8; 32],
        body: EphemeralTextV1,
        created_at_ms: i64,
        author_keys: VerifyingKeySet,
        author_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let EphemeralScopeV1::Topic {
            board_owner,
            topic_id,
            ..
        } = params.scope
        else {
            return Err("expected topic scope".to_string());
        };
        let author_id = identity_key_set_id(&author_keys);
        let to_sign = EphemeralReplyToSign {
            board_owner,
            topic_id,
            reply_id,
            body: &body,
            created_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let signature = author_sk
            .sign(REPLY_SIG_DOMAIN, &msg)
            .map_err(|e| format!("ephemeral reply sign failed: {e:?}"))?;
        let r = Self {
            reply_id,
            author_id,
            body,
            created_at_ms,
            author_keys,
            signature,
        };
        r.verify(params)?;
        Ok(r)
    }

    pub fn verify(&self, params: &EphemeralParametersV1) -> Result<(), String> {
        let EphemeralScopeV1::Topic {
            board_owner,
            topic_id,
            ..
        } = params.scope
        else {
            return Err("expected topic scope".to_string());
        };
        if self.body.byte_len() > MAX_BODY_BYTES {
            return Err("ephemeral reply body too large".to_string());
        }
        if identity_key_set_id(&self.author_keys) != self.author_id {
            return Err("ephemeral reply author_keys mismatch".to_string());
        }
        let to_sign = EphemeralReplyToSign {
            board_owner,
            topic_id,
            reply_id: self.reply_id,
            body: &self.body,
            created_at_ms: self.created_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.author_keys
            .verify_exact(HYBRID_DEFAULT, REPLY_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid ephemeral reply signature: {e:?}"))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralTopicStateV1 {
    pub op: Option<EphemeralTopicOpV1>,
    /// Retained author ID of the original OP even after OP expiry so authorized
    /// cleanup ticks can always be verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_author_id: Option<[u8; 32]>,
    #[serde(default)]
    pub op_created_at_ms: i64,
    #[serde(default)]
    pub last_activity_ms: i64,
    #[serde(default)]
    pub clock_ms: i64,
    #[serde(default)]
    pub expired: bool,
    pub replies: Vec<EphemeralReplyV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_tick: Option<EphemeralCleanupTickV1>,
}

impl EphemeralTopicStateV1 {
    pub fn verify(&self, params: &EphemeralParametersV1) -> Result<(), String> {
        params.verify()?;
        let EphemeralScopeV1::Topic {
            board_owner,
            topic_id,
            ..
        } = params.scope
        else {
            return Err("expected topic scope".to_string());
        };
        if self.replies.len() > MAX_REPLIES_PER_TOPIC {
            return Err("too many replies in ephemeral topic".to_string());
        }
        if let Some(ref op) = self.op {
            op.verify(params)?;
        }
        for r in &self.replies {
            r.verify(params)?;
        }
        if let Some(ref tick) = self.latest_tick {
            tick.verify(board_owner, Some(topic_id))?;
            let sid = tick.signer_id();
            let op_author = self
                .op
                .as_ref()
                .map(|o| o.author_id)
                .or(self.op_author_id);
            if sid != board_owner && Some(sid) != op_author {
                return Err(
                    "topic cleanup tick must be signed by board owner or topic author".to_string(),
                );
            }
        }
        Ok(())
    }

    /// Deterministically enforce contract TTL expiration rules against `clock_ms`.
    pub fn enforce_expiry(&mut self, params: &EphemeralParametersV1) {
        let EphemeralScopeV1::Topic {
            ttl_ms,
            mode,
            keep_op_forever,
            ..
        } = params.scope
        else {
            return;
        };
        if let Some(ref op) = self.op {
            self.op_author_id = Some(op.author_id);
            self.op_created_at_ms = self.op_created_at_ms.max(op.created_at_ms);
            self.last_activity_ms = self.last_activity_ms.max(op.created_at_ms);
        }
        for r in &self.replies {
            self.last_activity_ms = self.last_activity_ms.max(r.created_at_ms);
        }
        let mut clock = self.clock_ms.max(self.last_activity_ms).max(self.op_created_at_ms);
        if let Some(ref tick) = self.latest_tick {
            clock = clock.max(tick.now_ms);
        }
        self.clock_ms = clock;

        match mode {
            EphemeralModeV1::TopicFromCreation => {
                if self.op_created_at_ms > 0
                    && clock >= self.op_created_at_ms.saturating_add(ttl_ms)
                {
                    self.expired = true;
                    self.op = None;
                    self.replies.clear();
                }
            }
            EphemeralModeV1::TopicFromInactivity => {
                if self.last_activity_ms > 0
                    && clock >= self.last_activity_ms.saturating_add(ttl_ms)
                {
                    self.expired = true;
                    self.op = None;
                    self.replies.clear();
                }
            }
            EphemeralModeV1::PerMessage => {
                self.replies
                    .retain(|r| clock < r.created_at_ms.saturating_add(ttl_ms));
                if !keep_op_forever
                    && self.last_activity_ms > 0
                    && clock >= self.last_activity_ms.saturating_add(ttl_ms)
                {
                    self.expired = true;
                    self.op = None;
                    self.replies.clear();
                }
            }
        }
        if self.expired {
            self.op = None;
            self.replies.clear();
        }
    }

    pub fn merge(&mut self, params: &EphemeralParametersV1, other: &Self) -> Result<(), String> {
        self.verify(params)?;
        other.verify(params)?;

        self.expired |= other.expired;
        if self.op.is_none() && !self.expired {
            if let Some(ref o) = other.op {
                self.op = Some(o.clone());
            }
        }
        if self.op_author_id.is_none() {
            self.op_author_id = other
                .op_author_id
                .or_else(|| other.op.as_ref().map(|o| o.author_id));
        }
        self.op_created_at_ms = self.op_created_at_ms.max(other.op_created_at_ms);
        self.last_activity_ms = self.last_activity_ms.max(other.last_activity_ms);
        self.clock_ms = self.clock_ms.max(other.clock_ms);

        if let Some(ref other_tick) = other.latest_tick {
            let take = self
                .latest_tick
                .as_ref()
                .is_none_or(|cur| other_tick.now_ms > cur.now_ms);
            if take {
                self.latest_tick = Some(other_tick.clone());
            }
        }

        if !self.expired {
            let mut by_id: BTreeMap<[u8; 32], EphemeralReplyV1> = self
                .replies
                .drain(..)
                .map(|r| (r.reply_id, r))
                .collect();
            for r in &other.replies {
                by_id.entry(r.reply_id).or_insert_with(|| r.clone());
            }
            let mut list: Vec<_> = by_id.into_values().collect();
            list.sort_by(|a, b| {
                a.created_at_ms
                    .cmp(&b.created_at_ms)
                    .then_with(|| a.reply_id.cmp(&b.reply_id))
            });
            if list.len() > MAX_REPLIES_PER_TOPIC {
                let drop_count = list.len() - MAX_REPLIES_PER_TOPIC;
                list.drain(0..drop_count);
            }
            self.replies = list;
        } else {
            self.op = None;
            self.replies.clear();
        }

        self.enforce_expiry(params);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EphemeralStateV1 {
    Board(EphemeralBoardStateV1),
    Topic(EphemeralTopicStateV1),
}

impl EphemeralStateV1 {
    pub fn verify(&self, params: &EphemeralParametersV1) -> Result<(), String> {
        params.verify()?;
        match (&params.scope, self) {
            (EphemeralScopeV1::Board { board_owner }, Self::Board(b)) => b.verify(*board_owner),
            (EphemeralScopeV1::Topic { .. }, Self::Topic(t)) => t.verify(params),
            _ => Err("ephemeral state variant does not match parameters scope".to_string()),
        }
    }

    pub fn merge(&mut self, params: &EphemeralParametersV1, other: &Self) -> Result<(), String> {
        match (&params.scope, self, other) {
            (EphemeralScopeV1::Board { board_owner }, Self::Board(a), Self::Board(b)) => {
                a.merge(*board_owner, b)
            }
            (EphemeralScopeV1::Topic { .. }, Self::Topic(a), Self::Topic(b)) => a.merge(params, b),
            _ => Err("mismatched ephemeral state variants in merge".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_message_expiry_respects_keep_op_forever_and_is_commutative() {
        let sk = SigningKeySet::from_seed(&[0x33; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let owner = identity_key_set_id(&vk);
        let ttl = 24 * 60 * 60 * 1000; // 24h
        let t0 = 1_700_000_000_000i64;

        // keep_op_forever = true: reply expires after 24h, OP survives!
        let params_keep = EphemeralParametersV1::topic(
            owner,
            [0xAB; 32],
            ttl,
            EphemeralModeV1::PerMessage,
            true,
        );
        let op = EphemeralTopicOpV1::sign(
            &params_keep,
            EphemeralTextV1::Public("Daily board".into()),
            EphemeralTextV1::Public("Replies vanish after 24h".into()),
            t0,
            vk.clone(),
            &sk,
        )
        .unwrap();
        let old_reply = EphemeralReplyV1::sign(
            &params_keep,
            [1u8; 32],
            EphemeralTextV1::Public("Old message".into()),
            t0 + 1000,
            vk.clone(),
            &sk,
        )
        .unwrap();
        let fresh_reply = EphemeralReplyV1::sign(
            &params_keep,
            [2u8; 32],
            EphemeralTextV1::Public("Fresh message".into()),
            t0 + ttl + 5000,
            vk.clone(),
            &sk,
        )
        .unwrap();

        let mut s_old = EphemeralTopicStateV1 {
            op: Some(op.clone()),
            replies: vec![old_reply],
            ..Default::default()
        };
        s_old.enforce_expiry(&params_keep);

        let mut s_new = EphemeralTopicStateV1 {
            op: Some(op),
            replies: vec![fresh_reply.clone()],
            ..Default::default()
        };
        s_new.enforce_expiry(&params_keep);

        let mut ab = s_old.clone();
        ab.merge(&params_keep, &s_new).unwrap();
        let mut ba = s_new.clone();
        ba.merge(&params_keep, &s_old).unwrap();
        assert_eq!(ab, ba);
        assert!(!ab.expired);
        assert!(ab.op.is_some());
        assert_eq!(ab.replies.len(), 1);
        assert_eq!(ab.replies[0].reply_id, fresh_reply.reply_id);

        // keep_op_forever = false (default): OP also expires after ttl of inactivity!
        let params_default = EphemeralParametersV1::topic(
            owner,
            [0xCD; 32],
            ttl,
            EphemeralModeV1::PerMessage,
            false,
        );
        let op2 = EphemeralTopicOpV1::sign(
            &params_default,
            EphemeralTextV1::Public("Temp topic".into()),
            EphemeralTextV1::Public("Vanishes after 24h".into()),
            t0,
            vk.clone(),
            &sk,
        )
        .unwrap();
        let tick = EphemeralCleanupTickV1::sign(owner, Some([0xCD; 32]), t0 + ttl + 1, vk, &sk)
            .unwrap();
        let mut s_exp = EphemeralTopicStateV1 {
            op: Some(op2),
            latest_tick: Some(tick),
            ..Default::default()
        };
        s_exp.enforce_expiry(&params_default);
        assert!(s_exp.expired);
        assert!(s_exp.op.is_none());
        assert!(s_exp.replies.is_empty());
    }
}
