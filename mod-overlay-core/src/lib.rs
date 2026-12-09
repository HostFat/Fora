//! Isolated CRDT core for:
//! - Official Partial Redactions & Official Moderator Notes (`BoardDirectory.official_actions`)
//! - Community Soft Moderation Overlays — Solo Moderators (1 person) & Moderation Teams (2+ persons)
//! - Forum Directory of Soft Moderation Overlays & Owner Directory Preferences (`BoardDirectory`)
//!
//! Uses a single WASM contract (`fora-mod-overlay-contract`) with two immutable scopes:
//! 1. `ModOverlayScopeV1::BoardDirectory` — keyed by `board_owner`.
//! 2. `ModOverlayScopeV1::Overlay { founder_vk }` — keyed by `(board_owner, founder_vk)`.

pub use freenet_crypto::{key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL_VERSION: u16 = 1;
pub const IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-identity";
pub const IDENTITY_KEY_ALGS: &[AlgId] = &[AlgId::ED25519, AlgId::ML_DSA_65, AlgId::SLH_DSA_SHA2_128S];

pub const DIR_SETTINGS_SIG_DOMAIN: &[u8] = b"fora-v1-mod-dir-settings";
pub const DIR_LISTING_SIG_DOMAIN: &[u8] = b"fora-v1-mod-dir-listing";
pub const OVERLAY_PROFILE_SIG_DOMAIN: &[u8] = b"fora-v1-mod-overlay-profile";
pub const SELF_LEAVE_SIG_DOMAIN: &[u8] = b"fora-v1-mod-overlay-leave";
pub const ACTION_SIG_DOMAIN: &[u8] = b"fora-v1-mod-overlay-action";

pub const MAX_NAME_BYTES: usize = 80;
pub const MAX_MANIFESTO_BYTES: usize = 500;
pub const MAX_NOTE_OR_REASON_BYTES: usize = 400;
pub const MAX_PHRASE_BYTES: usize = 160;
pub const MAX_CIPHERTEXT_BYTES: usize = 2048;
pub const MAX_SPANS_OR_PHRASES: usize = 16;
pub const MAX_CO_MODS: usize = 15;
pub const MAX_RECOMMENDED_FOUNDERS: usize = 20;
pub const MAX_OFFICIAL_ACTIONS: usize = 256;
pub const MAX_REGISTERED_OVERLAYS: usize = 128;
pub const MAX_OVERLAY_ACTIONS: usize = 512;
pub const MAX_STATE_BYTES: usize = 512 * 1024;
pub const STATS_WINDOW_MS: i64 = 30 * 24 * 60 * 60 * 1000;

pub fn identity_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(IDENTITY_KEY_DOMAIN, keys).expect("static domain")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverlayTextV1 {
    Plain(String),
    Sealed {
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
        nonce: [u8; 12],
        secret_version: u32,
    },
}

impl OverlayTextV1 {
    pub fn verify_len(&self, max_plain: usize, label: &str) -> Result<(), String> {
        match self {
            Self::Plain(s) => {
                if s.len() > max_plain {
                    return Err(format!("{label} exceeds {max_plain} bytes"));
                }
                Ok(())
            }
            Self::Sealed { ciphertext, .. } => {
                if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
                    return Err(format!("sealed {label} invalid length"));
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModOverlayScopeV1 {
    BoardDirectory,
    Overlay { founder_vk: VerifyingKeySet },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModOverlayParametersV1 {
    pub protocol_version: u16,
    pub board_owner: [u8; 32],
    pub scope: ModOverlayScopeV1,
}

impl ModOverlayParametersV1 {
    pub fn board_directory(board_owner: [u8; 32]) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            board_owner,
            scope: ModOverlayScopeV1::BoardDirectory,
        }
    }

    pub fn overlay(board_owner: [u8; 32], founder_vk: VerifyingKeySet) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            board_owner,
            scope: ModOverlayScopeV1::Overlay { founder_vk },
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported mod-overlay protocol version {}",
                self.protocol_version
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionRuleV1 {
    /// Character/byte offsets `[start, end)` in original post body when anchored to `content_hash`.
    pub spans: Vec<(u32, u32)>,
    /// Literal words/phrases to mask with `[redacted]` across edits as well.
    pub phrases: Vec<OverlayTextV1>,
    /// Optional BLAKE3 hash of post body at time of redaction (detects post edits).
    pub content_hash: Option<[u8; 32]>,
}

impl RedactionRuleV1 {
    pub fn verify(&self) -> Result<(), String> {
        if self.spans.is_empty() && self.phrases.is_empty() {
            return Err("redaction rule must specify at least one span or phrase".to_string());
        }
        if self.spans.len() > MAX_SPANS_OR_PHRASES {
            return Err("too many redaction spans".to_string());
        }
        if self.phrases.len() > MAX_SPANS_OR_PHRASES {
            return Err("too many redaction phrases".to_string());
        }
        for (start, end) in &self.spans {
            if start >= end {
                return Err("redaction span start must be less than end".to_string());
            }
        }
        for phrase in &self.phrases {
            phrase.verify_len(MAX_PHRASE_BYTES, "redaction phrase")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverlayActionKindV1 {
    HideTopic { topic_id: [u8; 32] },
    HideMessage { topic_id: [u8; 32], message_id: [u8; 32] },
    MuteMember { member_id: [u8; 32] },
    RedactMessage {
        topic_id: [u8; 32],
        message_id: [u8; 32],
        rule: RedactionRuleV1,
    },
    ModNote {
        topic_id: [u8; 32],
        message_id: [u8; 32],
        note: OverlayTextV1,
    },
    EndorseTopic {
        topic_id: [u8; 32],
        label: Option<OverlayTextV1>,
    },
    EndorseMessage {
        topic_id: [u8; 32],
        message_id: [u8; 32],
        label: Option<OverlayTextV1>,
    },
}

impl OverlayActionKindV1 {
    /// Deterministic target key per `(kind_category, target)` so updating/undoing
    /// an action on the same post/topic/member cleanly supersedes the previous one.
    pub fn canonical_action_key(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"fora-overlay-action-key-v1");
        match self {
            Self::HideTopic { topic_id } => {
                hasher.update(b"hide-topic");
                hasher.update(topic_id);
            }
            Self::HideMessage { topic_id, message_id } => {
                hasher.update(b"hide-message");
                hasher.update(topic_id);
                hasher.update(message_id);
            }
            Self::MuteMember { member_id } => {
                hasher.update(b"mute-member");
                hasher.update(member_id);
            }
            Self::RedactMessage {
                topic_id,
                message_id,
                ..
            } => {
                hasher.update(b"redact-message");
                hasher.update(topic_id);
                hasher.update(message_id);
            }
            Self::ModNote {
                topic_id,
                message_id,
                ..
            } => {
                hasher.update(b"mod-note");
                hasher.update(topic_id);
                hasher.update(message_id);
            }
            Self::EndorseTopic { topic_id, .. } => {
                hasher.update(b"endorse-topic");
                hasher.update(topic_id);
            }
            Self::EndorseMessage {
                topic_id,
                message_id,
                ..
            } => {
                hasher.update(b"endorse-message");
                hasher.update(topic_id);
                hasher.update(message_id);
            }
        }
        *hasher.finalize().as_bytes()
    }

    pub fn verify(&self) -> Result<(), String> {
        match self {
            Self::HideTopic { .. } | Self::HideMessage { .. } | Self::MuteMember { .. } => Ok(()),
            Self::RedactMessage { rule, .. } => rule.verify(),
            Self::ModNote { note, .. } => note.verify_len(MAX_NOTE_OR_REASON_BYTES, "mod note"),
            Self::EndorseTopic { label, .. } | Self::EndorseMessage { label, .. } => {
                if let Some(l) = label {
                    l.verify_len(MAX_NAME_BYTES, "endorse label")?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayActionPayloadV1 {
    pub board_owner: [u8; 32],
    /// `[0; 32]` for `BoardDirectory` official actions, or `founder_id` for a specific overlay.
    pub scope_overlay_id: [u8; 32],
    pub kind: OverlayActionKindV1,
    pub active: bool,
    pub reason: Option<OverlayTextV1>,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayActionEntryV1 {
    pub payload: OverlayActionPayloadV1,
    pub actor_vk: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl OverlayActionEntryV1 {
    pub fn sign(payload: OverlayActionPayloadV1, sk: &SigningKeySet) -> Result<Self, String> {
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&payload, &mut msg).map_err(|e| e.to_string())?;
        let signature = sk
            .sign(ACTION_SIG_DOMAIN, &msg)
            .map_err(|e| format!("sign failed: {e:?}"))?;
        Ok(Self {
            payload,
            actor_vk: sk.verifying_keys(),
            signature,
        })
    }

    pub fn actor_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.actor_vk)
    }

    pub fn verify_common(&self, expected_board_owner: [u8; 32], expected_overlay_id: [u8; 32]) -> Result<(), String> {
        if self.payload.board_owner != expected_board_owner {
            return Err("overlay action board_owner mismatch".to_string());
        }
        if self.payload.scope_overlay_id != expected_overlay_id {
            return Err("overlay action scope mismatch".to_string());
        }
        if self.payload.updated_at < 0 {
            return Err("overlay action timestamp must be non-negative".to_string());
        }
        self.payload.kind.verify()?;
        if let Some(reason) = &self.payload.reason {
            reason.verify_len(MAX_NOTE_OR_REASON_BYTES, "action reason")?;
        }
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&self.payload, &mut msg).map_err(|e| e.to_string())?;
        self.actor_vk
            .verify_exact(IDENTITY_KEY_ALGS, ACTION_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|_| "invalid overlay action signature".to_string())?;
        Ok(())
    }

    pub fn tie_hash(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayStatsSummaryV1 {
    pub hidden_count: u32,
    pub muted_count: u32,
    pub redacted_count: u32,
    pub noted_count: u32,
    pub endorsed_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySettingsPayloadV1 {
    pub board_owner: [u8; 32],
    pub public_directory_enabled: Option<bool>,
    pub recommended_founders: Vec<[u8; 32]>,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDirectorySettingsV1 {
    pub payload: DirectorySettingsPayloadV1,
    pub signer_vk: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl SignedDirectorySettingsV1 {
    pub fn sign(payload: DirectorySettingsPayloadV1, sk: &SigningKeySet) -> Result<Self, String> {
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&payload, &mut msg).map_err(|e| e.to_string())?;
        let signature = sk
            .sign(DIR_SETTINGS_SIG_DOMAIN, &msg)
            .map_err(|e| format!("sign failed: {e:?}"))?;
        Ok(Self {
            payload,
            signer_vk: sk.verifying_keys(),
            signature,
        })
    }

    pub fn verify(&self, board_owner: [u8; 32]) -> Result<(), String> {
        if self.payload.board_owner != board_owner {
            return Err("directory settings board_owner mismatch".to_string());
        }
        if identity_key_set_id(&self.signer_vk) != board_owner {
            return Err("directory settings must be signed by board owner".to_string());
        }
        if self.payload.recommended_founders.len() > MAX_RECOMMENDED_FOUNDERS {
            return Err("too many recommended founders".to_string());
        }
        if self.payload.updated_at < 0 {
            return Err("directory settings timestamp negative".to_string());
        }
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&self.payload, &mut msg).map_err(|e| e.to_string())?;
        self.signer_vk
            .verify_exact(IDENTITY_KEY_ALGS, DIR_SETTINGS_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|_| "invalid directory settings signature".to_string())?;
        Ok(())
    }

    pub fn tie_hash(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayListingPayloadV1 {
    pub board_owner: [u8; 32],
    pub display_name: OverlayTextV1,
    pub manifesto: OverlayTextV1,
    pub active_mod_count: u16,
    pub stats_30d: OverlayStatsSummaryV1,
    pub active: bool,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOverlayListingV1 {
    pub payload: OverlayListingPayloadV1,
    pub founder_vk: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl SignedOverlayListingV1 {
    pub fn sign(payload: OverlayListingPayloadV1, sk: &SigningKeySet) -> Result<Self, String> {
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&payload, &mut msg).map_err(|e| e.to_string())?;
        let signature = sk
            .sign(DIR_LISTING_SIG_DOMAIN, &msg)
            .map_err(|e| format!("sign failed: {e:?}"))?;
        Ok(Self {
            payload,
            founder_vk: sk.verifying_keys(),
            signature,
        })
    }

    pub fn founder_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.founder_vk)
    }

    pub fn verify(&self, board_owner: [u8; 32]) -> Result<(), String> {
        if self.payload.board_owner != board_owner {
            return Err("listing board_owner mismatch".to_string());
        }
        self.payload.display_name.verify_len(MAX_NAME_BYTES, "display_name")?;
        self.payload.manifesto.verify_len(MAX_MANIFESTO_BYTES, "manifesto")?;
        if self.payload.active_mod_count == 0 || self.payload.active_mod_count as usize > MAX_CO_MODS + 1 {
            return Err("invalid active_mod_count".to_string());
        }
        if self.payload.updated_at < 0 {
            return Err("listing timestamp negative".to_string());
        }
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&self.payload, &mut msg).map_err(|e| e.to_string())?;
        self.founder_vk
            .verify_exact(IDENTITY_KEY_ALGS, DIR_LISTING_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|_| "invalid overlay listing signature".to_string())?;
        Ok(())
    }

    pub fn tie_hash(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModDirectoryStateV1 {
    pub owner_settings: Option<SignedDirectorySettingsV1>,
    pub official_actions: BTreeMap<[u8; 32], OverlayActionEntryV1>,
    pub registered_overlays: BTreeMap<[u8; 32], SignedOverlayListingV1>,
}

impl ModDirectoryStateV1 {
    pub fn verify(&self, board_owner: [u8; 32]) -> Result<(), String> {
        if let Some(settings) = &self.owner_settings {
            settings.verify(board_owner)?;
        }
        if self.official_actions.len() > MAX_OFFICIAL_ACTIONS {
            return Err("official_actions exceeds limit".to_string());
        }
        for (key, entry) in &self.official_actions {
            if *key != entry.payload.kind.canonical_action_key() {
                return Err("official action key mismatch".to_string());
            }
            if !matches!(
                entry.payload.kind,
                OverlayActionKindV1::RedactMessage { .. } | OverlayActionKindV1::ModNote { .. }
            ) {
                return Err("official actions support only RedactMessage and ModNote".to_string());
            }
            entry.verify_common(board_owner, [0u8; 32])?;
        }
        if self.registered_overlays.len() > MAX_REGISTERED_OVERLAYS {
            return Err("registered_overlays exceeds limit".to_string());
        }
        for (fid, listing) in &self.registered_overlays {
            if *fid != listing.founder_id() {
                return Err("registered overlay founder_id mismatch".to_string());
            }
            listing.verify(board_owner)?;
        }
        Ok(())
    }

    pub fn merge(&mut self, board_owner: [u8; 32], other: &Self) -> Result<(), String> {
        other.verify(board_owner)?;

        match (&self.owner_settings, &other.owner_settings) {
            (None, Some(inc)) => self.owner_settings = Some(inc.clone()),
            (Some(cur), Some(inc)) => {
                if (inc.payload.updated_at, inc.tie_hash()) > (cur.payload.updated_at, cur.tie_hash()) {
                    self.owner_settings = Some(inc.clone());
                }
            }
            _ => {}
        }

        for (key, inc) in &other.official_actions {
            match self.official_actions.get(key) {
                Some(cur)
                    if (cur.payload.updated_at, cur.tie_hash())
                        >= (inc.payload.updated_at, inc.tie_hash()) => {}
                _ => {
                    self.official_actions.insert(*key, inc.clone());
                }
            }
        }
        while self.official_actions.len() > MAX_OFFICIAL_ACTIONS {
            let victim = self
                .official_actions
                .iter()
                .min_by_key(|(k, v)| (v.payload.active, v.payload.updated_at, **k))
                .map(|(k, _)| *k);
            if let Some(k) = victim {
                self.official_actions.remove(&k);
            } else {
                break;
            }
        }

        for (fid, inc) in &other.registered_overlays {
            match self.registered_overlays.get(fid) {
                Some(cur)
                    if (cur.payload.updated_at, cur.tie_hash())
                        >= (inc.payload.updated_at, inc.tie_hash()) => {}
                _ => {
                    self.registered_overlays.insert(*fid, inc.clone());
                }
            }
        }
        while self.registered_overlays.len() > MAX_REGISTERED_OVERLAYS {
            let victim = self
                .registered_overlays
                .iter()
                .min_by_key(|(k, v)| (v.payload.active, v.payload.updated_at, **k))
                .map(|(k, _)| *k);
            if let Some(k) = victim {
                self.registered_overlays.remove(&k);
            } else {
                break;
            }
        }

        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoModeratorRecordV1 {
    pub member_vk: VerifyingKeySet,
    pub added_at: i64,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayProfilePayloadV1 {
    pub board_owner: [u8; 32],
    pub display_name: OverlayTextV1,
    pub manifesto: OverlayTextV1,
    pub co_moderators: Vec<CoModeratorRecordV1>,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOverlayProfileV1 {
    pub payload: OverlayProfilePayloadV1,
    pub founder_vk: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl SignedOverlayProfileV1 {
    pub fn sign(payload: OverlayProfilePayloadV1, sk: &SigningKeySet) -> Result<Self, String> {
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&payload, &mut msg).map_err(|e| e.to_string())?;
        let signature = sk
            .sign(OVERLAY_PROFILE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("sign failed: {e:?}"))?;
        Ok(Self {
            payload,
            founder_vk: sk.verifying_keys(),
            signature,
        })
    }

    pub fn verify(&self, board_owner: [u8; 32], expected_founder_vk: &VerifyingKeySet) -> Result<(), String> {
        if self.payload.board_owner != board_owner {
            return Err("overlay profile board_owner mismatch".to_string());
        }
        if &self.founder_vk != expected_founder_vk {
            return Err("overlay profile must be signed by founder_vk".to_string());
        }
        self.payload.display_name.verify_len(MAX_NAME_BYTES, "display_name")?;
        self.payload.manifesto.verify_len(MAX_MANIFESTO_BYTES, "manifesto")?;
        if self.payload.co_moderators.len() > MAX_CO_MODS {
            return Err("too many co_moderators".to_string());
        }
        for cm in &self.payload.co_moderators {
            if cm.added_at < 0 {
                return Err("co_moderator added_at negative".to_string());
            }
        }
        if self.payload.updated_at < 0 {
            return Err("overlay profile updated_at negative".to_string());
        }
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&self.payload, &mut msg).map_err(|e| e.to_string())?;
        self.founder_vk
            .verify_exact(IDENTITY_KEY_ALGS, OVERLAY_PROFILE_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|_| "invalid overlay profile signature".to_string())?;
        Ok(())
    }

    pub fn tie_hash(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfLeavePayloadV1 {
    pub board_owner: [u8; 32],
    pub founder_id: [u8; 32],
    pub left_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSelfLeaveV1 {
    pub payload: SelfLeavePayloadV1,
    pub member_vk: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl SignedSelfLeaveV1 {
    pub fn sign(payload: SelfLeavePayloadV1, sk: &SigningKeySet) -> Result<Self, String> {
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&payload, &mut msg).map_err(|e| e.to_string())?;
        let signature = sk
            .sign(SELF_LEAVE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("sign failed: {e:?}"))?;
        Ok(Self {
            payload,
            member_vk: sk.verifying_keys(),
            signature,
        })
    }

    pub fn member_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.member_vk)
    }

    pub fn verify(&self, board_owner: [u8; 32], founder_id: [u8; 32]) -> Result<(), String> {
        if self.payload.board_owner != board_owner || self.payload.founder_id != founder_id {
            return Err("self-leave scope mismatch".to_string());
        }
        if self.payload.left_at < 0 {
            return Err("self-leave timestamp negative".to_string());
        }
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&self.payload, &mut msg).map_err(|e| e.to_string())?;
        self.member_vk
            .verify_exact(IDENTITY_KEY_ALGS, SELF_LEAVE_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|_| "invalid self-leave signature".to_string())?;
        Ok(())
    }

    pub fn tie_hash(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModOverlayStateV1 {
    pub profile: Option<SignedOverlayProfileV1>,
    pub self_leaves: BTreeMap<[u8; 32], SignedSelfLeaveV1>,
    pub actions: BTreeMap<[u8; 32], OverlayActionEntryV1>,
}

impl ModOverlayStateV1 {
    pub fn active_co_moderators(&self, founder_id: [u8; 32]) -> Vec<[u8; 32]> {
        let Some(prof) = &self.profile else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for cm in &prof.payload.co_moderators {
            if !cm.active {
                continue;
            }
            let mid = identity_key_set_id(&cm.member_vk);
            if mid == founder_id {
                continue;
            }
            let left = self
                .self_leaves
                .get(&mid)
                .is_some_and(|l| l.payload.left_at >= cm.added_at);
            if !left && !out.contains(&mid) {
                out.push(mid);
            }
        }
        out
    }

    /// Always >= 1 (includes the founder).
    pub fn active_member_count(&self, founder_id: [u8; 32]) -> usize {
        1 + self.active_co_moderators(founder_id).len()
    }

    /// Strict Solo vs Team rule:
    /// - 1 person (founder only, 0 active co-moderators) -> `false` (Moderator)
    /// - 2+ persons -> `true` (Moderation Team)
    pub fn is_team(&self, founder_id: [u8; 32]) -> bool {
        self.active_member_count(founder_id) >= 2
    }

    pub fn is_authorized_actor(&self, founder_id: [u8; 32], actor_id: [u8; 32]) -> bool {
        if actor_id == founder_id {
            return true;
        }
        self.active_co_moderators(founder_id).contains(&actor_id)
    }

    pub fn stats_last_30d(&self, now_ms: i64) -> OverlayStatsSummaryV1 {
        let cutoff = now_ms.saturating_sub(STATS_WINDOW_MS);
        let mut stats = OverlayStatsSummaryV1::default();
        for entry in self.actions.values() {
            if !entry.payload.active || entry.payload.updated_at < cutoff {
                continue;
            }
            match entry.payload.kind {
                OverlayActionKindV1::HideTopic { .. } | OverlayActionKindV1::HideMessage { .. } => {
                    stats.hidden_count += 1;
                }
                OverlayActionKindV1::MuteMember { .. } => stats.muted_count += 1,
                OverlayActionKindV1::RedactMessage { .. } => stats.redacted_count += 1,
                OverlayActionKindV1::ModNote { .. } => stats.noted_count += 1,
                OverlayActionKindV1::EndorseTopic { .. }
                | OverlayActionKindV1::EndorseMessage { .. } => {
                    stats.endorsed_count += 1;
                }
            }
        }
        stats
    }

    pub fn verify(&self, board_owner: [u8; 32], founder_vk: &VerifyingKeySet) -> Result<(), String> {
        let founder_id = identity_key_set_id(founder_vk);
        if let Some(prof) = &self.profile {
            prof.verify(board_owner, founder_vk)?;
        }
        if self.self_leaves.len() > MAX_CO_MODS * 4 {
            return Err("too many self_leaves".to_string());
        }
        for (mid, leave) in &self.self_leaves {
            if *mid != leave.member_id() {
                return Err("self-leave member_id mismatch".to_string());
            }
            leave.verify(board_owner, founder_id)?;
        }
        if self.actions.len() > MAX_OVERLAY_ACTIONS {
            return Err("overlay actions exceeds limit".to_string());
        }
        for (key, entry) in &self.actions {
            if *key != entry.payload.kind.canonical_action_key() {
                return Err("overlay action key mismatch".to_string());
            }
            entry.verify_common(board_owner, founder_id)?;
            if !self.is_authorized_actor(founder_id, entry.actor_id()) {
                return Err("overlay action signer is neither founder nor active co-moderator".to_string());
            }
        }
        Ok(())
    }

    pub fn merge(
        &mut self,
        board_owner: [u8; 32],
        founder_vk: &VerifyingKeySet,
        other: &Self,
    ) -> Result<(), String> {
        let founder_id = identity_key_set_id(founder_vk);
        // Verify incoming signatures before mutating.
        if let Some(prof) = &other.profile {
            prof.verify(board_owner, founder_vk)?;
        }
        for (mid, leave) in &other.self_leaves {
            if *mid != leave.member_id() {
                return Err("self-leave member_id mismatch".to_string());
            }
            leave.verify(board_owner, founder_id)?;
        }

        // 1. Merge profile first so newly added co-moderators are known.
        match (&self.profile, &other.profile) {
            (None, Some(inc)) => self.profile = Some(inc.clone()),
            (Some(cur), Some(inc)) => {
                if (inc.payload.updated_at, inc.tie_hash()) > (cur.payload.updated_at, cur.tie_hash()) {
                    self.profile = Some(inc.clone());
                }
            }
            _ => {}
        }

        // 2. Merge self-leaves (monotonic latest leave wins).
        for (mid, inc) in &other.self_leaves {
            match self.self_leaves.get(mid) {
                Some(cur)
                    if (cur.payload.left_at, cur.tie_hash()) >= (inc.payload.left_at, inc.tie_hash()) => {}
                _ => {
                    self.self_leaves.insert(*mid, inc.clone());
                }
            }
        }
        while self.self_leaves.len() > MAX_CO_MODS * 4 {
            let victim = self
                .self_leaves
                .iter()
                .min_by_key(|(k, v)| (v.payload.left_at, **k))
                .map(|(k, _)| *k);
            if let Some(k) = victim {
                self.self_leaves.remove(&k);
            } else {
                break;
            }
        }

        // 3. Re-prune actions from any removed/departed co-moderator.
        let active_co_mods = self.active_co_moderators(founder_id);
        self.actions.retain(|_, entry| {
            let aid = entry.actor_id();
            aid == founder_id || active_co_mods.contains(&aid)
        });

        for (key, inc) in &other.actions {
            if *key != inc.payload.kind.canonical_action_key() {
                return Err("overlay action key mismatch".to_string());
            }
            inc.verify_common(board_owner, founder_id)?;
            if !self.is_authorized_actor(founder_id, inc.actor_id()) {
                continue;
            }
            match self.actions.get(key) {
                Some(cur)
                    if (cur.payload.updated_at, cur.tie_hash())
                        >= (inc.payload.updated_at, inc.tie_hash()) => {}
                _ => {
                    self.actions.insert(*key, inc.clone());
                }
            }
        }
        while self.actions.len() > MAX_OVERLAY_ACTIONS {
            let victim = self
                .actions
                .iter()
                .min_by_key(|(k, v)| (v.payload.active, v.payload.updated_at, **k))
                .map(|(k, _)| *k);
            if let Some(k) = victim {
                self.actions.remove(&k);
            } else {
                break;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModOverlayContractStateV1 {
    Directory(ModDirectoryStateV1),
    Overlay(ModOverlayStateV1),
}

impl ModOverlayContractStateV1 {
    pub fn empty_for(params: &ModOverlayParametersV1) -> Self {
        match &params.scope {
            ModOverlayScopeV1::BoardDirectory => Self::Directory(ModDirectoryStateV1::default()),
            ModOverlayScopeV1::Overlay { .. } => Self::Overlay(ModOverlayStateV1::default()),
        }
    }

    pub fn verify(&self, params: &ModOverlayParametersV1) -> Result<(), String> {
        params.verify()?;
        match (&params.scope, self) {
            (ModOverlayScopeV1::BoardDirectory, Self::Directory(dir)) => {
                dir.verify(params.board_owner)
            }
            (ModOverlayScopeV1::Overlay { founder_vk }, Self::Overlay(ov)) => {
                ov.verify(params.board_owner, founder_vk)
            }
            _ => Err("mod-overlay state scope mismatch".to_string()),
        }
    }

    pub fn merge(&mut self, params: &ModOverlayParametersV1, other: &Self) -> Result<(), String> {
        params.verify()?;
        match (&params.scope, self, other) {
            (ModOverlayScopeV1::BoardDirectory, Self::Directory(cur), Self::Directory(inc)) => {
                cur.merge(params.board_owner, inc)
            }
            (
                ModOverlayScopeV1::Overlay { founder_vk },
                Self::Overlay(cur),
                Self::Overlay(inc),
            ) => cur.merge(params.board_owner, founder_vk, inc),
            _ => Err("mod-overlay merge scope mismatch".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solo_moderator_vs_team_and_co_mod_self_leave_work_commutatively() {
        let board_owner = [7u8; 32];
        let founder_sk = SigningKeySet::from_seed(&[1u8; 32], IDENTITY_KEY_ALGS).unwrap();
        let co_sk = SigningKeySet::from_seed(&[2u8; 32], IDENTITY_KEY_ALGS).unwrap();
        let outsider_sk = SigningKeySet::from_seed(&[3u8; 32], IDENTITY_KEY_ALGS).unwrap();
        let founder_vk = founder_sk.verifying_keys();
        let founder_id = identity_key_set_id(&founder_vk);
        let params = ModOverlayParametersV1::overlay(board_owner, founder_vk.clone());

        // 1. Solo moderator profile (0 co-mods) -> is_team() == false, count == 1.
        let solo_prof = SignedOverlayProfileV1::sign(
            OverlayProfilePayloadV1 {
                board_owner,
                display_name: OverlayTextV1::Plain("Mario".to_string()),
                manifesto: OverlayTextV1::Plain("Anti-spam only".to_string()),
                co_moderators: Vec::new(),
                updated_at: 1_000,
            },
            &founder_sk,
        )
        .unwrap();

        let mut solo_state = ModOverlayStateV1 {
            profile: Some(solo_prof),
            ..Default::default()
        };
        assert_eq!(solo_state.active_member_count(founder_id), 1);
        assert!(!solo_state.is_team(founder_id));
        solo_state.verify(board_owner, &founder_vk).unwrap();

        // 2. Add 1 co-moderator -> active_member_count() == 2, is_team() == true!
        let team_prof = SignedOverlayProfileV1::sign(
            OverlayProfilePayloadV1 {
                board_owner,
                display_name: OverlayTextV1::Plain("Clean Curators".to_string()),
                manifesto: OverlayTextV1::Plain("Anti-spam + Quality guides".to_string()),
                co_moderators: vec![CoModeratorRecordV1 {
                    member_vk: co_sk.verifying_keys(),
                    added_at: 2_000,
                    active: true,
                }],
                updated_at: 2_000,
            },
            &founder_sk,
        )
        .unwrap();

        let endorse_kind = OverlayActionKindV1::EndorseTopic {
            topic_id: [3u8; 32],
            label: Some(OverlayTextV1::Plain("Verified guide".to_string())),
        };
        let endorse_entry = OverlayActionEntryV1::sign(
            OverlayActionPayloadV1 {
                board_owner,
                scope_overlay_id: founder_id,
                kind: endorse_kind.clone(),
                active: true,
                reason: Some(OverlayTextV1::Plain("Clear explanation".to_string())),
                updated_at: 2_500,
            },
            &co_sk,
        )
        .unwrap();

        let mut with_co = ModOverlayStateV1 {
            profile: Some(team_prof),
            self_leaves: BTreeMap::new(),
            actions: BTreeMap::from([(endorse_kind.canonical_action_key(), endorse_entry)]),
        };
        assert_eq!(with_co.active_member_count(founder_id), 2);
        assert!(with_co.is_team(founder_id));
        assert_eq!(with_co.stats_last_30d(3_000).endorsed_count, 1);

        solo_state.merge(board_owner, &founder_vk, &with_co).unwrap();
        assert_eq!(solo_state.active_member_count(founder_id), 2);
        assert!(solo_state.is_team(founder_id));

        // 3. Co-moderator signs self-leave -> count drops back to 1 (Moderator, not Team)!
        let leave = SignedSelfLeaveV1::sign(
            SelfLeavePayloadV1 {
                board_owner,
                founder_id,
                left_at: 4_000,
            },
            &co_sk,
        )
        .unwrap();
        let leave_state = ModOverlayStateV1 {
            profile: None,
            self_leaves: BTreeMap::from([(leave.member_id(), leave)]),
            actions: BTreeMap::new(),
        };

        with_co.merge(board_owner, &founder_vk, &leave_state).unwrap();
        assert_eq!(with_co.active_member_count(founder_id), 1);
        assert!(!with_co.is_team(founder_id));
        // Actions from departed co-moderator were pruned cleanly:
        assert!(with_co.actions.is_empty());

        // 4. Outsider action cannot be forged into state.
        let forged_kind = OverlayActionKindV1::HideTopic {
            topic_id: [9u8; 32],
        };
        let forged_action = OverlayActionEntryV1::sign(
            OverlayActionPayloadV1 {
                board_owner,
                scope_overlay_id: founder_id,
                kind: forged_kind.clone(),
                active: true,
                reason: None,
                updated_at: 5_000,
            },
            &outsider_sk,
        )
        .unwrap();
        let invalid = ModOverlayContractStateV1::Overlay(ModOverlayStateV1 {
            profile: with_co.profile.clone(),
            self_leaves: BTreeMap::new(),
            actions: BTreeMap::from([(forged_kind.canonical_action_key(), forged_action)]),
        });
        assert!(invalid.verify(&params).is_err());
    }

    #[test]
    fn official_redaction_and_mod_note_merge_in_directory() {
        let owner_sk = SigningKeySet::from_seed(&[4u8; 32], IDENTITY_KEY_ALGS).unwrap();
        let owner_vk = owner_sk.verifying_keys();
        let board_owner = identity_key_set_id(&owner_vk);
        let params = ModOverlayParametersV1::board_directory(board_owner);

        let redact_kind = OverlayActionKindV1::RedactMessage {
            topic_id: [1u8; 32],
            message_id: [2u8; 32],
            rule: RedactionRuleV1 {
                spans: Vec::new(),
                phrases: vec![OverlayTextV1::Plain("badword".to_string())],
                content_hash: Some([5u8; 32]),
            },
        };
        let note_kind = OverlayActionKindV1::ModNote {
            topic_id: [1u8; 32],
            message_id: [2u8; 32],
            note: OverlayTextV1::Plain("Please keep discussion civil.".to_string()),
        };

        let r_entry = OverlayActionEntryV1::sign(
            OverlayActionPayloadV1 {
                board_owner,
                scope_overlay_id: [0u8; 32],
                kind: redact_kind.clone(),
                active: true,
                reason: Some(OverlayTextV1::Plain("Rule 1".to_string())),
                updated_at: 10_000,
            },
            &owner_sk,
        )
        .unwrap();
        let n_entry = OverlayActionEntryV1::sign(
            OverlayActionPayloadV1 {
                board_owner,
                scope_overlay_id: [0u8; 32],
                kind: note_kind.clone(),
                active: true,
                reason: None,
                updated_at: 10_000,
            },
            &owner_sk,
        )
        .unwrap();

        let state_a = ModOverlayContractStateV1::Directory(ModDirectoryStateV1 {
            owner_settings: None,
            official_actions: BTreeMap::from([(redact_kind.canonical_action_key(), r_entry)]),
            registered_overlays: BTreeMap::new(),
        });
        let state_b = ModOverlayContractStateV1::Directory(ModDirectoryStateV1 {
            owner_settings: None,
            official_actions: BTreeMap::from([(note_kind.canonical_action_key(), n_entry)]),
            registered_overlays: BTreeMap::new(),
        });

        let mut m1 = state_a.clone();
        m1.merge(&params, &state_b).unwrap();
        let mut m2 = state_b;
        m2.merge(&params, &state_a).unwrap();
        assert_eq!(m1, m2);
        m1.verify(&params).unwrap();
    }
}
