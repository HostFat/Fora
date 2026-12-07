//! Owner-signed full forum archive export & import (`.fora-archive`).
//!
//! Security & trust guarantees:
//! 1. **Zero private keys**: archives NEVER contain any owner or member private
//!    signing keys.
//! 2. **Owner-signed authenticity (`owner_signature`)**: every archive is signed
//!    by the forum's active owner over `BLAKE3(CBOR(ForumArchiveV1))` and
//!    verified fail-closed on import. Third parties cannot use Fora's importer
//!    to one-click clone someone else's public forum.
//! 3. **Private-forum confidentiality**: if a private forum archive includes a
//!    decrypted portable snapshot (needed for New Copy / future v2 breaking
//!    migration), encryption with an Argon2id + ChaCha20Poly1305 passphrase
//!    (>= 8 chars) is strictly enforced.
//! 4. **Two explicit import modes**:
//!    - **Faithful Restore (Non-Breaking, Owner-only in Forum Settings)**:
//!      verifies every archived raw CBOR contract fail-closed via
//!      `verify_carry_forward_state` and re-PUTs it onto the exact same
//!      `ContractKey` (`#/forum/<source_owner>`), preserving all original user
//!      signatures and memberships (e.g. after a Freenet network reset).
//!    - **Import as New Copy / Migration (in Create Forum modal)**:
//!      creates a new forum under the importer's own freshly generated owner key,
//!      recreating sections, roles, optional pre-enrolled members (by public
//!      `member_vk` + roles), and optional archived topic/reply history clearly
//!      attributed to the original authors and timestamps.

use crate::board_data::{BoardIdentityMode, IdentityProfile};
use crate::components::app::contract_migration::deep_migrate::{
    collect_known_shard_buckets, fetch_contract_bytes,
};
use crate::components::app::contract_migration::{
    board_migration_state, build_deep_probe_order, cancel_carry_forward_subscription,
    inspect_board_lineage, mark_board_fresh, put_carried_forward_state,
    queue_carry_forward_subscription, verify_carry_forward_state, BoardMigrationState,
    ContractKind,
};
use crate::components::app::member_contract::MEMBER_SHARDS;
use crate::components::app::profile_contract::PROFILE_SHARDS;
use crate::components::app::secret_contract::SECRET_SHARDS;
use crate::components::app::section_contract::SECTION_BOARDS;
use crate::components::app::topic_contract::TOPIC_CACHE;
use crate::components::app::{mark_needs_sync, BOARDS};
use crate::constants::contract_key_from_code_hash;
use crate::util::ecies::{seal_bytes, unseal_bytes_with_secrets};
use crate::util::to_cbor_vec;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use dioxus::logger::tracing::{debug, info, warn};
use dioxus::prelude::*;
use fora_core::board_state::activity::ActivityParametersV1;
use fora_core::board_state::admin::{Admin, AuthorizedAdmin};
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};
use fora_core::board_state::member_shards::{
    member_shard_bucket, MemberShardDeltaV1, MemberShardEntryV1, MemberShardParametersV1,
    MemberShardStateV1, MEMBER_SHARD_COUNT,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::notice::{
    AuthorizedBoardNoticeV1, BoardNoticeV1, OptionalBoardNoticeV1,
};
use fora_core::board_state::privacy::{BoardDisplayMetadata, PrivacyMode, SealedBytes};
use fora_core::board_state::profiles::{
    ProfileShardParametersV1, ProfileStateV1, PROFILE_SHARD_COUNT,
};
use fora_core::board_state::report_feed::ModerationParametersV1;
use fora_core::board_state::roles::{
    AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment, RoleId,
};
use fora_core::board_state::secret_shards::{SecretShardParametersV1, SECRET_SHARD_COUNT};
use fora_core::board_state::section_pages::{
    AuthorizedSectionPageHeaderV1, SectionPageDeltaV1, SectionPageHeaderV1, SectionPageStateV1,
};
use fora_core::board_state::sections::{
    AuthorizedSectionV1, SectionId, SectionParametersV1, SectionV1,
};
use fora_core::board_state::topics::{AuthorizedTopicEntryV1, TopicEntryV1, MAX_TOPIC_PARTS};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1};
use fora_core::crypto::{identity_key_set_id, ForaSigningKey, KeySetId};
use fora_topic_core::{
    AuthorizedTopicHeaderV1, AuthorizedTopicPolicyV1, AuthorizedTopicPostV1, TopicAuthorityV1,
    TopicGenerationV1, TopicHeaderV1, TopicPageStateV1, TopicParamsV1, TopicPolicyV1, TopicPostV1,
    TopicStateV1,
};
use freenet_crypto::{SignatureSet, VerifyingKeySet, HYBRID_DEFAULT};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use zeroize::Zeroize;

/// Unencrypted `.fora-archive` magic header.
pub const FORUM_ARCHIVE_PLAIN_MAGIC: &[u8; 8] = b"FORAAR01";
/// Argon2id + ChaCha20Poly1305 encrypted `.fora-archive` magic header.
pub const FORUM_ARCHIVE_ENC_MAGIC: &[u8; 8] = b"FORAAE01";
const FORUM_ARCHIVE_SIG_DOMAIN: &[u8] = b"fora-v1-forum-archive";
const CURRENT_FORUM_ARCHIVE_FORMAT: u32 = 1;
const MIN_PASSPHRASE: usize = 8;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// One raw signed Freenet contract captured in a `.fora-archive`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ArchivedContractV1 {
    /// Contract kind label matching `ContractKind::label()` (`"board"`, `"section"`, `"topic"`, ...).
    pub kind: String,
    #[serde(with = "serde_bytes")]
    pub params_bytes: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub state_bytes: Vec<u8>,
}

/// Portable section metadata for New Copy / breaking v2 migration.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortableSectionV1 {
    pub id: SectionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<SectionId>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub color: String,
    #[serde(default)]
    pub is_group: bool,
    #[serde(default)]
    pub sort_order: i32,
    #[serde(default = "default_true")]
    pub images_allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_moderated_topics: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_roles: Vec<RoleId>,
}

fn default_true() -> bool {
    true
}

/// Portable role definition for New Copy / breaking v2 migration.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortableRoleV1 {
    pub id: RoleId,
    pub name: String,
    #[serde(default)]
    pub can_manage_access: bool,
    #[serde(default)]
    pub can_distribute_keys: bool,
    #[serde(default)]
    pub can_edit_posts: bool,
    #[serde(default)]
    pub can_delete_posts: bool,
    #[serde(default)]
    pub can_close_posts: bool,
    #[serde(default)]
    pub can_pin_posts: bool,
    #[serde(default)]
    pub can_move_posts: bool,
    #[serde(default)]
    pub can_manage_trash: bool,
    #[serde(default)]
    pub can_attach_images: bool,
    #[serde(default)]
    pub can_retire_images: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<MessageId>,
}

/// Portable member record carrying ONLY the member's public key and roles (never private keys).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortableMemberV1 {
    pub member_id: MemberId,
    pub member_vk: VerifyingKeySet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role_ids: Vec<RoleId>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub can_edit_news: bool,
}

/// Portable reply record with original author display label and UTC timestamp.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortableReplyV1 {
    pub author_name: String,
    pub body: String,
    pub created_at_ms: i64,
}

/// Portable topic record with original author display label, UTC timestamp, and replies.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortableTopicV1 {
    pub topic_id: MessageId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_id: Option<SectionId>,
    pub title: String,
    pub body: String,
    pub author_name: String,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replies: Vec<PortableReplyV1>,
}

/// Schema-independent portable forum snapshot for New Copy / future v2 breaking migration.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortableForumSnapshotV1 {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_text: Option<String>,
    #[serde(default)]
    pub notice_enabled: bool,
    #[serde(default = "default_true")]
    pub notice_show_label: bool,
    pub is_private: bool,
    #[serde(default)]
    pub sections: Vec<PortableSectionV1>,
    #[serde(default)]
    pub roles: Vec<PortableRoleV1>,
    #[serde(default)]
    pub members: Vec<PortableMemberV1>,
    #[serde(default)]
    pub topics: Vec<PortableTopicV1>,
}

/// Core archive payload signed by the forum's active owner.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ForumArchiveV1 {
    pub format: u32,
    pub exported_at_ms: i64,
    pub contract_revision: u32,
    /// Founding owner KeySetId (identifies `#/forum/<source_owner>`).
    pub source_owner: KeySetId,
    pub source_name: String,
    pub is_private: bool,
    pub contracts: Vec<ArchivedContractV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portable: Option<PortableForumSnapshotV1>,
}

/// Owner-signed envelope stored inside `.fora-archive` files.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignedForumArchiveV1 {
    pub payload: ForumArchiveV1,
    pub owner_keys: VerifyingKeySet,
    pub content_hash: [u8; 32],
    pub owner_signature: SignatureSet,
}

impl SignedForumArchiveV1 {
    /// Sign `payload` with the forum's active owner signing key.
    pub fn sign(payload: ForumArchiveV1, owner_sk: &ForaSigningKey) -> Self {
        let content_hash = *blake3::hash(&to_cbor_vec(&payload)).as_bytes();
        let owner_signature =
            owner_sk.sign_raw(FORUM_ARCHIVE_SIG_DOMAIN, &content_hash, HYBRID_DEFAULT);
        Self {
            payload,
            owner_keys: owner_sk.verifying_key(),
            content_hash,
            owner_signature,
        }
    }

    /// Fail-closed authenticity verification:
    /// 1. Validates format version and `content_hash == BLAKE3(CBOR(payload))`.
    /// 2. Verifies `owner_keys` belongs to `source_owner` (either directly as
    ///    founding owner, or as the verified active owner in the archived board's
    ///    cryptographic ownership chain after a handover).
    /// 3. Verifies the hybrid signature (`HYBRID_DEFAULT`) over `content_hash`.
    pub fn verify(&self) -> Result<(), String> {
        if self.payload.format != CURRENT_FORUM_ARCHIVE_FORMAT {
            return Err(format!(
                "Unsupported forum archive format version {}",
                self.payload.format
            ));
        }

        let computed_hash = *blake3::hash(&to_cbor_vec(&self.payload)).as_bytes();
        if computed_hash != self.content_hash {
            return Err("Forum archive content hash mismatch (file was altered).".to_string());
        }

        let signer_key_id = identity_key_set_id(&self.owner_keys);
        let authorized_owner = if signer_key_id == self.payload.source_owner {
            true
        } else {
            // Allow an active owner after a verified ownership handover if the
            // archive carries the verified board state proving that chain.
            self.payload
                .contracts
                .iter()
                .find(|c| c.kind == ContractKind::Board.label())
                .and_then(|board_entry| {
                    let params: ChatBoardParametersV1 =
                        fora_core::cbor_de::decode_slice(&board_entry.params_bytes).ok()?;
                    if params.owner != self.payload.source_owner {
                        return None;
                    }
                    verify_carry_forward_state(
                        ContractKind::Board,
                        &board_entry.params_bytes,
                        &board_entry.state_bytes,
                    )
                    .ok()?;
                    let state: ChatBoardStateV1 =
                        fora_core::cbor_de::decode_slice(&board_entry.state_bytes).ok()?;
                    let signer_member = MemberId::from(&self.owner_keys);
                    let active_owner_id = state.ownership.current_owner(&params);
                    Some(active_owner_id == signer_member)
                })
                .unwrap_or(false)
        };

        if !authorized_owner {
            return Err(
                "Forum archive is not signed by the legitimate owner of this forum.".to_string(),
            );
        }

        self.owner_keys
            .verify_exact(
                HYBRID_DEFAULT,
                FORUM_ARCHIVE_SIG_DOMAIN,
                &self.content_hash,
                &self.owner_signature,
            )
            .map_err(|err| format!("Invalid forum archive owner signature: {err}"))
    }
}

/// Preview metadata extracted after opening & verifying a `.fora-archive`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForumArchiveSummary {
    pub source_owner: KeySetId,
    pub source_owner_b58: String,
    pub source_name: String,
    pub exported_at_ms: i64,
    pub is_private: bool,
    pub contract_count: usize,
    pub has_portable: bool,
    pub section_count: usize,
    pub role_count: usize,
    pub member_count: usize,
    pub topic_count: usize,
    pub reply_count: usize,
}

pub fn summarize_archive(signed: &SignedForumArchiveV1) -> ForumArchiveSummary {
    let p = &signed.payload;
    let (section_count, role_count, member_count, topic_count, reply_count) =
        if let Some(ref snap) = p.portable {
            (
                snap.sections.iter().filter(|s| !s.is_group).count(),
                snap.roles.len(),
                snap.members.len(),
                snap.topics.len(),
                snap.topics.iter().map(|t| t.replies.len()).sum(),
            )
        } else {
            (0, 0, 0, 0, 0)
        };
    ForumArchiveSummary {
        source_owner: p.source_owner,
        source_owner_b58: bs58::encode(p.source_owner.as_bytes()).into_string(),
        source_name: p.source_name.clone(),
        exported_at_ms: p.exported_at_ms,
        is_private: p.is_private,
        contract_count: p.contracts.len(),
        has_portable: p.portable.is_some(),
        section_count,
        role_count,
        member_count,
        topic_count,
        reply_count,
    }
}

/// True when `bytes` begins with the encrypted `.fora-archive` magic header.
pub fn is_encrypted_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(FORUM_ARCHIVE_ENC_MAGIC)
}

fn derive_archive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| format!("Could not prepare archive passphrase: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Could not derive archive encryption key: {e}"))?;
    Ok(key)
}

/// Encode a signed forum archive as either plaintext (`FORAAR01`) or
/// Argon2id + ChaCha20Poly1305 encrypted (`FORAAE01`).
///
/// Refuses unencrypted export when `signed.payload.is_private && signed.payload.portable.is_some()`
/// so private forum plaintext is never written unencrypted to disk.
pub fn encode_archive(
    signed: &SignedForumArchiveV1,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, String> {
    let trimmed_pass = passphrase.map(str::trim).filter(|s| !s.is_empty());
    if signed.payload.is_private && signed.payload.portable.is_some() && trimmed_pass.is_none() {
        return Err(
            "A passphrase (at least 8 characters) is required when exporting a private forum with a portable snapshot."
                .to_string(),
        );
    }

    let mut plain = to_cbor_vec(signed);
    if let Some(pass) = trimmed_pass {
        if pass.chars().count() < MIN_PASSPHRASE {
            plain.zeroize();
            return Err("Archive passphrase must be at least 8 characters.".to_string());
        }
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);
        let mut key = derive_archive_key(pass, &salt)?;
        let cipher = ChaCha20Poly1305::new((&key).into());
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plain.as_slice())
            .map_err(|_| "Could not encrypt the forum archive.".to_string());
        key.zeroize();
        plain.zeroize();
        let ciphertext = ciphertext?;

        let mut out = Vec::with_capacity(
            FORUM_ARCHIVE_ENC_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len(),
        );
        out.extend_from_slice(FORUM_ARCHIVE_ENC_MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(FORUM_ARCHIVE_PLAIN_MAGIC.len() + plain.len());
        out.extend_from_slice(FORUM_ARCHIVE_PLAIN_MAGIC);
        out.extend_from_slice(&plain);
        Ok(out)
    }
}

/// Decode and cryptographically verify a `.fora-archive` file (plain or encrypted).
pub fn decode_archive(
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<SignedForumArchiveV1, String> {
    let mut plain = if bytes.starts_with(FORUM_ARCHIVE_ENC_MAGIC) {
        if bytes.len() < FORUM_ARCHIVE_ENC_MAGIC.len() + SALT_LEN + NONCE_LEN + 16 {
            return Err("This encrypted forum archive is incomplete.".to_string());
        }
        let pass = passphrase
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "This forum archive is encrypted. Enter its passphrase.".to_string())?;
        if pass.chars().count() < MIN_PASSPHRASE {
            return Err("Enter the archive passphrase (at least 8 characters).".to_string());
        }
        let salt_at = FORUM_ARCHIVE_ENC_MAGIC.len();
        let nonce_at = salt_at + SALT_LEN;
        let body_at = nonce_at + NONCE_LEN;
        let mut key = derive_archive_key(pass, &bytes[salt_at..nonce_at])?;
        let cipher = ChaCha20Poly1305::new((&key).into());
        let decrypted = cipher
            .decrypt(Nonce::from_slice(&bytes[nonce_at..body_at]), &bytes[body_at..])
            .map_err(|_| "Wrong passphrase, or the forum archive is damaged.".to_string());
        key.zeroize();
        decrypted?
    } else if bytes.starts_with(FORUM_ARCHIVE_PLAIN_MAGIC) {
        bytes[FORUM_ARCHIVE_PLAIN_MAGIC.len()..].to_vec()
    } else {
        return Err("This file is not a valid Fora forum archive (.fora-archive).".to_string());
    };

    let signed: Result<SignedForumArchiveV1, String> =
        fora_core::cbor_de::decode_slice(plain.as_slice())
            .map_err(|e| format!("Could not decode forum archive: {e}"));
    plain.zeroize();
    let signed = signed?;
    signed.verify()?;
    Ok(signed)
}

fn contract_kind_from_label(label: &str) -> Option<ContractKind> {
    match label {
        "board" => Some(ContractKind::Board),
        "section" => Some(ContractKind::Section),
        "topic" => Some(ContractKind::Topic),
        "member" => Some(ContractKind::Member),
        "profile" => Some(ContractKind::Profile),
        "secret" => Some(ContractKind::Secret),
        "moderation" => Some(ContractKind::Moderation),
        "activity" => Some(ContractKind::Activity),
        _ => None,
    }
}

/// Verified contract set generated when importing a portable snapshot as a New Copy.
pub struct NewCopyContractBundle {
    pub board_state: ChatBoardStateV1,
    pub member_shards: Vec<(MemberShardParametersV1, MemberShardStateV1)>,
    pub section_pages: Vec<(SectionParametersV1, SectionPageStateV1)>,
    pub topics: Vec<(TopicParamsV1, TopicStateV1)>,
}

fn seal_or_public(
    text: &[u8],
    board_secret: Option<&[u8; 32]>,
    secret_version: u32,
) -> SealedBytes {
    if let Some(secret) = board_secret {
        seal_bytes(text, secret, secret_version)
    } else {
        SealedBytes::public(text.to_vec())
    }
}

fn format_utc_date(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "unknown date".to_string())
}

/// Pure, deterministic builder that populates a new forum's `ChatBoardStateV1`
/// and constructs all fail-closed verified child contracts (`MemberShardStateV1`,
/// `SectionPageStateV1`, `TopicStateV1`) from a `PortableForumSnapshotV1`.
///
/// Every generated contract is verified via `verify_carry_forward_state` before
/// returning, so malformed states can never be published to Freenet.
#[allow(clippy::too_many_arguments)]
pub fn build_new_copy_contracts(
    mut base_board_state: ChatBoardStateV1,
    new_owner_sk: &ForaSigningKey,
    new_board_secret: Option<&[u8; 32]>,
    secret_version: u32,
    snapshot: &PortableForumSnapshotV1,
    name_override: Option<&str>,
    include_members_and_roles: bool,
    include_topics: bool,
    now_ms: i64,
) -> Result<NewCopyContractBundle, String> {
    let new_owner = new_owner_sk.key_set_id();
    let new_owner_id = new_owner_sk.member_id();
    let new_owner_vk = new_owner_sk.verifying_key();
    let now_sys = SystemTime::UNIX_EPOCH + Duration::from_millis(now_ms.max(0) as u64);

    // 1. Update board display metadata (name + description)
    let final_name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&snapshot.name);
    let mut cfg: Configuration = base_board_state.configuration.configuration.clone();
    cfg.owner_member_id = new_owner_id;
    cfg.configuration_version = cfg.configuration_version.saturating_add(1).max(1);
    cfg.privacy_mode = if new_board_secret.is_some() {
        PrivacyMode::Private
    } else {
        PrivacyMode::Public
    };
    cfg.display = BoardDisplayMetadata {
        name: seal_or_public(final_name.as_bytes(), new_board_secret, secret_version),
        description: snapshot
            .description
            .as_ref()
            .filter(|d| !d.trim().is_empty())
            .map(|d| seal_or_public(d.as_bytes(), new_board_secret, secret_version)),
    };
    base_board_state.configuration = AuthorizedConfigurationV1::new(cfg, new_owner_sk);

    // 2. News notice banner
    if let Some(ref notice_text) = snapshot.notice_text {
        if !notice_text.trim().is_empty() {
            let notice = BoardNoticeV1 {
                enabled: snapshot.notice_enabled,
                text: seal_or_public(notice_text.as_bytes(), new_board_secret, secret_version),
                version: 1,
                updated_at: now_sys,
                show_label: snapshot.notice_show_label,
            };
            base_board_state.notice =
                OptionalBoardNoticeV1(Some(AuthorizedBoardNoticeV1::new(notice, new_owner_sk)));
        }
    }

    // 3. Roles (always copied so section permissions stay valid)
    let mut known_role_ids: BTreeSet<RoleId> = BTreeSet::new();
    for r in &snapshot.roles {
        known_role_ids.insert(r.id);
        let role = Role {
            id: r.id,
            name: r.name.clone(),
            generation: 1,
            can_manage_access: r.can_manage_access,
            can_distribute_keys: r.can_distribute_keys,
            can_edit_posts: r.can_edit_posts,
            can_delete_posts: r.can_delete_posts,
            can_close_posts: r.can_close_posts,
            can_pin_posts: r.can_pin_posts,
            can_move_posts: r.can_move_posts,
            can_manage_trash: r.can_manage_trash,
            can_attach_images: r.can_attach_images,
            can_retire_images: r.can_retire_images,
            scope: r.scope.clone(),
            deleted: false,
            signed_at: now_sys,
        };
        base_board_state
            .roles
            .roles
            .push(AuthorizedRole::new(role, new_owner_sk));
    }

    // 4. Sections & groups
    let mut active_sections: Vec<&PortableSectionV1> = Vec::new();
    let mut section_by_id: HashMap<SectionId, &PortableSectionV1> = HashMap::new();
    for sec in &snapshot.sections {
        section_by_id.insert(sec.id, sec);
        let allowed_roles: Vec<RoleId> = sec
            .allowed_roles
            .iter()
            .copied()
            .filter(|rid| known_role_ids.contains(rid))
            .collect();
        let section_v1 = SectionV1 {
            id: sec.id,
            parent: sec.parent,
            name: sec.name.clone(),
            description: sec.description.clone(),
            icon: None,
            color: sec.color.clone(),
            allowed_roles,
            sealed_name: None,
            hidden: false,
            is_group: sec.is_group,
            sort_order: sec.sort_order,
            images_allowed: sec.images_allowed,
            auto_moderated_topics: sec.auto_moderated_topics,
            generation: 1,
            deleted: false,
            contract: None,
            signed_at: now_sys,
        };
        base_board_state
            .sections
            .sections
            .push(AuthorizedSectionV1::new(section_v1, new_owner_sk, None));
        if !sec.is_group {
            active_sections.push(sec);
        }
    }

    // 5. Optional pre-enrollment of archived members (public keys only!), roles & admins
    let mut member_shards_by_bucket: BTreeMap<u16, Vec<MemberShardEntryV1>> = BTreeMap::new();
    if include_members_and_roles {
        let mut seen_members: BTreeSet<MemberId> = BTreeSet::new();
        seen_members.insert(new_owner_id);
        for existing in &base_board_state.members.members {
            seen_members.insert(existing.member.id());
        }
        for m in &snapshot.members {
            let derived_id = MemberId::from(&m.member_vk);
            if derived_id != m.member_id || !seen_members.insert(derived_id) {
                continue;
            }
            let auth_member = AuthorizedMember::new(
                Member {
                    owner_member_id: new_owner_id,
                    invited_by: new_owner_id,
                    member_vk: m.member_vk.clone(),
                    join_proof: None,
                    open_join: None,
                },
                new_owner_sk,
            );
            let bucket = member_shard_bucket(&derived_id);
            member_shards_by_bucket
                .entry(bucket)
                .or_default()
                .push(MemberShardEntryV1 {
                    member: auth_member,
                    invite_chain: Vec::new(),
                    invite_token: None,
                    ownership_transfers: Vec::new(),
                    board_config: None,
                    grandfathered_proof: None,
                });

            if m.is_admin {
                let admin = Admin {
                    member_id: derived_id,
                    generation: 1,
                    signed_at: now_sys,
                    appointed_at: Some(now_sys),
                    can_edit_news: m.can_edit_news,
                };
                base_board_state
                    .admin
                    .admins
                    .push(AuthorizedAdmin::new(admin, new_owner_sk));
            }
            for &rid in &m.role_ids {
                if known_role_ids.contains(&rid) {
                    let assignment = RoleAssignment {
                        role_id: rid,
                        member_id: derived_id,
                        generation: 1,
                        revoked: false,
                        signed_at: now_sys,
                    };
                    base_board_state
                        .roles
                        .assignments
                        .push(AuthorizedRoleAssignment::new(assignment, new_owner_sk));
                }
            }
        }
    }

    // Verify the new board state's slim-root network projection fail-closed.
    let board_params = ChatBoardParametersV1 { owner: new_owner };
    let slim_board_state = base_board_state.slim_root_projection();
    verify_carry_forward_state(
        ContractKind::Board,
        &to_cbor_vec(&board_params),
        &to_cbor_vec(&slim_board_state),
    )
    .map_err(|e| format!("New copy board state failed verification: {e}"))?;

    // Build verified MemberShardStateV1 for every bucket with pre-enrolled members.
    let mut member_shards = Vec::new();
    for (bucket, entries) in member_shards_by_bucket {
        let params = MemberShardParametersV1::new(new_owner, bucket);
        let mut state = MemberShardStateV1::default();
        state
            .apply_delta(
                &params,
                &MemberShardDeltaV1 {
                    owner_keys: Some(new_owner_vk.clone()),
                    entries,
                    ..Default::default()
                },
            )
            .map_err(|e| format!("New copy member shard {bucket} delta failed: {e}"))?;
        verify_carry_forward_state(
            ContractKind::Member,
            &to_cbor_vec(&params),
            &to_cbor_vec(&state),
        )
        .map_err(|e| format!("New copy member shard {bucket} failed verification: {e}"))?;
        member_shards.push((params, state));
    }

    // Build section ancestor chain helper (root -> ... -> section).
    let build_section_chain = |sec_id: SectionId| -> Vec<SectionId> {
        let mut chain = Vec::new();
        let mut cur = Some(sec_id);
        let mut guard = 0usize;
        while let Some(id) = cur {
            if guard > 16 {
                break;
            }
            guard += 1;
            chain.push(id);
            cur = section_by_id.get(&id).and_then(|s| s.parent);
        }
        chain.reverse();
        chain
    };

    // 6. Build SectionPageStateV1 (page 0) for each active section + TopicStateV1 for imported topics
    let mut section_entries_map: BTreeMap<SectionId, Vec<AuthorizedTopicEntryV1>> = BTreeMap::new();
    let mut topics = Vec::new();

    if include_topics {
        let policy = TopicPolicyV1 {
            updated_at: now_ms,
            ..Default::default()
        };
        let base_authority = TopicAuthorityV1 {
            policy: Some(AuthorizedTopicPolicyV1::new(policy, new_owner_sk)),
            ..Default::default()
        };

        for (topic_idx, t) in snapshot.topics.iter().enumerate() {
            let valid_section = t
                .section_id
                .filter(|sid| section_by_id.get(sid).is_some_and(|s| !s.is_group));
            let section_chain = valid_section
                .map(&build_section_chain)
                .unwrap_or_default();

            let mut topic_id_bytes = *t.topic_id.as_bytes();
            if topic_id_bytes == [0u8; 32] {
                let fallback = format!("imported-topic-{topic_idx}-{now_ms}");
                topic_id_bytes = *blake3::hash(fallback.as_bytes()).as_bytes();
            }

            let attributed_body = format!(
                "> *Archived import from @{} · {}*\n\n{}",
                t.author_name,
                format_utc_date(t.created_at_ms),
                t.body
            );
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(topic_idx as u64).to_le_bytes());

            let header = AuthorizedTopicHeaderV1::new(
                TopicHeaderV1 {
                    topic_id: topic_id_bytes,
                    author: new_owner_id,
                    author_key: new_owner_vk.clone(),
                    section: None,
                    section_chain: Vec::new(),
                    title: seal_or_public(t.title.as_bytes(), new_board_secret, secret_version),
                    body: seal_or_public(
                        attributed_body.as_bytes(),
                        new_board_secret,
                        secret_version,
                    ),
                    images: Vec::new(),
                    auto_moderated: false,
                    initial_post_pow_bits: 0,
                    post_pow_nonce: None,
                    created_at: t.created_at_ms.max(1),
                    nonce,
                },
                new_owner_sk,
            );
            let header_hash = header.hash();

            let mut posts = BTreeMap::new();
            for (reply_idx, r) in t.replies.iter().enumerate() {
                let attributed_reply = format!(
                    "> *Reply by @{} · {}*\n\n{}",
                    r.author_name,
                    format_utc_date(r.created_at_ms),
                    r.body
                );
                let mut r_nonce = [0u8; 16];
                r_nonce[..8].copy_from_slice(&(reply_idx as u64 + 1).to_le_bytes());
                r_nonce[8..16].copy_from_slice(&(topic_idx as u64 + 1).to_le_bytes());
                let post = AuthorizedTopicPostV1::new(
                    TopicPostV1 {
                        author: new_owner_id,
                        parent: None,
                        content: seal_or_public(
                            attributed_reply.as_bytes(),
                            new_board_secret,
                            secret_version,
                        ),
                        images: Vec::new(),
                        created_at: r.created_at_ms.max(t.created_at_ms.max(1)),
                        nonce: r_nonce,
                        post_pow_nonce: None,
                    },
                    new_owner_sk,
                );
                posts.insert(post.id(), post);
            }

            let topic_params = TopicParamsV1::new(new_owner, topic_id_bytes, 0);
            let topic_state = TopicStateV1 {
                board_owner_keys: Some(new_owner_vk.clone()),
                header: Some(header),
                authority: base_authority.clone(),
                participants: Vec::new(),
                posts,
                generation: TopicGenerationV1::new(0),
                ..Default::default()
            };
            verify_carry_forward_state(
                ContractKind::Topic,
                &to_cbor_vec(&topic_params),
                &to_cbor_vec(&topic_state),
            )
            .map_err(|e| format!("New copy topic #{topic_idx} failed verification: {e}"))?;
            topics.push((topic_params, topic_state));

            if let Some(sec_id) = valid_section {
                let preview_text: String = t.body.chars().take(180).collect();
                let entry = AuthorizedTopicEntryV1::new(
                    TopicEntryV1 {
                        topic_id: MessageId::from_bytes(topic_id_bytes),
                        part: 0,
                        protocol_version: 1,
                        author: new_owner_id,
                        section: Some(sec_id),
                        section_chain,
                        title: seal_or_public(
                            t.title.as_bytes(),
                            new_board_secret,
                            secret_version,
                        ),
                        preview: seal_or_public(
                            preview_text.as_bytes(),
                            new_board_secret,
                            secret_version,
                        ),
                        header_hash,
                        created_at: t.created_at_ms.max(1),
                        generation: 1,
                    },
                    new_owner_sk,
                );
                section_entries_map.entry(sec_id).or_default().push(entry);
            }
        }
    }

    let mut section_pages = Vec::new();
    for sec in active_sections {
        let params = SectionParametersV1 {
            owner: new_owner,
            section: sec.id,
            page: 0,
        };
        let chain = build_section_chain(sec.id);
        let allowed_roles: Vec<RoleId> = sec
            .allowed_roles
            .iter()
            .copied()
            .filter(|rid| known_role_ids.contains(rid))
            .collect();
        let header = AuthorizedSectionPageHeaderV1::new(
            SectionPageHeaderV1 {
                board: new_owner,
                section: sec.id,
                section_chain: chain,
                page: 0,
                page_size: fora_core::board_state::pages::DEFAULT_TOPIC_PAGE_SIZE,
                allowed_roles,
                created_at: now_ms.max(1),
            },
            new_owner_sk,
        );
        let mut state = SectionPageStateV1 {
            owner_keys: Some(new_owner_vk.clone()),
            header: Some(header),
            ..Default::default()
        };
        if let Some(entries) = section_entries_map.remove(&sec.id) {
            if !entries.is_empty() {
                state
                    .apply_delta(
                        &params,
                        &SectionPageDeltaV1 {
                            entries,
                            ..Default::default()
                        },
                    )
                    .map_err(|e| format!("New copy section {:?} delta failed: {e}", sec.id))?;
            }
        }
        verify_carry_forward_state(
            ContractKind::Section,
            &to_cbor_vec(&params),
            &to_cbor_vec(&state),
        )
        .map_err(|e| format!("New copy section {:?} failed verification: {e}", sec.id))?;
        section_pages.push((params, state));
    }

    Ok(NewCopyContractBundle {
        board_state: base_board_state,
        member_shards,
        section_pages,
        topics,
    })
}

// ============================================================================
// Reactive async Export / Restore / New Copy orchestration
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ForumArchiveOpKind {
    #[default]
    None,
    Export,
    FaithfulRestore,
    ImportNewCopy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ForumArchiveOpPhase {
    #[default]
    Idle,
    Running,
    Completed,
    Cancelled,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ForumArchiveProgress {
    pub op: ForumArchiveOpKind,
    pub owner: Option<KeySetId>,
    pub phase: ForumArchiveOpPhase,
    pub step: String,
    pub processed: usize,
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub message: Option<String>,
}

impl ForumArchiveProgress {
    pub fn is_running(&self) -> bool {
        self.phase == ForumArchiveOpPhase::Running
    }
}

pub static FORUM_ARCHIVE_PROGRESS: GlobalSignal<ForumArchiveProgress> =
    Global::new(ForumArchiveProgress::default);

static ARCHIVE_CANCEL: AtomicBool = AtomicBool::new(false);

pub fn cancel_archive_op() {
    ARCHIVE_CANCEL.store(true, Ordering::SeqCst);
}

fn is_archive_cancelled() -> bool {
    ARCHIVE_CANCEL.load(Ordering::SeqCst)
}

fn update_progress(f: impl FnOnce(&mut ForumArchiveProgress)) {
    FORUM_ARCHIVE_PROGRESS.with_mut(f);
}

fn set_archive_error(err: String) {
    update_progress(|p| {
        p.phase = ForumArchiveOpPhase::Error;
        p.step.clear();
        p.message = Some(err);
    });
}

fn set_archive_cancelled() {
    update_progress(|p| {
        p.phase = ForumArchiveOpPhase::Cancelled;
        p.step.clear();
    });
}

async fn fetch_verified_current_or_legacy(
    kind: ContractKind,
    params_bytes: &[u8],
    hint_version: Option<&'static str>,
) -> Option<(Vec<u8>, Option<&'static str>)> {
    if is_archive_cancelled() {
        return None;
    }
    let current_hash = kind.wasm_asset().code_hash_bytes();
    let current_key = contract_key_from_code_hash(current_hash, params_bytes);
    if let Some(bytes) = fetch_contract_bytes(*current_key.id(), false).await {
        if !bytes.is_empty() && verify_carry_forward_state(kind, params_bytes, &bytes).is_ok() {
            return Some((bytes, None));
        }
    }
    let candidates = build_deep_probe_order(kind.raw_legacy_entries(), current_hash, hint_version);
    for gen in candidates {
        if is_archive_cancelled() {
            return None;
        }
        let legacy_key = contract_key_from_code_hash(gen.code_hash, params_bytes);
        if let Some(bytes) = fetch_contract_bytes(*legacy_key.id(), true).await {
            if !bytes.is_empty() && verify_carry_forward_state(kind, params_bytes, &bytes).is_ok() {
                return Some((bytes, Some(gen.version)));
            }
        }
    }
    None
}

fn decode_sealed_to_string(
    sealed: &SealedBytes,
    secrets: &HashMap<u32, [u8; 32]>,
) -> Option<String> {
    unseal_bytes_with_secrets(sealed, secrets)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

fn slugify_filename(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == ' ' || ch == '-' || ch == '_') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "forum".to_string()
    } else {
        trimmed
    }
}

#[cfg(target_arch = "wasm32")]
fn trigger_archive_download(filename: &str, bytes: &[u8]) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    let parts = js_sys::Array::new();
    parts.push(&js_sys::Uint8Array::from(bytes));
    let blob = web_sys::Blob::new_with_u8_array_sequence(&parts)
        .map_err(|e| format!("Could not create archive file: {e:?}"))?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|e| format!("Could not create download link: {e:?}"))?;
    let document = web_sys::window()
        .and_then(|w| w.document())
        .ok_or("No browser document")?;
    let anchor = document
        .create_element("a")
        .map_err(|e| format!("Could not create download link: {e:?}"))?;
    anchor.set_attribute("href", &url).ok();
    anchor.set_attribute("download", filename).ok();
    if let Some(body) = document.body() {
        let _ = body.append_child(&anchor);
    }
    if let Ok(html) = anchor.clone().dyn_into::<web_sys::HtmlElement>() {
        html.click();
    }
    anchor.remove();
    crate::util::safe_spawn_local(async move {
        crate::util::sleep(Duration::from_secs(5)).await;
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn trigger_archive_download(_filename: &str, _bytes: &[u8]) -> Result<(), String> {
    Ok(())
}

/// Start an owner-signed export of `owner`'s entire forum into a `.fora-archive`
/// file download. Strictly requires the caller to hold the active owner signing key.
pub fn start_export_forum_archive(
    owner: KeySetId,
    passphrase: String,
    include_portable: bool,
    full_shard_scan: bool,
) {
    if FORUM_ARCHIVE_PROGRESS.peek().is_running() {
        return;
    }

    let (owner_sk, local_board_state, secrets, is_private, local_name) = {
        let boards = BOARDS.peek();
        let Some(bd) = boards.map.get(&owner) else {
            set_archive_error("Forum not found on this device.".to_string());
            return;
        };
        if !bd.is_active_owner() {
            set_archive_error("Only the forum owner can export a signed forum archive.".to_string());
            return;
        }
        let (sk, _) = bd.management_signer();
        let is_priv =
            bd.board_state.configuration.configuration.privacy_mode == PrivacyMode::Private;
        let name = bd.display_name();
        (
            sk,
            bd.board_state.clone(),
            bd.secrets.clone(),
            is_priv,
            name,
        )
    };

    let pass_opt = {
        let trimmed = passphrase.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    };

    if is_private && include_portable && pass_opt.is_none() {
        set_archive_error(
            "A passphrase (at least 8 characters) is required when exporting a private forum with a portable snapshot."
                .to_string(),
        );
        return;
    }
    if let Some(ref p) = pass_opt {
        if p.chars().count() < MIN_PASSPHRASE {
            set_archive_error("Archive passphrase must be at least 8 characters.".to_string());
            return;
        }
    }

    ARCHIVE_CANCEL.store(false, Ordering::SeqCst);
    *FORUM_ARCHIVE_PROGRESS.write() = ForumArchiveProgress {
        op: ForumArchiveOpKind::Export,
        owner: Some(owner),
        phase: ForumArchiveOpPhase::Running,
        step: "Board".to_string(),
        ..Default::default()
    };

    crate::util::safe_spawn_local(async move {
        let mut hint_version: Option<&'static str> = match board_migration_state(&owner) {
            Some(BoardMigrationState::MigratedFrom(ver)) => Some(ver),
            _ => None,
        };
        let mut archived_contracts: Vec<ArchivedContractV1> = Vec::new();
        let mut nicknames: HashMap<MemberId, String> = HashMap::new();
        let mut members_by_id: BTreeMap<MemberId, VerifyingKeySet> = BTreeMap::new();
        let mut portable_topics: Vec<PortableTopicV1> = Vec::new();

        // 1. Board root
        let board_params_bytes = to_cbor_vec(&ChatBoardParametersV1 { owner });
        let board_state = if let Some((bytes, ver)) =
            fetch_verified_current_or_legacy(ContractKind::Board, &board_params_bytes, hint_version)
                .await
        {
            if let Some(v) = ver {
                hint_version = Some(v);
            }
            archived_contracts.push(ArchivedContractV1 {
                kind: ContractKind::Board.label().to_string(),
                params_bytes: board_params_bytes,
                state_bytes: bytes.clone(),
            });
            update_progress(|p| {
                p.processed += 1;
                p.succeeded += 1;
            });
            fora_core::cbor_de::decode_slice::<ChatBoardStateV1>(&bytes)
                .unwrap_or(local_board_state)
        } else {
            // Fall back to verified local board slim-root projection if offline
            let local_bytes = to_cbor_vec(&local_board_state.slim_root_projection());
            if verify_carry_forward_state(ContractKind::Board, &board_params_bytes, &local_bytes)
                .is_ok()
            {
                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Board.label().to_string(),
                    params_bytes: board_params_bytes,
                    state_bytes: local_bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }
            local_board_state
        };

        if is_archive_cancelled() {
            set_archive_cancelled();
            return;
        }

        inspect_board_lineage(owner, &board_state);
        if hint_version.is_none() {
            if let Some(BoardMigrationState::MigratedFrom(ver)) = board_migration_state(&owner) {
                hint_version = Some(ver);
            }
        }

        let mut section_ids: BTreeSet<SectionId> = BTreeSet::new();
        let mut topic_section_map: BTreeMap<MessageId, Option<SectionId>> = BTreeMap::new();
        let mut known_members: BTreeSet<MemberId> = BTreeSet::new();
        known_members.insert(MemberId::from(owner));

        for sec in &board_state.sections.sections {
            if !sec.section.deleted && !sec.section.is_group {
                section_ids.insert(sec.section.id);
            }
        }
        for entry in &board_state.topics.entries {
            topic_section_map.insert(entry.entry.topic_id, entry.entry.section);
            known_members.insert(entry.entry.author);
        }
        for m in &board_state.members.members {
            let id = m.member.id();
            known_members.insert(id);
            members_by_id.insert(id, m.member.member_vk.clone());
        }
        for info_entry in &board_state.member_info.member_info {
            let id = info_entry.member_info.member_id;
            known_members.insert(id);
            if let Some(nick) =
                decode_sealed_to_string(&info_entry.member_info.preferred_nickname, &secrets)
            {
                nicknames.insert(id, nick);
            }
        }
        for sec_b in SECTION_BOARDS.peek().values() {
            if sec_b.params.owner == owner {
                section_ids.insert(sec_b.params.section);
                for entry in sec_b.state.effective_entries() {
                    topic_section_map
                        .entry(entry.entry.topic_id)
                        .or_insert(entry.entry.section.or(Some(sec_b.params.section)));
                    known_members.insert(entry.entry.author);
                }
            }
        }
        for topic in TOPIC_CACHE.peek().values() {
            if topic.params.board_owner == owner {
                topic_section_map
                    .entry(MessageId::from_bytes(topic.params.topic_id))
                    .or_insert(None);
            }
        }

        // 2. Sections & all pages
        let section_list: Vec<SectionId> = section_ids.iter().copied().collect();
        for (idx, sec_id) in section_list.iter().copied().enumerate() {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            update_progress(|p| {
                p.step = format!("Sections ({}/{})", idx + 1, section_list.len());
            });
            let p0_params = to_cbor_vec(&SectionParametersV1 {
                owner,
                section: sec_id,
                page: 0,
            });
            let mut extra_pages = Vec::new();
            if let Some((bytes, _)) =
                fetch_verified_current_or_legacy(ContractKind::Section, &p0_params, hint_version)
                    .await
            {
                if let Ok(ps) = fora_core::cbor_de::decode_slice::<SectionPageStateV1>(&bytes) {
                    for entry in ps.effective_entries() {
                        topic_section_map
                            .insert(entry.entry.topic_id, entry.entry.section.or(Some(sec_id)));
                        known_members.insert(entry.entry.author);
                    }
                    for page_num in ps.topic_pages.pages() {
                        if page_num > 0 {
                            extra_pages.push(page_num);
                        }
                    }
                }
                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Section.label().to_string(),
                    params_bytes: p0_params,
                    state_bytes: bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }
            for page_num in extra_pages {
                if is_archive_cancelled() {
                    set_archive_cancelled();
                    return;
                }
                let pg_params = to_cbor_vec(&SectionParametersV1 {
                    owner,
                    section: sec_id,
                    page: page_num,
                });
                if let Some((bytes, _)) = fetch_verified_current_or_legacy(
                    ContractKind::Section,
                    &pg_params,
                    hint_version,
                )
                .await
                {
                    if let Ok(ps) = fora_core::cbor_de::decode_slice::<SectionPageStateV1>(&bytes) {
                        for entry in ps.effective_entries() {
                            topic_section_map.insert(
                                entry.entry.topic_id,
                                entry.entry.section.or(Some(sec_id)),
                            );
                            known_members.insert(entry.entry.author);
                        }
                    }
                    archived_contracts.push(ArchivedContractV1 {
                        kind: ContractKind::Section.label().to_string(),
                        params_bytes: pg_params,
                        state_bytes: bytes,
                    });
                    update_progress(|p| {
                        p.processed += 1;
                        p.succeeded += 1;
                    });
                }
            }
        }

        // 3. Member, Profile & Secret shards (collect member VKs & nicknames BEFORE building portable topics!)
        let (member_buckets, profile_buckets, secret_buckets) = if full_shard_scan {
            (
                (0..MEMBER_SHARD_COUNT).collect::<BTreeSet<_>>(),
                (0..PROFILE_SHARD_COUNT).collect::<BTreeSet<_>>(),
                (0..SECRET_SHARD_COUNT).collect::<BTreeSet<_>>(),
            )
        } else {
            let cm: Vec<u16> = MEMBER_SHARDS
                .peek()
                .values()
                .filter(|s| s.params.owner == owner)
                .map(|s| s.params.bucket)
                .collect();
            let cp: Vec<u16> = PROFILE_SHARDS
                .peek()
                .values()
                .filter(|s| s.params.owner == owner)
                .map(|s| s.params.bucket)
                .collect();
            let cs: Vec<u16> = SECRET_SHARDS
                .peek()
                .values()
                .filter(|s| s.params.owner == owner)
                .map(|s| s.params.bucket)
                .collect();
            collect_known_shard_buckets(known_members.iter().copied(), cm, cp, cs)
        };

        let total_shards = member_buckets.len() + profile_buckets.len() + secret_buckets.len();
        let mut shard_idx = 0usize;

        for bucket in member_buckets {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            shard_idx += 1;
            update_progress(|p| p.step = format!("Shards ({shard_idx}/{total_shards})"));
            let params = to_cbor_vec(&MemberShardParametersV1::new(owner, bucket));
            if let Some((bytes, _)) =
                fetch_verified_current_or_legacy(ContractKind::Member, &params, hint_version).await
            {
                if let Ok(ms) = fora_core::cbor_de::decode_slice::<MemberShardStateV1>(&bytes) {
                    for entry in &ms.entries {
                        let id = entry.member.member.id();
                        known_members.insert(id);
                        members_by_id.insert(id, entry.member.member.member_vk.clone());
                    }
                }
                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Member.label().to_string(),
                    params_bytes: params,
                    state_bytes: bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }
        }

        for bucket in profile_buckets {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            shard_idx += 1;
            update_progress(|p| p.step = format!("Shards ({shard_idx}/{total_shards})"));
            let params = to_cbor_vec(&ProfileShardParametersV1::new(owner, bucket));
            if let Some((bytes, _)) =
                fetch_verified_current_or_legacy(ContractKind::Profile, &params, hint_version).await
            {
                if let Ok(ps) = fora_core::cbor_de::decode_slice::<ProfileStateV1>(&bytes) {
                    for entry in &ps.entries {
                        if let Some(nick) =
                            decode_sealed_to_string(&entry.info.preferred_nickname, &secrets)
                        {
                            nicknames.insert(entry.info.member_id, nick);
                        }
                    }
                }
                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Profile.label().to_string(),
                    params_bytes: params,
                    state_bytes: bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }
        }

        for bucket in secret_buckets {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            shard_idx += 1;
            update_progress(|p| p.step = format!("Shards ({shard_idx}/{total_shards})"));
            let params = to_cbor_vec(&SecretShardParametersV1 { owner, bucket });
            if let Some((bytes, _)) =
                fetch_verified_current_or_legacy(ContractKind::Secret, &params, hint_version).await
            {
                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Secret.label().to_string(),
                    params_bytes: params,
                    state_bytes: bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }
        }

        // 4. Topics & all continuation parts
        let topic_list: Vec<(MessageId, Option<SectionId>)> =
            topic_section_map.iter().map(|(&k, &v)| (k, v)).collect();
        for (idx, (tid, sec_id)) in topic_list.iter().copied().enumerate() {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            update_progress(|p| p.step = format!("Topics ({}/{})", idx + 1, topic_list.len()));

            let mut next_part: Option<u32> = Some(0);
            let mut visited: BTreeSet<u32> = BTreeSet::new();
            let mut current_portable_topic: Option<PortableTopicV1> = None;

            while let Some(part) = next_part.take() {
                if is_archive_cancelled() {
                    set_archive_cancelled();
                    return;
                }
                if part > MAX_TOPIC_PARTS || !visited.insert(part) {
                    break;
                }
                let params = to_cbor_vec(&TopicParamsV1::new(owner, *tid.as_bytes(), part));
                let Some((bytes, _)) =
                    fetch_verified_current_or_legacy(ContractKind::Topic, &params, hint_version)
                        .await
                else {
                    break;
                };

                if include_portable {
                    if part == 0 {
                        if let Ok(head) = fora_core::cbor_de::decode_slice::<TopicStateV1>(&bytes) {
                            for p_rec in &head.participants {
                                members_by_id
                                    .entry(p_rec.record.member_id)
                                    .or_insert_with(|| p_rec.record.member_vk.clone());
                            }
                            if let Some(ref hdr) = head.header {
                                let title = decode_sealed_to_string(&hdr.header.title, &secrets)
                                    .unwrap_or_else(|| "(Encrypted topic)".to_string());
                                let body = decode_sealed_to_string(&hdr.header.body, &secrets)
                                    .unwrap_or_default();
                                let author_name = nicknames
                                    .get(&hdr.header.author)
                                    .cloned()
                                    .unwrap_or_else(|| hdr.header.author.to_string());
                                let mut replies = Vec::new();
                                for post in head.posts.values() {
                                    if head.is_deleted(post.id()) {
                                        continue;
                                    }
                                    if let Some(reply_body) =
                                        decode_sealed_to_string(&post.post.content, &secrets)
                                    {
                                        let r_author = nicknames
                                            .get(&post.post.author)
                                            .cloned()
                                            .unwrap_or_else(|| post.post.author.to_string());
                                        replies.push(PortableReplyV1 {
                                            author_name: r_author,
                                            body: reply_body,
                                            created_at_ms: post.post.created_at,
                                        });
                                    }
                                }
                                replies.sort_by_key(|r| r.created_at_ms);
                                current_portable_topic = Some(PortableTopicV1 {
                                    topic_id: tid,
                                    section_id: sec_id.or(hdr.header.section),
                                    title,
                                    body,
                                    author_name,
                                    created_at_ms: hdr.header.created_at,
                                    replies,
                                });
                            }
                            next_part = head.generation.next_part;
                        }
                    } else if let Ok(page) =
                        fora_core::cbor_de::decode_slice::<TopicPageStateV1>(&bytes)
                    {
                        if let Some(ref mut pt) = current_portable_topic {
                            for post in page.posts.values() {
                                if page.is_deleted(post.id()) {
                                    continue;
                                }
                                if let Some(reply_body) =
                                    decode_sealed_to_string(&post.post.content, &secrets)
                                {
                                    let r_author = nicknames
                                        .get(&post.post.author)
                                        .cloned()
                                        .unwrap_or_else(|| post.post.author.to_string());
                                    pt.replies.push(PortableReplyV1 {
                                        author_name: r_author,
                                        body: reply_body,
                                        created_at_ms: post.post.created_at,
                                    });
                                }
                            }
                            pt.replies.sort_by_key(|r| r.created_at_ms);
                        }
                        next_part = page.generation.next_part;
                    }
                } else if part == 0 {
                    if let Ok(head) = fora_core::cbor_de::decode_slice::<TopicStateV1>(&bytes) {
                        next_part = head.generation.next_part;
                    }
                } else if let Ok(page) =
                    fora_core::cbor_de::decode_slice::<TopicPageStateV1>(&bytes)
                {
                    next_part = page.generation.next_part;
                }

                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Topic.label().to_string(),
                    params_bytes: params,
                    state_bytes: bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }

            if let Some(pt) = current_portable_topic {
                portable_topics.push(pt);
            }
        }

        // 5. Activity & Moderation feeds
        let mut feed_scopes: Vec<Option<SectionId>> = Vec::with_capacity(section_list.len() + 1);
        feed_scopes.push(None);
        for sec_id in &section_list {
            feed_scopes.push(Some(*sec_id));
        }
        for (idx, scope) in feed_scopes.iter().copied().enumerate() {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            update_progress(|p| p.step = format!("Feeds ({}/{})", idx + 1, feed_scopes.len()));

            let act_params = to_cbor_vec(&ActivityParametersV1 {
                owner,
                section: scope,
            });
            if let Some((bytes, _)) =
                fetch_verified_current_or_legacy(ContractKind::Activity, &act_params, hint_version)
                    .await
            {
                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Activity.label().to_string(),
                    params_bytes: act_params,
                    state_bytes: bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }

            let mod_params = to_cbor_vec(&ModerationParametersV1 {
                owner,
                section: scope,
            });
            if let Some((bytes, _)) = fetch_verified_current_or_legacy(
                ContractKind::Moderation,
                &mod_params,
                hint_version,
            )
            .await
            {
                archived_contracts.push(ArchivedContractV1 {
                    kind: ContractKind::Moderation.label().to_string(),
                    params_bytes: mod_params,
                    state_bytes: bytes,
                });
                update_progress(|p| {
                    p.processed += 1;
                    p.succeeded += 1;
                });
            }
        }

        // 6. Assemble PortableForumSnapshotV1 if requested
        let portable = if include_portable {
            let description = board_state
                .configuration
                .configuration
                .display
                .description
                .as_ref()
                .and_then(|d| decode_sealed_to_string(d, &secrets));
            let (notice_text, notice_enabled, notice_show_label) =
                if let Some(ref auth_notice) = board_state.notice.0 {
                    (
                        decode_sealed_to_string(&auth_notice.notice.text, &secrets),
                        auth_notice.notice.enabled,
                        auth_notice.notice.show_label,
                    )
                } else {
                    (None, false, true)
                };

            let sections: Vec<PortableSectionV1> = board_state
                .sections
                .sections
                .iter()
                .filter(|s| !s.section.deleted)
                .map(|s| PortableSectionV1 {
                    id: s.section.id,
                    parent: s.section.parent,
                    name: s.section.name.clone(),
                    description: s.section.description.clone(),
                    color: s.section.color.clone(),
                    is_group: s.section.is_group,
                    sort_order: s.section.sort_order,
                    images_allowed: s.section.images_allowed,
                    auto_moderated_topics: s.section.auto_moderated_topics,
                    allowed_roles: s.section.allowed_roles.clone(),
                })
                .collect();

            let roles: Vec<PortableRoleV1> = board_state
                .roles
                .roles
                .iter()
                .filter(|r| !r.role.deleted)
                .map(|r| PortableRoleV1 {
                    id: r.role.id,
                    name: r.role.name.clone(),
                    can_manage_access: r.role.can_manage_access,
                    can_distribute_keys: r.role.can_distribute_keys,
                    can_edit_posts: r.role.can_edit_posts,
                    can_delete_posts: r.role.can_delete_posts,
                    can_close_posts: r.role.can_close_posts,
                    can_pin_posts: r.role.can_pin_posts,
                    can_move_posts: r.role.can_move_posts,
                    can_manage_trash: r.role.can_manage_trash,
                    can_attach_images: r.role.can_attach_images,
                    can_retire_images: r.role.can_retire_images,
                    scope: r.role.scope.clone(),
                })
                .collect();

            let active_admins: HashMap<MemberId, bool> = board_state
                .admin
                .admins
                .iter()
                .filter(|a| !board_state.admin.revoked.iter().any(|rev| {
                    rev.revocation.member_id == a.admin.member_id
                        && rev.revocation.generation >= a.admin.generation
                }))
                .map(|a| (a.admin.member_id, a.admin.can_edit_news))
                .collect();

            let mut roles_by_member: HashMap<MemberId, Vec<RoleId>> = HashMap::new();
            for asg in &board_state.roles.assignments {
                if !asg.assignment.revoked {
                    roles_by_member
                        .entry(asg.assignment.member_id)
                        .or_default()
                        .push(asg.assignment.role_id);
                }
            }

            let members: Vec<PortableMemberV1> = members_by_id
                .into_iter()
                .map(|(member_id, member_vk)| {
                    let admin_flag = active_admins.get(&member_id).copied();
                    PortableMemberV1 {
                        member_id,
                        member_vk,
                        nickname: nicknames.get(&member_id).cloned(),
                        role_ids: roles_by_member.remove(&member_id).unwrap_or_default(),
                        is_admin: admin_flag.is_some(),
                        can_edit_news: admin_flag.unwrap_or(false),
                    }
                })
                .collect();

            portable_topics.sort_by_key(|t| t.created_at_ms);

            Some(PortableForumSnapshotV1 {
                name: local_name.clone(),
                description,
                notice_text,
                notice_enabled,
                notice_show_label,
                is_private,
                sections,
                roles,
                members,
                topics: portable_topics,
            })
        } else {
            None
        };

        let now_ms = chrono::Utc::now().timestamp_millis();
        let archive_payload = ForumArchiveV1 {
            format: CURRENT_FORUM_ARCHIVE_FORMAT,
            exported_at_ms: now_ms,
            contract_revision: fora_core::CONTRACT_REVISION,
            source_owner: owner,
            source_name: local_name.clone(),
            is_private,
            contracts: archived_contracts,
            portable,
        };

        update_progress(|p| p.step = "Signing & packaging".to_string());
        let signed = SignedForumArchiveV1::sign(archive_payload, &owner_sk);
        match encode_archive(&signed, pass_opt.as_deref()) {
            Ok(bytes) => {
                let date = chrono::Utc::now().format("%Y%m%d-%H%M");
                let slug = slugify_filename(&local_name);
                let filename = format!("fora-forum-{slug}-{date}.fora-archive");
                match trigger_archive_download(&filename, &bytes) {
                    Ok(()) => {
                        let count = signed.payload.contracts.len();
                        info!(
                            "Exported signed forum archive '{filename}' ({} bytes, {count} contracts)",
                            bytes.len()
                        );
                        update_progress(|p| {
                            p.phase = ForumArchiveOpPhase::Completed;
                            p.step.clear();
                            p.message = Some(format!("{filename} ({count} contracts)"));
                        });
                    }
                    Err(err) => set_archive_error(err),
                }
            }
            Err(err) => set_archive_error(err),
        }
    });
}

/// Faithful Restore (Non-Breaking, Owner-only): re-publishes every fail-closed
/// verified contract from `signed` onto its exact original `ContractKey`,
/// preserving `#/forum/<expected_owner>` and all original user signatures.
pub fn start_faithful_restore(expected_owner: KeySetId, signed: SignedForumArchiveV1) {
    if FORUM_ARCHIVE_PROGRESS.peek().is_running() {
        return;
    }
    if let Err(err) = signed.verify() {
        set_archive_error(err);
        return;
    }
    if signed.payload.source_owner != expected_owner {
        set_archive_error(
            "This archive belongs to a different forum. Use Create Forum -> Import archive to create a new copy."
                .to_string(),
        );
        return;
    }
    let is_owner = BOARDS
        .peek()
        .map
        .get(&expected_owner)
        .is_some_and(|b| b.is_active_owner());
    if !is_owner {
        set_archive_error("Only the forum owner can run Faithful Restore.".to_string());
        return;
    }

    let total = signed.payload.contracts.len();
    ARCHIVE_CANCEL.store(false, Ordering::SeqCst);
    *FORUM_ARCHIVE_PROGRESS.write() = ForumArchiveProgress {
        op: ForumArchiveOpKind::FaithfulRestore,
        owner: Some(expected_owner),
        phase: ForumArchiveOpPhase::Running,
        step: format!("0/{total}"),
        total,
        ..Default::default()
    };

    crate::util::safe_spawn_local(async move {
        for (idx, entry) in signed.payload.contracts.into_iter().enumerate() {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            update_progress(|p| {
                p.step = format!("{} ({}/{total})", entry.kind, idx + 1);
            });
            let Some(kind) = contract_kind_from_label(&entry.kind) else {
                update_progress(|p| {
                    p.processed += 1;
                    p.failed += 1;
                });
                continue;
            };
            if let Err(err) =
                verify_carry_forward_state(kind, &entry.params_bytes, &entry.state_bytes)
            {
                warn!("Faithful restore skipped invalid {} contract: {err}", entry.kind);
                update_progress(|p| {
                    p.processed += 1;
                    p.failed += 1;
                });
                continue;
            }
            let current_hash = kind.wasm_asset().code_hash_bytes();
            let current_key = contract_key_from_code_hash(current_hash, &entry.params_bytes);
            let current_id = *current_key.id();
            queue_carry_forward_subscription(current_id);
            match put_carried_forward_state(kind, &entry.params_bytes, entry.state_bytes).await {
                Ok(()) => {
                    update_progress(|p| {
                        p.processed += 1;
                        p.succeeded += 1;
                    });
                }
                Err(err) => {
                    cancel_carry_forward_subscription(&current_id);
                    warn!("Faithful restore PUT failed for {} ({current_id}): {err}", entry.kind);
                    update_progress(|p| {
                        p.processed += 1;
                        p.failed += 1;
                    });
                }
            }
        }

        mark_needs_sync(expected_owner);
        update_progress(|p| {
            p.phase = ForumArchiveOpPhase::Completed;
            p.step.clear();
        });
    });
}

/// Import a verified owner-signed `.fora-archive` as a brand-new forum owned by
/// a freshly generated key belonging to the importing user.
#[allow(clippy::too_many_arguments)]
pub fn start_import_as_new_copy(
    signed: SignedForumArchiveV1,
    custom_name: Option<String>,
    nickname: String,
    profile: IdentityProfile,
    identity_mode: BoardIdentityMode,
    standalone_owner: bool,
    include_members_and_roles: bool,
    include_topics: bool,
) -> Result<KeySetId, String> {
    if FORUM_ARCHIVE_PROGRESS.peek().is_running() {
        return Err("Another archive operation is already in progress.".to_string());
    }
    signed.verify()?;
    let snapshot = signed
        .payload
        .portable
        .clone()
        .ok_or_else(|| {
            "This archive does not contain a portable snapshot (only raw contracts). Use Faithful Restore instead."
                .to_string()
        })?;

    let trimmed_nick = nickname.trim();
    if trimmed_nick.is_empty() {
        return Err("Nickname cannot be empty.".to_string());
    }

    let final_name = custom_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&snapshot.name)
        .to_string();

    let (new_owner_sk, owner_hd_index) = if standalone_owner {
        (crate::util::hd_wallet::generate_standalone_signing_key(), None)
    } else {
        let (sk, idx) = crate::util::hd_wallet::derive_next_hd_board_owner();
        (sk, Some(idx))
    };

    let new_owner_vk = BOARDS.with_mut(|boards| {
        let vk = boards.create_new_board_with_identity(
            new_owner_sk.clone(),
            profile,
            identity_mode,
            final_name.clone(),
            trimmed_nick.to_string(),
            snapshot.is_private,
        );
        if let Some(bd) = boards.map.get_mut(&vk) {
            bd.owner_hd_index = owner_hd_index;
            bd.standalone = standalone_owner;
        }
        vk
    });

    let (base_state, new_secret, secret_ver) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&new_owner_vk)
            .ok_or("Failed to initialize new forum state.")?;
        let ver = bd.current_secret_version.unwrap_or(0);
        let sec = bd.secrets.get(&ver).copied();
        (bd.board_state.clone(), sec, ver)
    };

    let now_ms = chrono::Utc::now().timestamp_millis();
    let bundle = build_new_copy_contracts(
        base_state,
        &new_owner_sk,
        new_secret.as_ref(),
        secret_ver,
        &snapshot,
        Some(&final_name),
        include_members_and_roles,
        include_topics,
        now_ms,
    )?;

    // Save the populated board state locally right away so UI reflects sections & roles immediately.
    BOARDS.with_mut(|boards| {
        if let Some(bd) = boards.map.get_mut(&new_owner_vk) {
            bd.board_state = bundle.board_state.clone();
            bd.generate_missing_pq_secrets();
        }
    });
    mark_board_fresh(new_owner_vk);
    mark_needs_sync(new_owner_vk);

    let total = 1
        + bundle.member_shards.len()
        + bundle.section_pages.len()
        + bundle.topics.len();

    ARCHIVE_CANCEL.store(false, Ordering::SeqCst);
    *FORUM_ARCHIVE_PROGRESS.write() = ForumArchiveProgress {
        op: ForumArchiveOpKind::ImportNewCopy,
        owner: Some(new_owner_vk),
        phase: ForumArchiveOpPhase::Running,
        step: format!("0/{total}"),
        total,
        ..Default::default()
    };

    crate::util::safe_spawn_local(async move {
        let mut items: Vec<(ContractKind, Vec<u8>, Vec<u8>)> = Vec::with_capacity(total);
        items.push((
            ContractKind::Board,
            to_cbor_vec(&ChatBoardParametersV1 {
                owner: new_owner_vk,
            }),
            to_cbor_vec(&bundle.board_state.slim_root_projection()),
        ));
        for (params, state) in bundle.member_shards {
            items.push((ContractKind::Member, to_cbor_vec(&params), to_cbor_vec(&state)));
        }
        for (params, state) in bundle.section_pages {
            items.push((
                ContractKind::Section,
                to_cbor_vec(&params),
                to_cbor_vec(&state),
            ));
        }
        for (params, state) in bundle.topics {
            items.push((ContractKind::Topic, to_cbor_vec(&params), to_cbor_vec(&state)));
        }

        for (idx, (kind, params_bytes, state_bytes)) in items.into_iter().enumerate() {
            if is_archive_cancelled() {
                set_archive_cancelled();
                return;
            }
            update_progress(|p| {
                p.step = format!("{} ({}/{total})", kind.label(), idx + 1);
            });
            let current_key =
                contract_key_from_code_hash(kind.wasm_asset().code_hash_bytes(), &params_bytes);
            let current_id = *current_key.id();
            queue_carry_forward_subscription(current_id);
            match put_carried_forward_state(kind, &params_bytes, state_bytes).await {
                Ok(()) => {
                    update_progress(|p| {
                        p.processed += 1;
                        p.succeeded += 1;
                    });
                }
                Err(err) => {
                    cancel_carry_forward_subscription(&current_id);
                    debug!("Import new copy PUT failed for {} ({current_id}): {err}", kind.label());
                    update_progress(|p| {
                        p.processed += 1;
                        p.failed += 1;
                    });
                }
            }
        }

        update_progress(|p| {
            p.phase = ForumArchiveOpPhase::Completed;
            p.step.clear();
        });
    });

    Ok(new_owner_vk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::board_state::OwnerKeysV1;

    fn sample_snapshot(is_private: bool) -> (ForaSigningKey, ForaSigningKey, PortableForumSnapshotV1) {
        let old_owner = ForaSigningKey::from_bytes(&[0x31u8; 32]);
        let member = ForaSigningKey::from_bytes(&[0x32u8; 32]);
        let sec_id = MessageId::from_bytes([0x41u8; 32]);
        let role_id: RoleId = [0x51u8; 16];
        let snap = PortableForumSnapshotV1 {
            name: "Archive Plaza".to_string(),
            description: Some("Archived community".to_string()),
            notice_text: Some("Welcome back!".to_string()),
            notice_enabled: true,
            notice_show_label: true,
            is_private,
            sections: vec![PortableSectionV1 {
                id: sec_id,
                parent: None,
                name: "General".to_string(),
                description: Some("General chat".to_string()),
                color: "#10b981".to_string(),
                is_group: false,
                sort_order: 0,
                images_allowed: true,
                auto_moderated_topics: None,
                allowed_roles: vec![role_id],
            }],
            roles: vec![PortableRoleV1 {
                id: role_id,
                name: "Moderator".to_string(),
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: true,
                can_delete_posts: true,
                can_close_posts: true,
                can_pin_posts: true,
                can_move_posts: false,
                can_manage_trash: true,
                can_attach_images: true,
                can_retire_images: false,
                scope: Vec::new(),
            }],
            members: vec![PortableMemberV1 {
                member_id: member.member_id(),
                member_vk: member.verifying_key(),
                nickname: Some("Alice".to_string()),
                role_ids: vec![role_id],
                is_admin: true,
                can_edit_news: true,
            }],
            topics: vec![PortableTopicV1 {
                topic_id: MessageId::from_bytes([0x61u8; 32]),
                section_id: Some(sec_id),
                title: "First archived topic".to_string(),
                body: "Original post body".to_string(),
                author_name: "Alice".to_string(),
                created_at_ms: 1_700_000_000_000,
                replies: vec![PortableReplyV1 {
                    author_name: "Bob".to_string(),
                    body: "Original reply".to_string(),
                    created_at_ms: 1_700_000_060_000,
                }],
            }],
        };
        (old_owner, member, snap)
    }

    #[test]
    fn signed_archive_roundtrips_plain_and_encrypted_and_rejects_tampering_or_forged_owner() {
        let (owner_sk, _, snap) = sample_snapshot(false);
        let payload = ForumArchiveV1 {
            format: CURRENT_FORUM_ARCHIVE_FORMAT,
            exported_at_ms: 1_700_000_000_000,
            contract_revision: fora_core::CONTRACT_REVISION,
            source_owner: owner_sk.key_set_id(),
            source_name: snap.name.clone(),
            is_private: false,
            contracts: Vec::new(),
            portable: Some(snap),
        };
        let signed = SignedForumArchiveV1::sign(payload.clone(), &owner_sk);
        signed.verify().expect("valid signed archive verifies");

        // Plaintext round-trip for public forum
        let plain_bytes = encode_archive(&signed, None).expect("plain encode");
        assert!(!is_encrypted_archive(&plain_bytes));
        let decoded = decode_archive(&plain_bytes, None).expect("plain decode");
        assert_eq!(decoded, signed);

        // Encrypted round-trip with Argon2id + ChaCha20Poly1305
        let enc_bytes = encode_archive(&signed, Some("correct-horse-battery")).expect("enc encode");
        assert!(is_encrypted_archive(&enc_bytes));
        assert!(decode_archive(&enc_bytes, None).is_err());
        assert!(decode_archive(&enc_bytes, Some("wrong-passphrase")).is_err());
        let dec_enc = decode_archive(&enc_bytes, Some("correct-horse-battery")).expect("enc decode");
        assert_eq!(dec_enc, signed);

        // Tampered payload fails content hash + signature check
        let mut tampered = signed.clone();
        tampered.payload.source_name = "Impostor Plaza".to_string();
        assert!(tampered.verify().is_err());

        // Forged archive signed by an attacker claiming someone else's source_owner MUST fail!
        let attacker_sk = ForaSigningKey::from_bytes(&[0x99u8; 32]);
        let forged = SignedForumArchiveV1::sign(payload, &attacker_sk);
        assert!(forged.verify().is_err());
    }

    #[test]
    fn private_forum_with_portable_snapshot_refuses_unencrypted_export() {
        let (owner_sk, _, snap) = sample_snapshot(true);
        let payload = ForumArchiveV1 {
            format: CURRENT_FORUM_ARCHIVE_FORMAT,
            exported_at_ms: 1_700_000_000_000,
            contract_revision: fora_core::CONTRACT_REVISION,
            source_owner: owner_sk.key_set_id(),
            source_name: snap.name.clone(),
            is_private: true,
            contracts: Vec::new(),
            portable: Some(snap),
        };
        let signed = SignedForumArchiveV1::sign(payload, &owner_sk);
        assert!(encode_archive(&signed, None).is_err());
        assert!(encode_archive(&signed, Some("short")).is_err());
        let enc = encode_archive(&signed, Some("strong-passphrase-123")).expect("encrypted ok");
        assert!(is_encrypted_archive(&enc));
        let reopened = decode_archive(&enc, Some("strong-passphrase-123")).expect("reopen ok");
        assert_eq!(reopened, signed);
    }

    #[test]
    fn build_new_copy_contracts_produces_verified_public_and_private_bundles() {
        for is_private in [false, true] {
            let (_, member_sk, snap) = sample_snapshot(is_private);
            let new_owner = ForaSigningKey::from_bytes(&[0x77u8; 32]);
            let secret = is_private.then_some([0xAAu8; 32]);
            let mut base_board = ChatBoardStateV1 {
                owner_keys: OwnerKeysV1::new(new_owner.verifying_key()),
                ..Default::default()
            };
            if is_private {
                base_board.secrets.versions.push(
                    fora_core::board_state::secret::AuthorizedSecretVersionRecord::new(
                        fora_core::board_state::secret::SecretVersionRecordV1 {
                            version: 0,
                            cipher_spec: fora_core::board_state::privacy::BoardCipherSpec::Aes256Gcm,
                            created_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
                            category_id: None,
                        },
                        &new_owner,
                    ),
                );
            }

            let bundle = build_new_copy_contracts(
                base_board,
                &new_owner,
                secret.as_ref(),
                0,
                &snap,
                Some("Migrated Plaza v2"),
                true,
                true,
                1_700_000_100_000,
            )
            .expect("new copy bundle must build and verify");

            assert_eq!(bundle.section_pages.len(), 1);
            assert_eq!(bundle.topics.len(), 1);
            assert_eq!(bundle.member_shards.len(), 1);
            assert_eq!(bundle.board_state.roles.roles.len(), 1);
            assert_eq!(bundle.board_state.roles.assignments.len(), 1);
            assert_eq!(bundle.board_state.admin.admins.len(), 1);
            assert_eq!(bundle.topics[0].1.posts.len(), 1);
            assert_eq!(
                bundle.member_shards[0].1.entries[0].member.member.id(),
                member_sk.member_id()
            );
        }
    }
}
