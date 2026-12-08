//! Sharded per-board member profiles (nicknames), kept outside the board state.
//!
//! A board with thousands of nicknames carried several MiB of profile records
//! and verified every signature on each sync. Profiles now live in deterministic
//! bucket contracts (`PROFILE_SHARD_COUNT` fixed shards addressed by
//! `{ owner, bucket }`, matching `member_shards`):
//! - no owner is needed online to open new pages,
//! - each rename or join writes a delta to one shard with zero writes
//!   to the parent board,
//! - `summarize`/`delta` sync only new or bumped versions instead of full state.

use crate::sort::CompactSort;
use crate::board_state::images::ImageRef;
use crate::board_state::mail_addresses::{
    AuthorizedMailAddress, MailAddressRecord, MailAddressesV1, MAX_MAIL_ADDRESS_BYTES,
};
use crate::board_state::member::MemberId;
use crate::board_state::member_info::{AuthorizedMemberInfo, MemberInfo};
use crate::board_state::member_shards::{
    merge_owner_keys, verify_admin_proof_standalone_at, verify_member_proof,
    verify_owner_keys_binding, MemberProofV1,
};
use crate::board_state::ownership::AuthorizedOwnerTransfer;
use crate::board_state::roles::AuthorityProof;
use crate::crypto::{
    sig_tie_hash, sig_tie_u64, ForaSigningKey, KeySetId, SignatureSet, VerifyingKeySet,
};
use crate::util::{sign_struct, verify_struct};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Fixed number of deterministic profile buckets per board.
/// Matches `MEMBER_SHARD_COUNT` so a member's profile and membership share the
/// same bucket index.
pub const PROFILE_SHARD_COUNT: u16 = 64;
/// Hard cap on entries in one profile shard page, enforced by the contract.
pub const MAX_PROFILES_PER_SHARD: usize = 400;
/// Maximum number of profile shard pages per bucket (`64 * 400 * 1_000 = 25.6M`).
pub const MAX_PROFILE_SHARD_PAGES: u32 = 1_000;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
/// Generous bound for a sealed nickname; the board configuration can be
/// stricter and the client enforces it.
pub const MAX_PROFILE_NICKNAME_BYTES: usize = 4_096;
/// Absolute upper bound on profile versions.
pub const MAX_PROFILE_VERSION: u32 = 1_000_000;
/// Hard cap on custom avatar blob payload bytes (32 KiB).
pub const MAX_AVATAR_BYTES: u32 = 32 * 1024;
/// Hard cap on custom avatar width/height in pixels (clients resize to 128x128 WebP).
pub const MAX_AVATAR_DIMENSION: u32 = 256;

/// Deterministic bucket index for a member id.
pub fn profile_shard_bucket(member_id: &MemberId) -> u16 {
    let digest = blake3::hash(member_id.as_bytes());
    let prefix = u16::from_le_bytes([digest.as_bytes()[0], digest.as_bytes()[1]]);
    prefix % PROFILE_SHARD_COUNT
}

/// Contract parameters for one profile shard (bucket + optional page) of a board.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ProfileShardParametersV1 {
    pub owner: KeySetId,
    pub bucket: u16,
    /// Zero-based overflow page within `bucket` (`0` for normal boards).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub page: u32,
}

impl ProfileShardParametersV1 {
    pub fn new(owner: KeySetId, bucket: u16) -> Self {
        Self {
            owner,
            bucket,
            page: 0,
        }
    }

    pub fn with_page(owner: KeySetId, bucket: u16, page: u32) -> Self {
        Self {
            owner,
            bucket,
            page,
        }
    }

    pub fn owner_id(&self) -> MemberId {
        MemberId::from(&self.owner)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.bucket >= PROFILE_SHARD_COUNT {
            return Err(format!(
                "profile shard bucket {} out of range (max {})",
                self.bucket,
                PROFILE_SHARD_COUNT - 1
            ));
        }
        if self.page >= MAX_PROFILE_SHARD_PAGES {
            return Err(format!(
                "profile shard page {} out of range (max {})",
                self.page,
                MAX_PROFILE_SHARD_PAGES - 1
            ));
        }
        Ok(())
    }
}

/// One nickname with the member key that signed it plus a cryptographic proof
/// of board membership (omitted only for the founding board owner), so the
/// contract rejects unauthenticated spam without fetching the parent board.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ProfileEntryV1 {
    pub info: MemberInfo,
    pub signer_key: VerifyingKeySet,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<MemberProofV1>>,
}

impl ProfileEntryV1 {
    pub fn new(info: MemberInfo, member_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&info, member_key),
            info,
            signer_key: member_key.verifying_key(),
            proof: None,
        }
    }

    /// Reuse the signature the board member-info record already carries.
    pub fn from_authorized(info: AuthorizedMemberInfo, signer_key: VerifyingKeySet) -> Self {
        Self {
            info: info.member_info,
            signer_key,
            signature: info.signature,
            proof: None,
        }
    }

    pub fn with_proof(mut self, proof: MemberProofV1) -> Self {
        self.proof = Some(Box::new(proof));
        self
    }

    pub fn with_optional_proof(mut self, proof: Option<MemberProofV1>) -> Self {
        self.proof = proof.map(Box::new);
        self
    }

    pub fn authorized(&self) -> AuthorizedMemberInfo {
        AuthorizedMemberInfo {
            member_info: self.info.clone(),
            signature: self.signature.clone(),
        }
    }

    pub fn member_id(&self) -> MemberId {
        self.info.member_id
    }

    pub fn verify(
        &self,
        params: &ProfileShardParametersV1,
        owner_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        params.verify()?;
        if profile_shard_bucket(&self.info.member_id) != params.bucket {
            return Err(format!(
                "profile {:?} belongs to bucket {}, not {}",
                self.info.member_id,
                profile_shard_bucket(&self.info.member_id),
                params.bucket
            ));
        }
        if MemberId::from(&self.signer_key) != self.info.member_id {
            return Err("the profile key does not match its member id".to_string());
        }
        if self.info.preferred_nickname.declared_len() > MAX_PROFILE_NICKNAME_BYTES {
            return Err("the nickname is too long".to_string());
        }
        if self.info.version > MAX_PROFILE_VERSION {
            return Err("profile version exceeds contract cap".to_string());
        }
        verify_struct(&self.info, &self.signature, &self.signer_key)
            .map_err(|error| format!("invalid profile signature: {error}"))?;
        verify_member_proof(
            owner_keys,
            &self.info.member_id,
            &self.signer_key,
            self.proof.as_deref(),
        )
    }
}

/// One member's Freenet Mail address (or `None` tombstone) with the member key
/// that signed it plus a cryptographic proof of board membership so it lives
/// inside the sharded profile contract instead of the root board state.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ProfileMailEntryV1 {
    pub record: MailAddressRecord,
    pub signer_key: VerifyingKeySet,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<MemberProofV1>>,
}

impl ProfileMailEntryV1 {
    pub fn from_authorized(
        authorized: AuthorizedMailAddress,
        signer_key: VerifyingKeySet,
        proof: Option<MemberProofV1>,
    ) -> Self {
        Self {
            record: authorized.record,
            signer_key,
            signature: authorized.signature,
            proof: proof.map(Box::new),
        }
    }

    pub fn into_authorized(self) -> AuthorizedMailAddress {
        AuthorizedMailAddress {
            record: self.record,
            signature: self.signature,
        }
    }

    pub fn verify(
        &self,
        params: &ProfileShardParametersV1,
        owner_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        params.verify()?;
        if profile_shard_bucket(&self.record.member_id) != params.bucket {
            return Err(format!(
                "mail address {:?} belongs to bucket {}, not {}",
                self.record.member_id,
                profile_shard_bucket(&self.record.member_id),
                params.bucket
            ));
        }
        if MemberId::from(&self.signer_key) != self.record.member_id {
            return Err("the mail address key does not match its member id".to_string());
        }
        if let Some(address) = &self.record.address {
            if address.declared_len() > MAX_MAIL_ADDRESS_BYTES {
                return Err("the mail address is too long".to_string());
            }
        }
        if self.record.version > MAX_PROFILE_VERSION {
            return Err("mail address version exceeds contract cap".to_string());
        }
        verify_struct(&self.record, &self.signature, &self.signer_key)
            .map_err(|error| format!("invalid mail address signature: {error}"))?;
        verify_member_proof(
            owner_keys,
            &self.record.member_id,
            &self.signer_key,
            self.proof.as_deref(),
        )
    }
}

/// One member's custom per-forum avatar reference (backed by a small `fora-blob`
/// contract) or a `None` tombstone resetting back to the deterministic identicon.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AvatarRecordV1 {
    pub member_id: MemberId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<ImageRef>,
    pub version: u32,
    pub updated_at: i64,
}

/// Signed avatar record stored inside a sharded `profile-contract` bucket.
///
/// - When `signer_key` belongs to `record.member_id`, the member may set or
///   clear their own avatar (proving membership via `proof`, omitted only for
///   the founding owner).
/// - When `signer_key` belongs to the board owner or an admin, they may **only**
///   clear (`record.avatar == None`) another member's avatar for moderation,
///   verified standalone via `admin_proof` / `ownership_transfers`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ProfileAvatarEntryV1 {
    pub record: AvatarRecordV1,
    pub signer_key: VerifyingKeySet,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<MemberProofV1>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_proof: Option<Box<AuthorityProof>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
}

impl ProfileAvatarEntryV1 {
    pub fn new_self(
        record: AvatarRecordV1,
        member_key: &ForaSigningKey,
        proof: Option<MemberProofV1>,
    ) -> Self {
        Self {
            signature: sign_struct(&record, member_key),
            record,
            signer_key: member_key.verifying_key(),
            proof: proof.map(Box::new),
            admin_proof: None,
            ownership_transfers: Vec::new(),
        }
    }

    pub fn new_moderator_clear(
        record: AvatarRecordV1,
        moderator_key: &ForaSigningKey,
        admin_proof: Option<AuthorityProof>,
        ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    ) -> Self {
        Self {
            signature: sign_struct(&record, moderator_key),
            record,
            signer_key: moderator_key.verifying_key(),
            proof: None,
            admin_proof: admin_proof.map(Box::new),
            ownership_transfers,
        }
    }

    pub fn verify(
        &self,
        params: &ProfileShardParametersV1,
        owner_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        params.verify()?;
        if profile_shard_bucket(&self.record.member_id) != params.bucket {
            return Err(format!(
                "avatar {:?} belongs to bucket {}, not {}",
                self.record.member_id,
                profile_shard_bucket(&self.record.member_id),
                params.bucket
            ));
        }
        if self.record.version > MAX_PROFILE_VERSION {
            return Err("avatar version exceeds contract cap".to_string());
        }
        verify_struct(&self.record, &self.signature, &self.signer_key)
            .map_err(|error| format!("invalid avatar signature: {error}"))?;

        let signer_id = MemberId::from(&self.signer_key);
        if signer_id == self.record.member_id {
            if let Some(img) = &self.record.avatar {
                img.validate(MAX_AVATAR_BYTES, MAX_AVATAR_BYTES)?;
                if img.animated {
                    return Err("custom avatars cannot be animated".to_string());
                }
                if img.bytes == 0 || img.bytes > MAX_AVATAR_BYTES {
                    return Err(format!(
                        "avatar size {} exceeds {} byte cap",
                        img.bytes, MAX_AVATAR_BYTES
                    ));
                }
                if img.width == 0
                    || img.width > MAX_AVATAR_DIMENSION
                    || img.height == 0
                    || img.height > MAX_AVATAR_DIMENSION
                {
                    return Err(format!(
                        "avatar dimensions {}x{} exceed {}px cap",
                        img.width, img.height, MAX_AVATAR_DIMENSION
                    ));
                }
                if img.thumb.is_some() {
                    return Err("avatars must not carry a separate thumbnail".to_string());
                }
            }
            verify_member_proof(
                owner_keys,
                &self.record.member_id,
                &self.signer_key,
                self.proof.as_deref(),
            )
        } else {
            if self.record.avatar.is_some() {
                return Err(
                    "only a member can set their own avatar; moderators may only clear avatars"
                        .to_string(),
                );
            }
            verify_admin_proof_standalone_at(
                owner_keys,
                &signer_id,
                &self.signer_key,
                self.admin_proof.as_deref(),
                &self.ownership_transfers,
                Some(self.record.updated_at),
            )
        }
    }
}

/// Cap on self-reported or reconciled per-member topic/reply counts.
pub const MAX_MEMBER_STATS_COUNT: u32 = 10_000_000;

/// One member's per-forum topic & reply counts (stored in `profile-contract`).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemberStatsRecordV1 {
    pub member_id: MemberId,
    pub topic_count: u32,
    pub reply_count: u32,
    pub version: u32,
    pub updated_at: i64,
}

/// Signed per-member activity counters stored inside a sharded `profile-contract`
/// bucket.
///
/// - When `signer_key` belongs to `record.member_id`, the member updates their
///   own counts (proving membership via `proof`, omitted only for the founding
///   owner).
/// - When `signer_key` belongs to the board owner or an admin, they may override
///   any member's counts to reconcile inconsistencies (`new_moderator_override`),
///   verified standalone via `admin_proof` / `ownership_transfers`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ProfileStatsEntryV1 {
    pub record: MemberStatsRecordV1,
    pub signer_key: VerifyingKeySet,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<MemberProofV1>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_proof: Option<Box<AuthorityProof>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
}

impl ProfileStatsEntryV1 {
    pub fn new_self(
        record: MemberStatsRecordV1,
        member_key: &ForaSigningKey,
        proof: Option<MemberProofV1>,
    ) -> Self {
        Self {
            signature: sign_struct(&record, member_key),
            record,
            signer_key: member_key.verifying_key(),
            proof: proof.map(Box::new),
            admin_proof: None,
            ownership_transfers: Vec::new(),
        }
    }

    pub fn new_moderator_override(
        record: MemberStatsRecordV1,
        moderator_key: &ForaSigningKey,
        admin_proof: Option<AuthorityProof>,
        ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    ) -> Self {
        Self {
            signature: sign_struct(&record, moderator_key),
            record,
            signer_key: moderator_key.verifying_key(),
            proof: None,
            admin_proof: admin_proof.map(Box::new),
            ownership_transfers,
        }
    }

    pub fn verify(
        &self,
        params: &ProfileShardParametersV1,
        owner_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        params.verify()?;
        if profile_shard_bucket(&self.record.member_id) != params.bucket {
            return Err(format!(
                "stats {:?} belongs to bucket {}, not {}",
                self.record.member_id,
                profile_shard_bucket(&self.record.member_id),
                params.bucket
            ));
        }
        if self.record.version > MAX_PROFILE_VERSION {
            return Err("stats version exceeds contract cap".to_string());
        }
        if self.record.topic_count > MAX_MEMBER_STATS_COUNT
            || self.record.reply_count > MAX_MEMBER_STATS_COUNT
        {
            return Err("member stats count exceeds contract cap".to_string());
        }
        verify_struct(&self.record, &self.signature, &self.signer_key)
            .map_err(|error| format!("invalid stats signature: {error}"))?;

        let signer_id = MemberId::from(&self.signer_key);
        if signer_id == self.record.member_id {
            verify_member_proof(
                owner_keys,
                &self.record.member_id,
                &self.signer_key,
                self.proof.as_deref(),
            )
        } else {
            verify_admin_proof_standalone_at(
                owner_keys,
                &signer_id,
                &self.signer_key,
                self.admin_proof.as_deref(),
                &self.ownership_transfers,
                Some(self.record.updated_at),
            )
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ProfileStateV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<ProfileEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mail_addresses: Vec<ProfileMailEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub avatars: Vec<ProfileAvatarEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stats: Vec<ProfileStatsEntryV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ProfileDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<ProfileEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mail_addresses: Vec<ProfileMailEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub avatars: Vec<ProfileAvatarEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stats: Vec<ProfileStatsEntryV1>,
}

/// Compact summary for incremental Freenet state synchronization: maps each
/// member id in this shard to `(version, sig_tie)` plus an eviction floor
/// when at `MAX_PROFILES_PER_SHARD`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct ProfileSummaryV1 {
    #[serde(default)]
    pub has_owner_keys: bool,
    #[serde(default)]
    pub versions: BTreeMap<MemberId, (u32, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<MemberId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mail_versions: BTreeMap<MemberId, (u32, i64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_retention_floor: Option<MemberId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub avatar_versions: BTreeMap<MemberId, (u32, i64, u8, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_retention_floor: Option<MemberId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stats_versions: BTreeMap<MemberId, (u32, i64, u8, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats_retention_floor: Option<MemberId>,
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
}

fn should_replace(existing: &ProfileEntryV1, incoming: &ProfileEntryV1) -> bool {
    incoming.info.version > existing.info.version
        || (incoming.info.version == existing.info.version
            && sig_tie_hash(&incoming.signature) < sig_tie_hash(&existing.signature))
}

fn should_replace_mail(existing: &ProfileMailEntryV1, incoming: &ProfileMailEntryV1) -> bool {
    incoming.record.version > existing.record.version
        || (incoming.record.version == existing.record.version
            && (incoming.record.updated_at > existing.record.updated_at
                || (incoming.record.updated_at == existing.record.updated_at
                    && sig_tie_hash(&incoming.signature) < sig_tie_hash(&existing.signature))))
}

/// Tombstone rank: `1` for cleared avatar (`None`) so a moderator clear at the
/// same `(version, updated_at)` deterministically beats a live avatar (`0`).
fn avatar_clear_rank(entry: &ProfileAvatarEntryV1) -> u8 {
    u8::from(entry.record.avatar.is_none())
}

fn should_replace_avatar(existing: &ProfileAvatarEntryV1, incoming: &ProfileAvatarEntryV1) -> bool {
    let inc_rank = avatar_clear_rank(incoming);
    let cur_rank = avatar_clear_rank(existing);
    incoming.record.version > existing.record.version
        || (incoming.record.version == existing.record.version
            && (incoming.record.updated_at > existing.record.updated_at
                || (incoming.record.updated_at == existing.record.updated_at
                    && (inc_rank > cur_rank
                        || (inc_rank == cur_rank
                            && sig_tie_hash(&incoming.signature)
                                < sig_tie_hash(&existing.signature))))))
}

/// Moderator override rank: `1` for an Owner/Admin override so a moderator
/// reconciliation at the same `(version, updated_at)` deterministically beats
/// a self-reported stats update (`0`).
fn stats_mod_rank(entry: &ProfileStatsEntryV1) -> u8 {
    u8::from(MemberId::from(&entry.signer_key) != entry.record.member_id)
}

fn should_replace_stats(existing: &ProfileStatsEntryV1, incoming: &ProfileStatsEntryV1) -> bool {
    let inc_rank = stats_mod_rank(incoming);
    let cur_rank = stats_mod_rank(existing);
    incoming.record.version > existing.record.version
        || (incoming.record.version == existing.record.version
            && (incoming.record.updated_at > existing.record.updated_at
                || (incoming.record.updated_at == existing.record.updated_at
                    && (inc_rank > cur_rank
                        || (inc_rank == cur_rank
                            && sig_tie_hash(&incoming.signature)
                                < sig_tie_hash(&existing.signature))))))
}

impl ProfileStateV1 {
    pub fn verify(&self, params: &ProfileShardParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.entries.len() > MAX_PROFILES_PER_SHARD {
            return Err("too many member profiles in shard".to_string());
        }
        if self.mail_addresses.len() > MAX_PROFILES_PER_SHARD {
            return Err("too many mail addresses in shard".to_string());
        }
        if self.avatars.len() > MAX_PROFILES_PER_SHARD {
            return Err("too many avatars in shard".to_string());
        }
        if self.stats.len() > MAX_PROFILES_PER_SHARD {
            return Err("too many member stats in shard".to_string());
        }
        if let Some(keys) = &self.owner_keys {
            verify_owner_keys_binding(keys, &params.owner)?;
        }
        if self.entries.is_empty()
            && self.mail_addresses.is_empty()
            && self.avatars.is_empty()
            && self.stats.is_empty()
        {
            return Ok(());
        }
        let owner_keys = self
            .owner_keys
            .as_ref()
            .ok_or_else(|| "profile shard is missing owner_keys".to_string())?;
        let mut seen = HashSet::new();
        for entry in &self.entries {
            entry.verify(params, owner_keys)?;
            if !seen.insert(entry.info.member_id) {
                return Err("duplicate member profile".to_string());
            }
        }
        if self
            .entries
            .windows(2)
            .any(|pair| pair[0].info.member_id.as_bytes() >= pair[1].info.member_id.as_bytes())
        {
            return Err("member profiles are not in canonical normalized order".to_string());
        }
        let mut seen_mail = HashSet::new();
        for entry in &self.mail_addresses {
            entry.verify(params, owner_keys)?;
            if !seen_mail.insert(entry.record.member_id) {
                return Err("duplicate member mail address".to_string());
            }
        }
        if self.mail_addresses.windows(2).any(|pair| {
            pair[0].record.member_id.as_bytes() >= pair[1].record.member_id.as_bytes()
        }) {
            return Err("member mail addresses are not in canonical normalized order".to_string());
        }
        let mut seen_avatars = HashSet::new();
        for entry in &self.avatars {
            entry.verify(params, owner_keys)?;
            if !seen_avatars.insert(entry.record.member_id) {
                return Err("duplicate member avatar".to_string());
            }
        }
        if self.avatars.windows(2).any(|pair| {
            pair[0].record.member_id.as_bytes() >= pair[1].record.member_id.as_bytes()
        }) {
            return Err("member avatars are not in canonical normalized order".to_string());
        }
        let mut seen_stats = HashSet::new();
        for entry in &self.stats {
            entry.verify(params, owner_keys)?;
            if !seen_stats.insert(entry.record.member_id) {
                return Err("duplicate member stats".to_string());
            }
        }
        if self.stats.windows(2).any(|pair| {
            pair[0].record.member_id.as_bytes() >= pair[1].record.member_id.as_bytes()
        }) {
            return Err("member stats are not in canonical normalized order".to_string());
        }
        Ok(())
    }

    /// Verify only the entries the delta carries; the rest of the state was
    /// validated when it was written. Applies atomically so a rejected delta
    /// leaves `self` unchanged; when the union of valid entries exceeds
    /// `MAX_PROFILES_PER_SHARD`, applies a deterministic tie-broken cap
    /// (lowest `MemberId` bytes) so merges are total and convergent.
    pub fn apply_delta(
        &mut self,
        params: &ProfileShardParametersV1,
        delta: &ProfileDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        let mut next_owner_keys = self.owner_keys.clone();
        merge_owner_keys(&mut next_owner_keys, &delta.owner_keys, &params.owner)?;

        let mut by_member: HashMap<MemberId, ProfileEntryV1> = self
            .entries
            .iter()
            .cloned()
            .map(|entry| (entry.info.member_id, entry))
            .collect();
        let mut mail_by_member: HashMap<MemberId, ProfileMailEntryV1> = self
            .mail_addresses
            .iter()
            .cloned()
            .map(|entry| (entry.record.member_id, entry))
            .collect();
        let mut avatar_by_member: HashMap<MemberId, ProfileAvatarEntryV1> = self
            .avatars
            .iter()
            .cloned()
            .map(|entry| (entry.record.member_id, entry))
            .collect();
        let mut stats_by_member: HashMap<MemberId, ProfileStatsEntryV1> = self
            .stats
            .iter()
            .cloned()
            .map(|entry| (entry.record.member_id, entry))
            .collect();

        if !delta.entries.is_empty()
            || !delta.mail_addresses.is_empty()
            || !delta.avatars.is_empty()
            || !delta.stats.is_empty()
        {
            let owner_keys = next_owner_keys
                .as_ref()
                .ok_or_else(|| "profile shard delta is missing owner_keys".to_string())?;
            for entry in &delta.entries {
                entry.verify(params, owner_keys)?;
                let member_id = entry.info.member_id;
                match by_member.get_mut(&member_id) {
                    Some(existing) => {
                        if should_replace(existing, entry) {
                            *existing = entry.clone();
                        }
                    }
                    None => {
                        by_member.insert(member_id, entry.clone());
                    }
                }
            }
            for entry in &delta.mail_addresses {
                entry.verify(params, owner_keys)?;
                let member_id = entry.record.member_id;
                match mail_by_member.get_mut(&member_id) {
                    Some(existing) => {
                        if should_replace_mail(existing, entry) {
                            *existing = entry.clone();
                        }
                    }
                    None => {
                        mail_by_member.insert(member_id, entry.clone());
                    }
                }
            }
            for entry in &delta.avatars {
                entry.verify(params, owner_keys)?;
                let member_id = entry.record.member_id;
                match avatar_by_member.get_mut(&member_id) {
                    Some(existing) => {
                        if should_replace_avatar(existing, entry) {
                            *existing = entry.clone();
                        }
                    }
                    None => {
                        avatar_by_member.insert(member_id, entry.clone());
                    }
                }
            }
            for entry in &delta.stats {
                entry.verify(params, owner_keys)?;
                let member_id = entry.record.member_id;
                match stats_by_member.get_mut(&member_id) {
                    Some(existing) => {
                        if should_replace_stats(existing, entry) {
                            *existing = entry.clone();
                        }
                    }
                    None => {
                        stats_by_member.insert(member_id, entry.clone());
                    }
                }
            }
        }
        self.owner_keys = next_owner_keys;
        self.entries = by_member.into_values().collect();
        self.mail_addresses = mail_by_member.into_values().collect();
        self.avatars = avatar_by_member.into_values().collect();
        self.stats = stats_by_member.into_values().collect();
        self.normalize();
        self.entries.truncate(MAX_PROFILES_PER_SHARD);
        self.mail_addresses.truncate(MAX_PROFILES_PER_SHARD);
        self.avatars.truncate(MAX_PROFILES_PER_SHARD);
        self.stats.truncate(MAX_PROFILES_PER_SHARD);
        Ok(())
    }

    pub fn summarize(&self) -> ProfileSummaryV1 {
        let retention_floor = if self.entries.len() >= MAX_PROFILES_PER_SHARD {
            self.entries
                .iter()
                .map(|entry| entry.info.member_id)
                .max_by_key(|id| *id.as_bytes())
        } else {
            None
        };
        let mail_retention_floor = if self.mail_addresses.len() >= MAX_PROFILES_PER_SHARD {
            self.mail_addresses
                .iter()
                .map(|entry| entry.record.member_id)
                .max_by_key(|id| *id.as_bytes())
        } else {
            None
        };
        let avatar_retention_floor = if self.avatars.len() >= MAX_PROFILES_PER_SHARD {
            self.avatars
                .iter()
                .map(|entry| entry.record.member_id)
                .max_by_key(|id| *id.as_bytes())
        } else {
            None
        };
        let stats_retention_floor = if self.stats.len() >= MAX_PROFILES_PER_SHARD {
            self.stats
                .iter()
                .map(|entry| entry.record.member_id)
                .max_by_key(|id| *id.as_bytes())
        } else {
            None
        };
        ProfileSummaryV1 {
            has_owner_keys: self.owner_keys.is_some(),
            versions: self
                .entries
                .iter()
                .map(|entry| (entry.info.member_id, (entry.info.version, sig_tie(&entry.signature))))
                .collect(),
            retention_floor,
            mail_versions: self
                .mail_addresses
                .iter()
                .map(|entry| {
                    (
                        entry.record.member_id,
                        (
                            entry.record.version,
                            entry.record.updated_at,
                            sig_tie(&entry.signature),
                        ),
                    )
                })
                .collect(),
            mail_retention_floor,
            avatar_versions: self
                .avatars
                .iter()
                .map(|entry| {
                    (
                        entry.record.member_id,
                        (
                            entry.record.version,
                            entry.record.updated_at,
                            avatar_clear_rank(entry),
                            sig_tie(&entry.signature),
                        ),
                    )
                })
                .collect(),
            avatar_retention_floor,
            stats_versions: self
                .stats
                .iter()
                .map(|entry| {
                    (
                        entry.record.member_id,
                        (
                            entry.record.version,
                            entry.record.updated_at,
                            stats_mod_rank(entry),
                            sig_tie(&entry.signature),
                        ),
                    )
                })
                .collect(),
            stats_retention_floor,
        }
    }

    pub fn delta(&self, summary: &ProfileSummaryV1) -> Option<ProfileDeltaV1> {
        let owner_keys = if !summary.has_owner_keys {
            self.owner_keys.clone()
        } else {
            None
        };
        let missing: Vec<ProfileEntryV1> = self
            .entries
            .iter()
            .filter(|entry| match summary.versions.get(&entry.info.member_id).copied() {
                Some((version, tie)) => {
                    entry.info.version > version
                        || (entry.info.version == version && sig_tie(&entry.signature) < tie)
                }
                None => {
                    if let Some(max_id) = summary.retention_floor {
                        if entry.info.member_id.as_bytes() > max_id.as_bytes() {
                            return false;
                        }
                    }
                    true
                }
            })
            .cloned()
            .collect();
        let missing_mail: Vec<ProfileMailEntryV1> = self
            .mail_addresses
            .iter()
            .filter(
                |entry| match summary.mail_versions.get(&entry.record.member_id).copied() {
                    Some((version, updated_at, tie)) => {
                        entry.record.version > version
                            || (entry.record.version == version
                                && (entry.record.updated_at > updated_at
                                    || (entry.record.updated_at == updated_at
                                        && sig_tie(&entry.signature) < tie)))
                    }
                    None => {
                        if let Some(max_id) = summary.mail_retention_floor {
                            if entry.record.member_id.as_bytes() > max_id.as_bytes() {
                                return false;
                            }
                        }
                        true
                    }
                },
            )
            .cloned()
            .collect();
        let missing_avatars: Vec<ProfileAvatarEntryV1> = self
            .avatars
            .iter()
            .filter(|entry| {
                match summary.avatar_versions.get(&entry.record.member_id).copied() {
                    Some((version, updated_at, rank, tie)) => {
                        let inc_rank = avatar_clear_rank(entry);
                        entry.record.version > version
                            || (entry.record.version == version
                                && (entry.record.updated_at > updated_at
                                    || (entry.record.updated_at == updated_at
                                        && (inc_rank > rank
                                            || (inc_rank == rank
                                                && sig_tie(&entry.signature) < tie)))))
                    }
                    None => {
                        if let Some(max_id) = summary.avatar_retention_floor {
                            if entry.record.member_id.as_bytes() > max_id.as_bytes() {
                                return false;
                            }
                        }
                        true
                    }
                }
            })
            .cloned()
            .collect();
        let missing_stats: Vec<ProfileStatsEntryV1> = self
            .stats
            .iter()
            .filter(|entry| {
                match summary.stats_versions.get(&entry.record.member_id).copied() {
                    Some((version, updated_at, rank, tie)) => {
                        let inc_rank = stats_mod_rank(entry);
                        entry.record.version > version
                            || (entry.record.version == version
                                && (entry.record.updated_at > updated_at
                                    || (entry.record.updated_at == updated_at
                                        && (inc_rank > rank
                                            || (inc_rank == rank
                                                && sig_tie(&entry.signature) < tie)))))
                    }
                    None => {
                        if let Some(max_id) = summary.stats_retention_floor {
                            if entry.record.member_id.as_bytes() > max_id.as_bytes() {
                                return false;
                            }
                        }
                        true
                    }
                }
            })
            .cloned()
            .collect();
        if owner_keys.is_none()
            && missing.is_empty()
            && missing_mail.is_empty()
            && missing_avatars.is_empty()
            && missing_stats.is_empty()
        {
            None
        } else {
            Some(ProfileDeltaV1 {
                owner_keys,
                entries: missing,
                mail_addresses: missing_mail,
                avatars: missing_avatars,
                stats: missing_stats,
            })
        }
    }

    /// Deterministic order so independent merges produce the same bytes.
    fn normalize(&mut self) {
        self.entries.compact_sort_by_key(|entry| {
            (
                *entry.info.member_id.as_bytes(),
                entry.info.version,
            )
        });
        self.mail_addresses.compact_sort_by_key(|entry| {
            (
                *entry.record.member_id.as_bytes(),
                entry.record.version,
            )
        });
        self.avatars.compact_sort_by_key(|entry| {
            (
                *entry.record.member_id.as_bytes(),
                entry.record.version,
            )
        });
        self.stats.compact_sort_by_key(|entry| {
            (
                *entry.record.member_id.as_bytes(),
                entry.record.version,
            )
        });
    }
}

/// Merge sharded mail address records onto a board's in-memory `MailAddressesV1`.
pub fn merge_into_mail_addresses(
    target: &mut MailAddressesV1,
    entries: impl IntoIterator<Item = AuthorizedMailAddress>,
) {
    for entry in entries {
        let member_id = entry.record.member_id;
        if let Some(existing) = target
            .records
            .iter_mut()
            .find(|existing| existing.record.member_id == member_id)
        {
            if entry.record.version > existing.record.version
                || (entry.record.version == existing.record.version
                    && (entry.record.updated_at > existing.record.updated_at
                        || (entry.record.updated_at == existing.record.updated_at
                            && sig_tie_hash(&entry.signature) < sig_tie_hash(&existing.signature))))
            {
                *existing = entry;
            }
            continue;
        }
        target.records.push(entry);
    }
    target
        .records
        .compact_sort_by_key(|entry| *entry.record.member_id.as_bytes());
}

/// Merge profile records onto a board's legacy member-info list for display.
pub fn merge_into(
    legacy: &mut Vec<AuthorizedMemberInfo>,
    entries: impl IntoIterator<Item = AuthorizedMemberInfo>,
) {
    for entry in entries {
        let member_id = entry.member_info.member_id;
        if let Some(existing) = legacy
            .iter_mut()
            .find(|existing| existing.member_info.member_id == member_id)
        {
            if entry.member_info.version > existing.member_info.version
                || (entry.member_info.version == existing.member_info.version
                    && sig_tie_hash(&entry.signature) < sig_tie_hash(&existing.signature))
            {
                *existing = entry;
            }
            continue;
        }
        legacy.push(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::privacy::SealedBytes;

    fn owner_sk() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[99u8; 32])
    }

    fn owner_vk() -> VerifyingKeySet {
        owner_sk().verifying_key()
    }

    fn owner_id_key() -> KeySetId {
        owner_sk().key_set_id()
    }

    fn key_with_seed(seed: u64) -> ForaSigningKey {
        let mut key_bytes = [0u8; 32];
        key_bytes[..8].copy_from_slice(&seed.to_le_bytes());
        ForaSigningKey::from_bytes(&key_bytes)
    }

    /// Find two distinct keys landing in the same bucket via birthday paradox.
    fn two_keys_same_bucket(start_seed: u64) -> (u16, ForaSigningKey, ForaSigningKey) {
        let mut by_bucket: HashMap<u16, ForaSigningKey> = HashMap::new();
        let mut seed = start_seed;
        loop {
            let key = key_with_seed(seed);
            let bucket = profile_shard_bucket(&key.member_id());
            if let Some(first) = by_bucket.remove(&bucket) {
                return (bucket, first, key);
            }
            by_bucket.insert(bucket, key);
            seed += 1;
        }
    }

    fn entry_for_key(key: &ForaSigningKey, version: u32, name: &str) -> ProfileEntryV1 {
        let owner = owner_sk();
        let owner_id = owner.member_id();
        let info = MemberInfo {
            member_id: key.member_id(),
            version,
            preferred_nickname: SealedBytes::public(name.as_bytes().to_vec()),
        };
        let member = crate::board_state::member::AuthorizedMember::new(
            crate::board_state::member::Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: key.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        );
        let proof = MemberProofV1 {
            ownership_transfers: Vec::new(),
            membership: Some(Box::new(
                crate::board_state::member_shards::MemberShardEntryV1 {
                    member,
                    invite_chain: Vec::new(),
                    invite_token: None,
                    ownership_transfers: Vec::new(),
                    board_config: None,
                grandfathered_proof: None,
                },
            )),
        };
        ProfileEntryV1::new(info, key).with_proof(proof)
    }

    #[test]
    fn unauthenticated_non_member_profile_is_rejected() {
        let stranger = key_with_seed(1);
        let bucket = profile_shard_bucket(&stranger.member_id());
        let params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket,
            page: 0,
        };
        let info = MemberInfo {
            member_id: stranger.member_id(),
            version: 1,
            preferred_nickname: SealedBytes::public(b"Spammer".to_vec()),
        };
        let unauthenticated = ProfileEntryV1::new(info, &stranger);
        let mut state = ProfileStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![unauthenticated],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn bucket_is_deterministic_and_matches_member_shards() {
        let key = ForaSigningKey::from_bytes(&[7u8; 32]);
        let id = key.member_id();
        let bucket = profile_shard_bucket(&id);
        assert!(bucket < PROFILE_SHARD_COUNT);
        assert_eq!(bucket, profile_shard_bucket(&id));
        assert_eq!(
            bucket,
            crate::board_state::member_shards::member_shard_bucket(&id)
        );
    }

    #[test]
    fn a_newer_version_wins_and_duplicates_are_rejected() {
        let (bucket, key1, key2) = two_keys_same_bucket(1);
        let params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket,
            page: 0,
        };
        let id1 = key1.member_id();

        let mut state = ProfileStateV1::default();
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![entry_for_key(&key1, 1, "Alice")],
                    ..Default::default()
                },
            )
            .unwrap();
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    entries: vec![
                        entry_for_key(&key1, 2, "Alice 2"),
                        entry_for_key(&key2, 1, "Bob"),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), 2);
        let first = state
            .entries
            .iter()
            .find(|entry| entry.info.member_id == id1)
            .unwrap();
        assert_eq!(first.info.version, 2);
        state.verify(&params).unwrap();

        state.entries.push(entry_for_key(&key1, 3, "Duplicate"));
        assert!(state.verify(&params).is_err());
    }

    #[test]
    fn wrong_bucket_and_out_of_range_bucket_are_rejected() {
        let key0 = key_with_seed(1);
        let actual_bucket = profile_shard_bucket(&key0.member_id());
        let wrong_bucket = (actual_bucket + 1) % PROFILE_SHARD_COUNT;
        let wrong_params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket: wrong_bucket,
            page: 0,
        };
        let mut state = ProfileStateV1::default();
        assert!(state
            .apply_delta(
                &wrong_params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![entry_for_key(&key0, 1, "Alice")],
                    ..Default::default()
                },
            )
            .is_err());

        let oob_params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket: PROFILE_SHARD_COUNT,
            page: 0,
        };
        assert!(oob_params.verify().is_err());
        assert!(state.verify(&oob_params).is_err());
    }

    #[test]
    fn a_signature_by_another_member_is_rejected() {
        let key1 = key_with_seed(1);
        let bucket = profile_shard_bucket(&key1.member_id());
        let params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket,
            page: 0,
        };
        let other = ForaSigningKey::from_bytes(&[9u8; 32]);
        let mut bad = entry_for_key(&key1, 1, "Alice");
        bad.signature = sign_struct(&bad.info, &other);
        let mut state = ProfileStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![bad],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn summarize_and_delta_sync_incrementally() {
        let (bucket, key1, key2) = two_keys_same_bucket(1);
        let params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket,
            page: 0,
        };

        let mut peer_a = ProfileStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![entry_for_key(&key1, 1, "Alice")],
                    ..Default::default()
                },
            )
            .unwrap();
        let mut peer_b = peer_a.clone();
        peer_b
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    entries: vec![
                        entry_for_key(&key1, 2, "Alice renamed"),
                        entry_for_key(&key2, 1, "Bob"),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();

        let summary_a = peer_a.summarize();
        let delta = peer_b.delta(&summary_a).expect("delta has updates");
        assert_eq!(delta.entries.len(), 2);

        peer_a.apply_delta(&params, &delta).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn the_caps_are_enforced() {
        let overflow_key = key_with_seed(1);
        let bucket = profile_shard_bucket(&overflow_key.member_id());
        let params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket,
            page: 0,
        };
        let template = entry_for_key(&overflow_key, 1, "Member");
        let mut state = ProfileStateV1 {
            owner_keys: Some(owner_vk()),
            entries: Vec::with_capacity(MAX_PROFILES_PER_SHARD),
            mail_addresses: Vec::new(),
            avatars: Vec::new(),
            stats: Vec::new(),
        };
        for i in 0..MAX_PROFILES_PER_SHARD {
            let mut synthetic = template.clone();
            let mut id_bytes = [0u8; 32];
            id_bytes[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            id_bytes[31] = 0xAA;
            synthetic.info.member_id = MemberId::from_bytes(id_bytes);
            state.entries.push(synthetic);
        }
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    entries: vec![entry_for_key(&overflow_key, 1, "Overflow")],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), MAX_PROFILES_PER_SHARD);

        state.entries.push(entry_for_key(&overflow_key, 1, "Overflow"));
        assert!(state.verify(&params).is_err());
    }

    #[test]
    fn profile_version_exhaustion_is_rejected() {
        let key1 = key_with_seed(1);
        let bucket = profile_shard_bucket(&key1.member_id());
        let params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket,
            page: 0,
        };
        let mut state = ProfileStateV1::default();
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![entry_for_key(&key1, 1, "Alice")],
                    ..Default::default()
                },
            )
            .unwrap();
        // Versions exceeding MAX_PROFILE_VERSION are rejected.
        assert!(state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    entries: vec![entry_for_key(&key1, MAX_PROFILE_VERSION + 1, "Spam")],
                    ..Default::default()
                },
            )
            .is_err());
        // Catch-up sync jumps within MAX_PROFILE_VERSION succeed so lagging
        // peers do not stall on delta sync.
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    entries: vec![entry_for_key(&key1, 2_000, "Alice 2000")],
                    ..Default::default()
                },
            )
            .unwrap();
    }

    #[test]
    fn profiles_tie_breaker_healing_total_merge_and_unsorted_rejection() {
        let (bucket, key1, key2) = two_keys_same_bucket(1);
        let params = ProfileShardParametersV1 {
            owner: owner_id_key(),
            bucket,
            page: 0,
        };

        // 1) Equal-version tie heals deterministically via sig_tie in summary
        let mut peer_a = ProfileStateV1::default();
        let mut peer_b = ProfileStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![entry_for_key(&key1, 1, "Alice A")],
                    ..Default::default()
                },
            )
            .unwrap();
        peer_b
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![entry_for_key(&key1, 1, "Alice B")],
                    ..Default::default()
                },
            )
            .unwrap();
        let d_ab = peer_a.delta(&peer_b.summarize());
        let d_ba = peer_b.delta(&peer_a.summarize());
        assert!(d_ab.is_some() ^ d_ba.is_some());
        if let Some(d) = d_ba {
            peer_a.apply_delta(&params, &d).unwrap();
        }
        if let Some(d) = d_ab {
            peer_b.apply_delta(&params, &d).unwrap();
        }
        assert_eq!(peer_a, peer_b);
        assert!(peer_a.delta(&peer_b.summarize()).is_none());

        // 2) Unsorted profile state fails fixpoint verify()
        let mut sorted = ProfileStateV1::default();
        sorted
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    entries: vec![
                        entry_for_key(&key1, 1, "Alice"),
                        entry_for_key(&key2, 1, "Bob"),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();
        sorted.verify(&params).unwrap();
        let mut unsorted = sorted.clone();
        unsorted.entries.reverse();
        assert!(unsorted.verify(&params).is_err());
    }

    #[test]
    fn avatar_records_verify_self_updates_limits_and_moderator_clears() {
        let owner = owner_sk();
        let owner_id = owner.member_id();
        let member_sk = key_with_seed(777);
        let member_id = member_sk.member_id();
        let other_sk = key_with_seed(888);
        let bucket = profile_shard_bucket(&member_id);
        let params = ProfileShardParametersV1::new(owner_id_key(), bucket);

        let authorized_member = crate::board_state::member::AuthorizedMember::new(
            crate::board_state::member::Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_sk.verifying_key(),
                open_join: None,
                join_proof: None,
            },
            &owner,
        );
        let member_proof = MemberProofV1 {
            ownership_transfers: Vec::new(),
            membership: Some(Box::new(crate::board_state::member_shards::MemberShardEntryV1 {
                member: authorized_member,
                invite_chain: Vec::new(),
                invite_token: None,
                ownership_transfers: Vec::new(),
                board_config: None,
                grandfathered_proof: None,
            })),
        };

        let sample_img = |bytes: u32, width: u32, animated: bool| ImageRef {
            instance: [1u8; 32],
            sha256: [2u8; 32],
            mime: "image/webp".to_string(),
            width,
            height: width,
            bytes,
            alt: "avatar".to_string(),
            display: 0,
            sealed: false,
            animated,
            nsfw: false,
            thumb: None,
            placement: crate::board_state::images::ImagePlacement::After,
            align: crate::board_state::images::ImageAlign::Center,
        };

        // Oversized, over-dimensioned, and animated avatars are rejected
        let too_big = ProfileAvatarEntryV1::new_self(
            AvatarRecordV1 {
                member_id,
                avatar: Some(sample_img(MAX_AVATAR_BYTES + 1, 128, false)),
                version: 1,
                updated_at: 100,
            },
            &member_sk,
            Some(member_proof.clone()),
        );
        assert!(too_big.verify(&params, &owner_vk()).is_err());

        let too_wide = ProfileAvatarEntryV1::new_self(
            AvatarRecordV1 {
                member_id,
                avatar: Some(sample_img(4_096, MAX_AVATAR_DIMENSION + 1, false)),
                version: 1,
                updated_at: 100,
            },
            &member_sk,
            Some(member_proof.clone()),
        );
        assert!(too_wide.verify(&params, &owner_vk()).is_err());

        let animated = ProfileAvatarEntryV1::new_self(
            AvatarRecordV1 {
                member_id,
                avatar: Some(sample_img(4_096, 128, true)),
                version: 1,
                updated_at: 100,
            },
            &member_sk,
            Some(member_proof.clone()),
        );
        assert!(animated.verify(&params, &owner_vk()).is_err());

        // Valid 128x128 WebP avatar applies cleanly
        let valid_set = ProfileAvatarEntryV1::new_self(
            AvatarRecordV1 {
                member_id,
                avatar: Some(sample_img(6_000, 128, false)),
                version: 1,
                updated_at: 100,
            },
            &member_sk,
            Some(member_proof),
        );
        let mut state = ProfileStateV1::default();
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    avatars: vec![valid_set],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.avatars.len(), 1);
        assert!(state.avatars[0].record.avatar.is_some());

        // Owner cannot SET another member's avatar (only clear)
        let owner_forged_set = ProfileAvatarEntryV1::new_moderator_clear(
            AvatarRecordV1 {
                member_id,
                avatar: Some(sample_img(5_000, 128, false)),
                version: 2,
                updated_at: 200,
            },
            &owner,
            None,
            Vec::new(),
        );
        assert!(owner_forged_set.verify(&params, &owner_vk()).is_err());

        // Non-admin member cannot clear another member's avatar
        let unauthorized_clear = ProfileAvatarEntryV1::new_moderator_clear(
            AvatarRecordV1 {
                member_id,
                avatar: None,
                version: 2,
                updated_at: 200,
            },
            &other_sk,
            None,
            Vec::new(),
        );
        assert!(unauthorized_clear.verify(&params, &owner_vk()).is_err());

        // Owner CAN clear another member's avatar and tombstone wins on merge + delta sync
        let owner_clear = ProfileAvatarEntryV1::new_moderator_clear(
            AvatarRecordV1 {
                member_id,
                avatar: None,
                version: 2,
                updated_at: 200,
            },
            &owner,
            None,
            Vec::new(),
        );
        let mut peer_b = state.clone();
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    avatars: vec![owner_clear],
                    ..Default::default()
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
        assert!(state.avatars[0].record.avatar.is_none());

        let diff = state.delta(&peer_b.summarize()).expect("avatar clear delta");
        peer_b.apply_delta(&params, &diff).unwrap();
        assert_eq!(state, peer_b);
        assert!(state.delta(&peer_b.summarize()).is_none());
    }

    #[test]
    fn member_stats_self_update_moderator_override_and_delta_sync() {
        let owner = owner_sk();
        let member_sk = key_with_seed(801);
        let member_id = member_sk.member_id();
        let other_sk = key_with_seed(802);
        let bucket = profile_shard_bucket(&member_id);
        let params = ProfileShardParametersV1::new(owner_id_key(), bucket);
        let proof = entry_for_key(&member_sk, 0, "Alice").proof.map(|b| *b);

        // Exceeding MAX_MEMBER_STATS_COUNT fails verification
        let too_high = ProfileStatsEntryV1::new_self(
            MemberStatsRecordV1 {
                member_id,
                topic_count: MAX_MEMBER_STATS_COUNT + 1,
                reply_count: 0,
                version: 1,
                updated_at: 100,
            },
            &member_sk,
            proof.clone(),
        );
        assert!(too_high.verify(&params, &owner_vk()).is_err());

        // Valid self-reported stats apply cleanly
        let self_entry = ProfileStatsEntryV1::new_self(
            MemberStatsRecordV1 {
                member_id,
                topic_count: 2,
                reply_count: 7,
                version: 1,
                updated_at: 100,
            },
            &member_sk,
            proof,
        );
        let mut state = ProfileStateV1::default();
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    stats: vec![self_entry],
                    ..Default::default()
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
        assert_eq!(state.stats.len(), 1);
        assert_eq!(state.stats[0].record.topic_count, 2);
        assert_eq!(state.stats[0].record.reply_count, 7);

        // Non-admin member cannot override another member's stats
        let bad_override = ProfileStatsEntryV1::new_moderator_override(
            MemberStatsRecordV1 {
                member_id,
                topic_count: 0,
                reply_count: 0,
                version: 2,
                updated_at: 200,
            },
            &other_sk,
            None,
            Vec::new(),
        );
        assert!(bad_override.verify(&params, &owner_vk()).is_err());

        // Owner CAN override to reconcile counters, and delta sync converges
        let owner_override = ProfileStatsEntryV1::new_moderator_override(
            MemberStatsRecordV1 {
                member_id,
                topic_count: 1,
                reply_count: 3,
                version: 1,
                updated_at: 100, // same version & timestamp: mod rank beats self
            },
            &owner,
            None,
            Vec::new(),
        );
        let mut peer_b = state.clone();
        state
            .apply_delta(
                &params,
                &ProfileDeltaV1 {
                    owner_keys: Some(owner_vk()),
                    stats: vec![owner_override],
                    ..Default::default()
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
        assert_eq!(state.stats[0].record.topic_count, 1);
        assert_eq!(state.stats[0].record.reply_count, 3);

        let diff = state.delta(&peer_b.summarize()).expect("stats override delta");
        peer_b.apply_delta(&params, &diff).unwrap();
        assert_eq!(state, peer_b);
        assert!(state.delta(&peer_b.summarize()).is_none());
    }
}
