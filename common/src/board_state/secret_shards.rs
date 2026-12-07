//! Sharded per-board secret distribution (private board keys, restricted
//! category keys, and post-quantum ML-KEM keys/sealed sets), kept outside the
//! root board state.
//!
//! Private boards with thousands of members and post-quantum ML-KEM-768 keys
//! (~1.2 KiB per public key and ~1.2 KiB per sealed blob per rotation) would
//! otherwise quickly exceed the 1 MiB root contract cap. Sharding into
//! `SECRET_SHARD_COUNT` deterministic buckets matching `member_shard_bucket`
//! keeps every shard small (`<= 1 MiB`), lets each member fetch only their own
//! 1/32 bucket, and keeps the root `fora-contract` free of per-member secrets.

use crate::sort::CompactSort;
use crate::board_state::category_secrets::CategorySecretSet;
use crate::board_state::member::MemberId;
use crate::board_state::member_shards::{
    member_shard_bucket, merge_owner_keys, merge_ownership_transfers, owner_key_at_epochs,
    verify_admin_proof_standalone_at, verify_category_distributor_proof_standalone_at,
    verify_member_proof, verify_owner_keys_binding, verify_ownership_epochs,
    verify_trash_proof_standalone_at, MemberProofV1, OwnerEpoch, MEMBER_SHARD_COUNT,
};
use crate::board_state::message::MessageId;
use crate::board_state::ownership::{AuthorizedOwnerTransfer, MAX_OWNER_TRANSFERS};
use crate::board_state::pq_secrets::{AuthorizedPqMemberKey, AuthorizedPqSecretSet, PqScope};
use crate::board_state::privacy::SecretVersion;
use crate::board_state::rate_limit::system_time_ms;
use crate::board_state::secret::{
    AuthorizedEncryptedSecretForMember, AuthorizedSecretVersionRecord,
};
use crate::crypto::{sig_tie_hash, sig_tie_u64, KeySetId, SignatureSet, VerifyingKeySet};
use crate::ChatBoardStateV1;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Fixed number of deterministic secret buckets per board (matches `MEMBER_SHARD_COUNT`).
pub const SECRET_SHARD_COUNT: u16 = MEMBER_SHARD_COUNT;
/// Maximum secret versions retained per scope (board or single category).
pub const MAX_RETAINED_SECRET_VERSIONS: usize = 16;
/// Maximum encrypted board secret blobs retained in a single shard.
pub const MAX_BOARD_SECRETS_PER_SHARD: usize = 4_096;
/// Maximum restricted category secret sets in a single shard.
pub const MAX_CATEGORY_SETS_PER_SHARD: usize = 256;
/// Maximum encrypted blobs per restricted category in a single shard.
pub const MAX_CATEGORY_SECRETS_PER_SHARD: usize = 4_096;
/// Maximum PQ member KEM keys in a single shard.
pub const MAX_PQ_KEYS_PER_SHARD: usize = 250;
/// Maximum PQ sealed sets retained in a single shard.
pub const MAX_PQ_SETS_PER_SHARD: usize = 64;

/// Deterministic bucket index for a member's secrets (identical to `member_shard_bucket`).
pub fn secret_shard_bucket(member_id: &MemberId) -> u16 {
    member_shard_bucket(member_id)
}

/// Contract parameters for one secret shard of a board.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SecretShardParametersV1 {
    pub owner: KeySetId,
    pub bucket: u16,
}

impl SecretShardParametersV1 {
    pub fn owner_id(&self) -> MemberId {
        MemberId::from(&self.owner)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.bucket >= SECRET_SHARD_COUNT {
            return Err(format!(
                "secret shard bucket {} out of range (max {})",
                self.bucket,
                SECRET_SHARD_COUNT - 1
            ));
        }
        Ok(())
    }
}

/// One member's hybrid KEM encapsulation key plus membership proof so the shard
/// contract verifies uploads standalone without fetching the parent board.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SecretShardPqKeyEntryV1 {
    pub entry: AuthorizedPqMemberKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<MemberProofV1>>,
}

impl SecretShardPqKeyEntryV1 {
    pub fn member_id(&self) -> MemberId {
        self.entry.key.member_id
    }

    pub fn verify(
        &self,
        params: &SecretShardParametersV1,
        owner_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        params.verify()?;
        let member_id = self.entry.key.member_id;
        if secret_shard_bucket(&member_id) != params.bucket {
            return Err(format!(
                "PQ member key {:?} belongs to bucket {}, not {}",
                member_id,
                secret_shard_bucket(&member_id),
                params.bucket
            ));
        }
        if self.entry.key.version == 0 {
            return Err("PQ member key version must be positive".to_string());
        }
        self.entry.key.validate_kem_key()?;
        let signer = self.entry.signer.unwrap_or(member_id);
        if signer != member_id {
            return Err("PQ member key must be signed by its owner".to_string());
        }
        let signer_key = if member_id == params.owner_id() {
            owner_keys.clone()
        } else {
            self.entry
                .signer_key
                .clone()
                .ok_or_else(|| "PQ member key is missing signer_key".to_string())?
        };
        if MemberId::from(&signer_key) != member_id {
            return Err("PQ member key signer_key does not match member_id".to_string());
        }
        self.entry.verify_signature_with(&signer_key)?;
        verify_member_proof(owner_keys, &member_id, &signer_key, self.proof.as_deref())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct SecretShardStateV1 {
    /// Founding owner's verifying key set, bound to `params.owner`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    /// Founding-to-current ownership transfers so post-transfer owners/admins verify standalone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    /// Private board secret version metadata records (newest `MAX_RETAINED_SECRET_VERSIONS`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub board_versions: Vec<AuthorizedSecretVersionRecord>,
    /// Private board encrypted blobs strictly for members in `params.bucket`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub board_secrets: Vec<AuthorizedEncryptedSecretForMember>,
    /// Per-category secret sets containing blobs strictly for members in `params.bucket`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category_secrets: Vec<CategorySecretSet>,
    /// Hybrid KEM public keys strictly for members in `params.bucket`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_member_keys: Vec<SecretShardPqKeyEntryV1>,
    /// PQ sealed secret sets whose `secrets` contain strictly recipients in `params.bucket`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_secrets: Vec<AuthorizedPqSecretSet>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct SecretShardDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub board_versions: Vec<AuthorizedSecretVersionRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub board_secrets: Vec<AuthorizedEncryptedSecretForMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category_secrets: Vec<CategorySecretSet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_member_keys: Vec<SecretShardPqKeyEntryV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_secrets: Vec<AuthorizedPqSecretSet>,
}

impl SecretShardDeltaV1 {
    pub fn is_empty(&self) -> bool {
        self.owner_keys.is_none()
            && self.ownership_transfers.is_empty()
            && self.board_versions.is_empty()
            && self.board_secrets.is_empty()
            && self.category_secrets.is_empty()
            && self.pq_member_keys.is_empty()
            && self.pq_secrets.is_empty()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct SecretShardSummaryV1 {
    #[serde(default)]
    pub has_owner_keys: bool,
    #[serde(default)]
    pub ownership_transfers: BTreeMap<u64, (u64, u64)>,
    #[serde(default)]
    pub board_versions: BTreeMap<SecretVersion, u64>,
    #[serde(default)]
    pub board_secrets: BTreeMap<(SecretVersion, MemberId), u64>,
    #[serde(default)]
    pub category_versions: BTreeMap<MessageId, BTreeMap<SecretVersion, u64>>,
    #[serde(default)]
    pub category_secrets: BTreeMap<MessageId, BTreeMap<(SecretVersion, MemberId), u64>>,
    #[serde(default)]
    pub pq_member_keys: BTreeMap<MemberId, (u64, u64)>,
    #[serde(default)]
    pub pq_sets: BTreeMap<PqScope, (u32, u32, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_versions_floor: Option<SecretVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_secrets_floor: Option<(SecretVersion, MemberId)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_sets_floor: Option<MessageId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub category_versions_floors: BTreeMap<MessageId, SecretVersion>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub category_secrets_floors: BTreeMap<MessageId, (SecretVersion, MemberId)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_keys_floor: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sets_floor: Option<PqScope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub board_version_epochs: BTreeMap<SecretVersion, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub category_version_epochs: BTreeMap<MessageId, BTreeMap<SecretVersion, u32>>,
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
}

fn owner_epoch_index_at(epochs: &[OwnerEpoch], at_ms: i64) -> usize {
    epochs
        .iter()
        .rposition(|epoch| epoch.valid_from <= at_ms)
        .unwrap_or(0)
}

fn current_owner_key(epochs: &[OwnerEpoch]) -> &VerifyingKeySet {
    &epochs[epochs.len() - 1].key
}

fn pq_set_epoch(set: &AuthorizedPqSecretSet, transfers: &[AuthorizedOwnerTransfer]) -> u32 {
    if set.set.signed_at <= 0 {
        return 0;
    }
    transfers
        .iter()
        .filter(|t| system_time_ms(t.transfer.transferred_at) <= set.set.signed_at)
        .count() as u32
}

fn version_epoch(
    record: &AuthorizedSecretVersionRecord,
    transfers: &[AuthorizedOwnerTransfer],
) -> u32 {
    let at_ms = system_time_ms(record.record.created_at);
    transfers
        .iter()
        .filter(|t| system_time_ms(t.transfer.transferred_at) <= at_ms)
        .count() as u32
}

fn verify_owner_version_record(
    record: &AuthorizedSecretVersionRecord,
    owner_epochs: &[OwnerEpoch],
    expected_category: Option<MessageId>,
) -> Result<usize, String> {
    if record.record.category_id != expected_category {
        return Err("secret version record category_id does not match scope".to_string());
    }
    let at_ms = system_time_ms(record.record.created_at);
    let epoch_idx = owner_epoch_index_at(owner_epochs, at_ms);
    let expected_key = &owner_epochs[epoch_idx].key;
    record
        .verify_signature(expected_key)
        .map_err(|_| "invalid secret version record signature for owner epoch".to_string())?;
    Ok(epoch_idx)
}

fn verify_version_epoch_monotonicity(
    versions: &[AuthorizedSecretVersionRecord],
    owner_epochs: &[OwnerEpoch],
) -> Result<(), String> {
    let mut prev_epoch = 0usize;
    for v in versions {
        let epoch = owner_epoch_index_at(owner_epochs, system_time_ms(v.record.created_at));
        if epoch < prev_epoch {
            return Err(
                "secret version from an earlier owner epoch cannot exceed a newer owner's version"
                    .to_string(),
            );
        }
        prev_epoch = epoch;
    }
    Ok(())
}

fn verify_encrypted_blob_standalone(
    blob: &AuthorizedEncryptedSecretForMember,
    params: &SecretShardParametersV1,
    founding_owner_keys: &VerifyingKeySet,
    owner_epochs: &[OwnerEpoch],
    ownership_transfers: &[AuthorizedOwnerTransfer],
    expected_category: Option<MessageId>,
    version_epoch_key: Option<&VerifyingKeySet>,
) -> Result<(), String> {
    if secret_shard_bucket(&blob.secret.member_id) != params.bucket {
        return Err(format!(
            "secret blob for {:?} belongs to bucket {}, not {}",
            blob.secret.member_id,
            secret_shard_bucket(&blob.secret.member_id),
            params.bucket
        ));
    }
    if blob.secret.ciphertext.is_empty() || blob.secret.ciphertext.len() > 4096 {
        return Err("secret blob ciphertext length is invalid".to_string());
    }
    if blob.secret.category_id != expected_category {
        return Err("secret blob category_id does not match scope".to_string());
    }

    // Verify against the current active owner (who may distribute any retained
    // version to new members) or the specific historical owner epoch that created
    // `blob.secret.secret_version` — never an arbitrary deposed former owner.
    let active_owner = current_owner_key(owner_epochs);
    if blob.verify_signature(active_owner).is_ok() {
        return Ok(());
    }
    if let Some(epoch_key) = version_epoch_key {
        if epoch_key != active_owner && blob.verify_signature(epoch_key).is_ok() {
            return Ok(());
        }
    }
    // Otherwise require scope-specific authority proof matching `pq_secrets.rs`:
    // board secrets -> owner/admin only; category secrets -> owner/admin/can_distribute_keys.
    let signer = blob.signer_id(&crate::board_state::ChatBoardParametersV1 {
        owner: params.owner,
    });
    let signer_key = blob
        .signer_key
        .as_ref()
        .ok_or_else(|| "non-owner secret blob is missing signer_key".to_string())?;
    blob.verify_signature_with(signer_key)?;
    if expected_category.is_some() {
        verify_category_distributor_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            blob.authority.as_deref(),
            ownership_transfers,
            None,
        )
    } else {
        verify_admin_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            blob.authority.as_deref(),
            ownership_transfers,
            None,
        )
    }
}

fn verify_pq_set_standalone(
    entry: &AuthorizedPqSecretSet,
    params: &SecretShardParametersV1,
    founding_owner_keys: &VerifyingKeySet,
    owner_epochs: &[OwnerEpoch],
    ownership_transfers: &[AuthorizedOwnerTransfer],
) -> Result<(), String> {
    if entry.set.version == 0 {
        return Err("PQ secret set version must be positive".to_string());
    }
    if entry.set.version == u32::MAX {
        return Err("PQ secret set version cannot be u32::MAX".to_string());
    }
    let mut seen_members = HashSet::new();
    for secret in &entry.set.secrets {
        if secret_shard_bucket(&secret.member_id) != params.bucket {
            return Err(format!(
                "PQ sealed secret for {:?} belongs to bucket {}, not {}",
                secret.member_id,
                secret_shard_bucket(&secret.member_id),
                params.bucket
            ));
        }
        if !seen_members.insert(secret.member_id) {
            return Err("duplicate member in PQ secret set".to_string());
        }
        secret.validate_ciphertext()?;
    }
    let at_ms = (entry.set.signed_at > 0).then_some(entry.set.signed_at);
    let expected_owner_key = match at_ms {
        Some(ms) => owner_key_at_epochs(owner_epochs, ms)
            .ok_or_else(|| "ownership epochs are empty".to_string())?
            .clone(),
        None => owner_epochs
            .first()
            .ok_or_else(|| "ownership epochs are empty".to_string())?
            .key
            .clone(),
    };
    if entry.signer_key.as_ref().is_none_or(|k| *k == expected_owner_key)
        && entry.verify_signature_with(&expected_owner_key).is_ok()
    {
        return Ok(());
    }
    let signer = entry.signer_id(&crate::board_state::ChatBoardParametersV1 {
        owner: params.owner,
    });
    let signer_key = entry
        .signer_key
        .as_ref()
        .ok_or_else(|| "non-owner PQ secret set is missing signer_key".to_string())?;
    entry.verify_signature_with(signer_key)?;
    match &entry.set.scope {
        PqScope::Board => verify_admin_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            entry.authority.as_deref(),
            ownership_transfers,
            at_ms,
        ),
        PqScope::Trash => verify_trash_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            entry.authority.as_deref(),
            ownership_transfers,
            at_ms,
        ),
        PqScope::Category(_) => verify_category_distributor_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            entry.authority.as_deref(),
            ownership_transfers,
            at_ms,
        ),
    }
}

fn retain_newest_versions(
    versions: &mut Vec<AuthorizedSecretVersionRecord>,
    blobs: &mut Vec<AuthorizedEncryptedSecretForMember>,
    max_blobs: usize,
    owner_epochs: &[OwnerEpoch],
) -> bool {
    versions.compact_sort_by_key(|v| v.record.version);
    versions.dedup_by_key(|v| v.record.version);
    // Drop any version record from an earlier owner epoch whose version number
    // is >= a version record signed by a strictly newer owner epoch, preventing
    // backdated former-owner records from displacing newer owner versions.
    let mut min_version_for_epoch: HashMap<usize, SecretVersion> = HashMap::new();
    for v in versions.iter() {
        let ep = owner_epoch_index_at(owner_epochs, system_time_ms(v.record.created_at));
        min_version_for_epoch
            .entry(ep)
            .and_modify(|m| *m = (*m).min(v.record.version))
            .or_insert(v.record.version);
    }
    let mut dropped_superseded: HashSet<SecretVersion> = HashSet::new();
    versions.retain(|v| {
        let ep = owner_epoch_index_at(owner_epochs, system_time_ms(v.record.created_at));
        let keep = !min_version_for_epoch
            .iter()
            .any(|(&other_ep, &other_min)| other_ep > ep && v.record.version >= other_min);
        if !keep {
            dropped_superseded.insert(v.record.version);
        }
        keep
    });
    if !dropped_superseded.is_empty() {
        blobs.retain(|b| !dropped_superseded.contains(&b.secret.secret_version));
    }
    let mut trimmed = !dropped_superseded.is_empty();
    if versions.len() > MAX_RETAINED_SECRET_VERSIONS {
        let drop = versions.len() - MAX_RETAINED_SECRET_VERSIONS;
        versions.drain(0..drop);
        trimmed = true;
    }
    let min_kept = versions.first().map(|v| v.record.version);
    if let Some(min_v) = min_kept {
        blobs.retain(|b| b.secret.secret_version >= min_v);
    }
    if blobs.len() > max_blobs {
        blobs.compact_sort_by(|a, b| {
            b.secret
                .secret_version
                .cmp(&a.secret.secret_version)
                .then_with(|| a.secret.member_id.0 .0.cmp(&b.secret.member_id.0 .0))
        });
        blobs.truncate(max_blobs);
    }
    blobs.compact_sort_by_key(|b| (b.secret.secret_version, b.secret.member_id.0 .0));
    trimmed
}

impl SecretShardStateV1 {
    pub fn verify(&self, params: &SecretShardParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.ownership_transfers.len() > MAX_OWNER_TRANSFERS {
            return Err("too many ownership transfers in secret shard".to_string());
        }
        if self.board_versions.len() > MAX_RETAINED_SECRET_VERSIONS {
            return Err("too many board secret versions in shard".to_string());
        }
        if self.board_secrets.len() > MAX_BOARD_SECRETS_PER_SHARD {
            return Err("too many board secret blobs in shard".to_string());
        }
        if self.category_secrets.len() > MAX_CATEGORY_SETS_PER_SHARD {
            return Err("too many category secret sets in shard".to_string());
        }
        if self.pq_member_keys.len() > MAX_PQ_KEYS_PER_SHARD {
            return Err("too many PQ member keys in shard".to_string());
        }
        if self.pq_secrets.len() > MAX_PQ_SETS_PER_SHARD {
            return Err("too many PQ secret sets in shard".to_string());
        }
        if let Some(keys) = &self.owner_keys {
            verify_owner_keys_binding(keys, &params.owner)?;
        }
        let has_records = !self.ownership_transfers.is_empty()
            || !self.board_versions.is_empty()
            || !self.board_secrets.is_empty()
            || !self.category_secrets.is_empty()
            || !self.pq_member_keys.is_empty()
            || !self.pq_secrets.is_empty();
        if !has_records {
            return Ok(());
        }
        let founding_owner_keys = self
            .owner_keys
            .as_ref()
            .ok_or_else(|| "secret shard is missing owner_keys".to_string())?;
        let owner_epochs = verify_ownership_epochs(founding_owner_keys, &self.ownership_transfers)?;

        let mut seen_bv = HashSet::new();
        let mut board_version_keys: HashMap<SecretVersion, VerifyingKeySet> = HashMap::new();
        for v in &self.board_versions {
            let ep = verify_owner_version_record(v, &owner_epochs, None)?;
            if !seen_bv.insert(v.record.version) {
                return Err("duplicate board secret version".to_string());
            }
            board_version_keys.insert(v.record.version, owner_epochs[ep].key.clone());
        }
        if self
            .board_versions
            .windows(2)
            .any(|pair| pair[0].record.version >= pair[1].record.version)
        {
            return Err("board secret versions are not in canonical order".to_string());
        }
        verify_version_epoch_monotonicity(&self.board_versions, &owner_epochs)?;

        let mut seen_bs = HashSet::new();
        for blob in &self.board_secrets {
            verify_encrypted_blob_standalone(
                blob,
                params,
                founding_owner_keys,
                &owner_epochs,
                &self.ownership_transfers,
                None,
                board_version_keys.get(&blob.secret.secret_version),
            )?;
            if !seen_bs.insert((blob.secret.secret_version, blob.secret.member_id)) {
                return Err("duplicate board secret blob".to_string());
            }
        }

        let mut seen_cats = HashSet::new();
        for set in &self.category_secrets {
            if set.versions.is_empty() && set.encrypted_secrets.is_empty() {
                return Err("empty category secret set is not allowed in shard".to_string());
            }
            if !seen_cats.insert(set.category_id) {
                return Err("duplicate category secret set".to_string());
            }
            if set.versions.len() > MAX_RETAINED_SECRET_VERSIONS {
                return Err("too many category secret versions in shard".to_string());
            }
            if set.encrypted_secrets.len() > MAX_CATEGORY_SECRETS_PER_SHARD {
                return Err("too many category secret blobs in shard".to_string());
            }
            let expected_current = set
                .versions
                .iter()
                .map(|v| v.record.version)
                .max()
                .unwrap_or(0);
            if set.current_version != expected_current {
                return Err("category secret current_version does not match versions".to_string());
            }
            let mut seen_cv = HashSet::new();
            let mut cat_version_keys: HashMap<SecretVersion, VerifyingKeySet> = HashMap::new();
            for v in &set.versions {
                let ep = verify_owner_version_record(v, &owner_epochs, Some(set.category_id))?;
                if !seen_cv.insert(v.record.version) {
                    return Err("duplicate category secret version".to_string());
                }
                cat_version_keys.insert(v.record.version, owner_epochs[ep].key.clone());
            }
            if set
                .versions
                .windows(2)
                .any(|pair| pair[0].record.version >= pair[1].record.version)
            {
                return Err("category secret versions are not in canonical order".to_string());
            }
            verify_version_epoch_monotonicity(&set.versions, &owner_epochs)?;
            let mut seen_cs = HashSet::new();
            for blob in &set.encrypted_secrets {
                verify_encrypted_blob_standalone(
                    blob,
                    params,
                    founding_owner_keys,
                    &owner_epochs,
                    &self.ownership_transfers,
                    Some(set.category_id),
                    cat_version_keys.get(&blob.secret.secret_version),
                )?;
                if !seen_cs.insert((blob.secret.secret_version, blob.secret.member_id)) {
                    return Err("duplicate category secret blob".to_string());
                }
            }
            if set.encrypted_secrets.windows(2).any(|pair| {
                (pair[0].secret.secret_version, pair[0].secret.member_id.0 .0)
                    >= (pair[1].secret.secret_version, pair[1].secret.member_id.0 .0)
            }) {
                return Err("category secret blobs are not in canonical order".to_string());
            }
        }

        let mut seen_pq_keys = HashSet::new();
        for entry in &self.pq_member_keys {
            entry.verify(params, founding_owner_keys)?;
            if !seen_pq_keys.insert(entry.member_id()) {
                return Err("duplicate PQ member key in shard".to_string());
            }
        }

        let mut seen_pq_scopes = HashSet::new();
        for set in &self.pq_secrets {
            verify_pq_set_standalone(
                set,
                params,
                founding_owner_keys,
                &owner_epochs,
                &self.ownership_transfers,
            )?;
            if !seen_pq_scopes.insert(set.set.scope.clone()) {
                return Err("duplicate PQ secret set scope in shard".to_string());
            }
        }

        if self
            .ownership_transfers
            .windows(2)
            .any(|pair| pair[0].transfer.generation >= pair[1].transfer.generation)
        {
            return Err("ownership transfers are not in canonical order".to_string());
        }
        if self.board_secrets.windows(2).any(|pair| {
            (pair[0].secret.secret_version, pair[0].secret.member_id.0 .0)
                >= (pair[1].secret.secret_version, pair[1].secret.member_id.0 .0)
        }) {
            return Err("board secret blobs are not in canonical order".to_string());
        }
        if self
            .category_secrets
            .windows(2)
            .any(|pair| pair[0].category_id.0 .0 >= pair[1].category_id.0 .0)
        {
            return Err("category secret sets are not in canonical order".to_string());
        }
        if self
            .pq_member_keys
            .windows(2)
            .any(|pair| pair[0].member_id().as_bytes() >= pair[1].member_id().as_bytes())
        {
            return Err("PQ member keys are not in canonical order".to_string());
        }
        if self
            .pq_secrets
            .windows(2)
            .any(|pair| pair[0].set.scope >= pair[1].set.scope)
        {
            return Err("PQ secret sets are not in canonical order".to_string());
        }

        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        params: &SecretShardParametersV1,
        delta: &SecretShardDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        let mut next = self.clone();
        merge_owner_keys(&mut next.owner_keys, &delta.owner_keys, &params.owner)?;
        let delta_has_records = !delta.ownership_transfers.is_empty()
            || !delta.board_versions.is_empty()
            || !delta.board_secrets.is_empty()
            || !delta.category_secrets.is_empty()
            || !delta.pq_member_keys.is_empty()
            || !delta.pq_secrets.is_empty();
        if !delta_has_records {
            *self = next;
            return Ok(());
        }
        let founding_owner_keys = next
            .owner_keys
            .clone()
            .ok_or_else(|| "secret shard delta is missing owner_keys".to_string())?;
        let transfers_before = next.ownership_transfers.clone();
        merge_ownership_transfers(
            &founding_owner_keys,
            &mut next.ownership_transfers,
            &delta.ownership_transfers,
        )?;
        let transfers_changed = next.ownership_transfers != transfers_before;
        let owner_epochs = verify_ownership_epochs(&founding_owner_keys, &next.ownership_transfers)?;

        // If ownership transfers changed, prune any pre-existing versions whose
        // signatures are invalidated under the updated epoch timeline.
        if transfers_changed {
            next.board_versions
                .retain(|v| verify_owner_version_record(v, &owner_epochs, None).is_ok());
            for set in &mut next.category_secrets {
                let cid = set.category_id;
                set.versions
                    .retain(|v| verify_owner_version_record(v, &owner_epochs, Some(cid)).is_ok());
            }
            next.pq_secrets.retain(|s| {
                verify_pq_set_standalone(
                    s,
                    params,
                    &founding_owner_keys,
                    &owner_epochs,
                    &next.ownership_transfers,
                )
                .is_ok()
            });
        }

        // Board versions: accept valid epoch-signed records commutatively and let
        // `retain_newest_versions` drop earlier-epoch versions superseded by a newer epoch.
        let mut board_version_replaced = false;
        for v in &delta.board_versions {
            let incoming_ep = verify_owner_version_record(v, &owner_epochs, None)?;
            match next
                .board_versions
                .iter_mut()
                .find(|e| e.record.version == v.record.version)
            {
                Some(existing) => {
                    let existing_ep = owner_epoch_index_at(
                        &owner_epochs,
                        system_time_ms(existing.record.created_at),
                    );
                    let take = incoming_ep > existing_ep
                        || (incoming_ep == existing_ep
                            && sig_tie_hash(&v.owner_signature)
                                < sig_tie_hash(&existing.owner_signature));
                    if take {
                        *existing = v.clone();
                        board_version_replaced = true;
                    }
                }
                None => next.board_versions.push(v.clone()),
            }
        }
        let board_version_keys: HashMap<SecretVersion, VerifyingKeySet> = next
            .board_versions
            .iter()
            .map(|v| {
                let ep = owner_epoch_index_at(&owner_epochs, system_time_ms(v.record.created_at));
                (v.record.version, owner_epochs[ep].key.clone())
            })
            .collect();

        // Board secret blobs
        for blob in &delta.board_secrets {
            verify_encrypted_blob_standalone(
                blob,
                params,
                &founding_owner_keys,
                &owner_epochs,
                &next.ownership_transfers,
                None,
                board_version_keys.get(&blob.secret.secret_version),
            )?;
            match next.board_secrets.iter_mut().find(|e| {
                e.secret.secret_version == blob.secret.secret_version
                    && e.secret.member_id == blob.secret.member_id
            }) {
                Some(existing) => {
                    if sig_tie_hash(&blob.owner_signature)
                        < sig_tie_hash(&existing.owner_signature)
                    {
                        *existing = blob.clone();
                    }
                }
                None => next.board_secrets.push(blob.clone()),
            }
        }
        let board_trimmed = retain_newest_versions(
            &mut next.board_versions,
            &mut next.board_secrets,
            MAX_BOARD_SECRETS_PER_SHARD,
            &owner_epochs,
        );
        if transfers_changed || board_version_replaced || board_trimmed {
            let final_board_version_keys: HashMap<SecretVersion, VerifyingKeySet> = next
                .board_versions
                .iter()
                .map(|v| {
                    let ep =
                        owner_epoch_index_at(&owner_epochs, system_time_ms(v.record.created_at));
                    (v.record.version, owner_epochs[ep].key.clone())
                })
                .collect();
            next.board_secrets.retain(|b| {
                verify_encrypted_blob_standalone(
                    b,
                    params,
                    &founding_owner_keys,
                    &owner_epochs,
                    &next.ownership_transfers,
                    None,
                    final_board_version_keys.get(&b.secret.secret_version),
                )
                .is_ok()
            });
        }

        // Category secret sets
        let mut touched_categories: HashSet<MessageId> = HashSet::new();
        for incoming_set in &delta.category_secrets {
            if incoming_set.versions.is_empty() && incoming_set.encrypted_secrets.is_empty() {
                return Err("empty category secret set is not allowed in delta".to_string());
            }
            touched_categories.insert(incoming_set.category_id);
            let target_set = match next
                .category_secrets
                .iter_mut()
                .find(|s| s.category_id == incoming_set.category_id)
            {
                Some(existing) => existing,
                None => {
                    next.category_secrets.push(CategorySecretSet {
                        category_id: incoming_set.category_id,
                        current_version: 0,
                        versions: Vec::new(),
                        encrypted_secrets: Vec::new(),
                    });
                    next.category_secrets.last_mut().unwrap()
                }
            };
            let mut cat_version_replaced = false;
            for v in &incoming_set.versions {
                let incoming_ep =
                    verify_owner_version_record(v, &owner_epochs, Some(incoming_set.category_id))?;
                match target_set
                    .versions
                    .iter_mut()
                    .find(|e| e.record.version == v.record.version)
                {
                    Some(existing) => {
                        let existing_ep = owner_epoch_index_at(
                            &owner_epochs,
                            system_time_ms(existing.record.created_at),
                        );
                        let take = incoming_ep > existing_ep
                            || (incoming_ep == existing_ep
                                && sig_tie_hash(&v.owner_signature)
                                    < sig_tie_hash(&existing.owner_signature));
                        if take {
                            *existing = v.clone();
                            cat_version_replaced = true;
                        }
                    }
                    None => target_set.versions.push(v.clone()),
                }
            }
            let cat_version_keys: HashMap<SecretVersion, VerifyingKeySet> = target_set
                .versions
                .iter()
                .map(|v| {
                    let ep =
                        owner_epoch_index_at(&owner_epochs, system_time_ms(v.record.created_at));
                    (v.record.version, owner_epochs[ep].key.clone())
                })
                .collect();
            for blob in &incoming_set.encrypted_secrets {
                verify_encrypted_blob_standalone(
                    blob,
                    params,
                    &founding_owner_keys,
                    &owner_epochs,
                    &next.ownership_transfers,
                    Some(incoming_set.category_id),
                    cat_version_keys.get(&blob.secret.secret_version),
                )?;
                match target_set.encrypted_secrets.iter_mut().find(|e| {
                    e.secret.secret_version == blob.secret.secret_version
                        && e.secret.member_id == blob.secret.member_id
                }) {
                    Some(existing) => {
                        if sig_tie_hash(&blob.owner_signature)
                            < sig_tie_hash(&existing.owner_signature)
                        {
                            *existing = blob.clone();
                        }
                    }
                    None => target_set.encrypted_secrets.push(blob.clone()),
                }
            }
            let cat_trimmed = retain_newest_versions(
                &mut target_set.versions,
                &mut target_set.encrypted_secrets,
                MAX_CATEGORY_SECRETS_PER_SHARD,
                &owner_epochs,
            );
            if transfers_changed || cat_version_replaced || cat_trimmed {
                let final_cat_version_keys: HashMap<SecretVersion, VerifyingKeySet> = target_set
                    .versions
                    .iter()
                    .map(|v| {
                        let ep = owner_epoch_index_at(
                            &owner_epochs,
                            system_time_ms(v.record.created_at),
                        );
                        (v.record.version, owner_epochs[ep].key.clone())
                    })
                    .collect();
                let cid = target_set.category_id;
                target_set.encrypted_secrets.retain(|b| {
                    verify_encrypted_blob_standalone(
                        b,
                        params,
                        &founding_owner_keys,
                        &owner_epochs,
                        &next.ownership_transfers,
                        Some(cid),
                        final_cat_version_keys.get(&b.secret.secret_version),
                    )
                    .is_ok()
                });
            }
            target_set.current_version = target_set
                .versions
                .iter()
                .map(|v| v.record.version)
                .max()
                .unwrap_or(0);
        }
        if transfers_changed {
            for set in &mut next.category_secrets {
                if touched_categories.contains(&set.category_id) {
                    continue;
                }
                retain_newest_versions(
                    &mut set.versions,
                    &mut set.encrypted_secrets,
                    MAX_CATEGORY_SECRETS_PER_SHARD,
                    &owner_epochs,
                );
                let final_cat_version_keys: HashMap<SecretVersion, VerifyingKeySet> = set
                    .versions
                    .iter()
                    .map(|v| {
                        let ep = owner_epoch_index_at(
                            &owner_epochs,
                            system_time_ms(v.record.created_at),
                        );
                        (v.record.version, owner_epochs[ep].key.clone())
                    })
                    .collect();
                let cid = set.category_id;
                set.encrypted_secrets.retain(|b| {
                    verify_encrypted_blob_standalone(
                        b,
                        params,
                        &founding_owner_keys,
                        &owner_epochs,
                        &next.ownership_transfers,
                        Some(cid),
                        final_cat_version_keys.get(&b.secret.secret_version),
                    )
                    .is_ok()
                });
                set.current_version = set
                    .versions
                    .iter()
                    .map(|v| v.record.version)
                    .max()
                    .unwrap_or(0);
            }
        }
        next.category_secrets
            .retain(|s| !s.versions.is_empty() || !s.encrypted_secrets.is_empty());
        next.category_secrets.compact_sort_by_key(|s| s.category_id.0 .0);
        next.category_secrets.truncate(MAX_CATEGORY_SETS_PER_SHARD);

        // PQ member keys
        let mut by_member: HashMap<MemberId, SecretShardPqKeyEntryV1> = next
            .pq_member_keys
            .into_iter()
            .map(|e| (e.member_id(), e))
            .collect();
        for entry in &delta.pq_member_keys {
            entry.verify(params, &founding_owner_keys)?;
            let mid = entry.member_id();
            match by_member.get_mut(&mid) {
                Some(existing) => {
                    let take = entry.entry.key.version > existing.entry.key.version
                        || (entry.entry.key.version == existing.entry.key.version
                            && sig_tie_hash(&entry.entry.signature)
                                < sig_tie_hash(&existing.entry.signature));
                    if take {
                        *existing = entry.clone();
                    }
                }
                None => {
                    by_member.insert(mid, entry.clone());
                }
            }
        }
        next.pq_member_keys = by_member.into_values().collect();
        next.pq_member_keys
            .compact_sort_by_key(|e| *e.member_id().as_bytes());
        next.pq_member_keys.truncate(MAX_PQ_KEYS_PER_SHARD);

        // PQ sealed sets (keep highest `(owner_epoch, is_owner, version, Reverse(sig_tie))`
        // per scope so the board owner can always supersede a delegated signer).
        let current_owner_id = owner_epochs
            .last()
            .map(|e| MemberId::from(&e.key))
            .unwrap_or_else(|| MemberId::from(&params.owner));
        let board_params_for_signer = crate::board_state::ChatBoardParametersV1 {
            owner: params.owner,
        };
        for set in &delta.pq_secrets {
            verify_pq_set_standalone(
                set,
                params,
                &founding_owner_keys,
                &owner_epochs,
                &next.ownership_transfers,
            )?;
            let incoming_is_owner = set.signer_id(&board_params_for_signer) == current_owner_id;
            let incoming_rank = (
                pq_set_epoch(set, &next.ownership_transfers),
                incoming_is_owner,
                set.set.version,
                Reverse(sig_tie_hash(&set.signature)),
            );
            match next
                .pq_secrets
                .iter_mut()
                .find(|e| e.set.scope == set.set.scope)
            {
                Some(existing) => {
                    let existing_is_owner =
                        existing.signer_id(&board_params_for_signer) == current_owner_id;
                    let existing_rank = (
                        pq_set_epoch(existing, &next.ownership_transfers),
                        existing_is_owner,
                        existing.set.version,
                        Reverse(sig_tie_hash(&existing.signature)),
                    );
                    if incoming_rank > existing_rank {
                        *existing = set.clone();
                    }
                }
                None => next.pq_secrets.push(set.clone()),
            }
        }
        next.pq_secrets.compact_sort_by(|a, b| a.set.scope.cmp(&b.set.scope));
        next.pq_secrets.truncate(MAX_PQ_SETS_PER_SHARD);

        *self = next;
        Ok(())
    }

    pub fn summarize(&self) -> SecretShardSummaryV1 {
        let board_versions_floor = if self.board_versions.len() >= MAX_RETAINED_SECRET_VERSIONS {
            self.board_versions.iter().map(|v| v.record.version).min()
        } else {
            None
        };
        let board_secrets_floor = if self.board_secrets.len() >= MAX_BOARD_SECRETS_PER_SHARD {
            self.board_secrets
                .iter()
                .map(|b| (b.secret.secret_version, b.secret.member_id))
                .min_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1 .0 .0.cmp(&a.1 .0 .0)))
        } else {
            None
        };
        let category_sets_floor = if self.category_secrets.len() >= MAX_CATEGORY_SETS_PER_SHARD {
            self.category_secrets
                .iter()
                .map(|c| c.category_id)
                .max_by_key(|id| id.0 .0)
        } else {
            None
        };
        let mut category_versions_floors = BTreeMap::new();
        let mut category_secrets_floors = BTreeMap::new();
        for c in &self.category_secrets {
            if c.versions.len() >= MAX_RETAINED_SECRET_VERSIONS {
                if let Some(min_v) = c.versions.iter().map(|v| v.record.version).min() {
                    category_versions_floors.insert(c.category_id, min_v);
                }
            }
            if c.encrypted_secrets.len() >= MAX_CATEGORY_SECRETS_PER_SHARD {
                if let Some(floor) = c
                    .encrypted_secrets
                    .iter()
                    .map(|b| (b.secret.secret_version, b.secret.member_id))
                    .min_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1 .0 .0.cmp(&a.1 .0 .0)))
                {
                    category_secrets_floors.insert(c.category_id, floor);
                }
            }
        }
        let pq_keys_floor = if self.pq_member_keys.len() >= MAX_PQ_KEYS_PER_SHARD {
            self.pq_member_keys
                .iter()
                .map(SecretShardPqKeyEntryV1::member_id)
                .max_by_key(|id| *id.as_bytes())
        } else {
            None
        };
        let pq_sets_floor = if self.pq_secrets.len() >= MAX_PQ_SETS_PER_SHARD {
            self.pq_secrets.iter().map(|s| s.set.scope.clone()).max()
        } else {
            None
        };
        let board_version_epochs = self
            .board_versions
            .iter()
            .map(|v| (v.record.version, version_epoch(v, &self.ownership_transfers)))
            .collect();
        let category_version_epochs = self
            .category_secrets
            .iter()
            .map(|c| {
                (
                    c.category_id,
                    c.versions
                        .iter()
                        .map(|v| (v.record.version, version_epoch(v, &self.ownership_transfers)))
                        .collect(),
                )
            })
            .collect();
        SecretShardSummaryV1 {
            has_owner_keys: self.owner_keys.is_some(),
            ownership_transfers: self
                .ownership_transfers
                .iter()
                .map(|t| (t.transfer.generation, (t.transfer.digest(), sig_tie(&t.signature))))
                .collect(),
            board_versions: self
                .board_versions
                .iter()
                .map(|v| (v.record.version, sig_tie(&v.owner_signature)))
                .collect(),
            board_secrets: self
                .board_secrets
                .iter()
                .map(|b| {
                    (
                        (b.secret.secret_version, b.secret.member_id),
                        sig_tie(&b.owner_signature),
                    )
                })
                .collect(),
            category_versions: self
                .category_secrets
                .iter()
                .map(|c| {
                    (
                        c.category_id,
                        c.versions
                            .iter()
                            .map(|v| (v.record.version, sig_tie(&v.owner_signature)))
                            .collect(),
                    )
                })
                .collect(),
            category_secrets: self
                .category_secrets
                .iter()
                .map(|c| {
                    (
                        c.category_id,
                        c.encrypted_secrets
                            .iter()
                            .map(|b| {
                                (
                                    (b.secret.secret_version, b.secret.member_id),
                                    sig_tie(&b.owner_signature),
                                )
                            })
                            .collect(),
                    )
                })
                .collect(),
            pq_member_keys: self
                .pq_member_keys
                .iter()
                .map(|e| (e.member_id(), (e.entry.key.version, sig_tie(&e.entry.signature))))
                .collect(),
            pq_sets: self
                .pq_secrets
                .iter()
                .map(|s| {
                    (
                        s.set.scope.clone(),
                        (
                            pq_set_epoch(s, &self.ownership_transfers),
                            s.set.version,
                            sig_tie(&s.signature),
                        ),
                    )
                })
                .collect(),
            board_versions_floor,
            board_secrets_floor,
            category_sets_floor,
            category_versions_floors,
            category_secrets_floors,
            pq_keys_floor,
            pq_sets_floor,
            board_version_epochs,
            category_version_epochs,
        }
    }

    pub fn delta(&self, summary: &SecretShardSummaryV1) -> Option<SecretShardDeltaV1> {
        let owner_keys = if !summary.has_owner_keys {
            self.owner_keys.clone()
        } else {
            None
        };
        let missing_transfers: Vec<AuthorizedOwnerTransfer> = self
            .ownership_transfers
            .iter()
            .filter(|t| {
                summary
                    .ownership_transfers
                    .get(&t.transfer.generation)
                    .is_none_or(|&(peer_dig, peer_tie)| {
                        (t.transfer.digest(), sig_tie(&t.signature)) < (peer_dig, peer_tie)
                    })
            })
            .cloned()
            .collect();
        let my_board_epochs: HashMap<SecretVersion, u32> = self
            .board_versions
            .iter()
            .map(|v| (v.record.version, version_epoch(v, &self.ownership_transfers)))
            .collect();
        let board_versions: Vec<AuthorizedSecretVersionRecord> = self
            .board_versions
            .iter()
            .filter(|v| {
                let my_ep = my_board_epochs
                    .get(&v.record.version)
                    .copied()
                    .unwrap_or(0);
                if summary
                    .board_version_epochs
                    .iter()
                    .any(|(&peer_v, &peer_ep)| peer_ep > my_ep && peer_v <= v.record.version)
                {
                    return false;
                }
                match summary.board_versions.get(&v.record.version).copied() {
                    Some(peer_tie) => {
                        let peer_ep = summary
                            .board_version_epochs
                            .get(&v.record.version)
                            .copied()
                            .unwrap_or(0);
                        (my_ep, Reverse(sig_tie(&v.owner_signature)))
                            > (peer_ep, Reverse(peer_tie))
                    }
                    None => {
                        summary
                            .board_versions_floor
                            .is_none_or(|min_v| v.record.version >= min_v)
                            || summary.board_version_epochs.iter().any(
                                |(&peer_v, &peer_ep)| peer_ep < my_ep && peer_v >= v.record.version,
                            )
                    }
                }
            })
            .cloned()
            .collect();
        let board_secrets: Vec<AuthorizedEncryptedSecretForMember> = self
            .board_secrets
            .iter()
            .filter(|b| {
                if let Some(&my_ep) = my_board_epochs.get(&b.secret.secret_version) {
                    if summary.board_version_epochs.iter().any(|(&peer_v, &peer_ep)| {
                        peer_ep > my_ep && peer_v <= b.secret.secret_version
                    }) {
                        return false;
                    }
                }
                match summary
                    .board_secrets
                    .get(&(b.secret.secret_version, b.secret.member_id))
                    .copied()
                {
                    Some(peer_tie) => sig_tie(&b.owner_signature) < peer_tie,
                    None => {
                        if let Some(min_v) = summary.board_versions_floor {
                            let my_ep = my_board_epochs
                                .get(&b.secret.secret_version)
                                .copied()
                                .unwrap_or(0);
                            let supersedes_peer = summary.board_version_epochs.iter().any(
                                |(&peer_v, &peer_ep)| {
                                    peer_ep < my_ep && peer_v >= b.secret.secret_version
                                },
                            );
                            if b.secret.secret_version < min_v && !supersedes_peer {
                                return false;
                            }
                        }
                        if let Some((floor_v, floor_m)) = summary.board_secrets_floor {
                            if b.secret.secret_version < floor_v
                                || (b.secret.secret_version == floor_v
                                    && b.secret.member_id.0 .0 > floor_m.0 .0)
                            {
                                return false;
                            }
                        }
                        true
                    }
                }
            })
            .cloned()
            .collect();

        let mut category_secrets = Vec::new();
        for set in &self.category_secrets {
            let known_v = summary.category_versions.get(&set.category_id);
            let known_s = summary.category_secrets.get(&set.category_id);
            let peer_cat_epochs = summary.category_version_epochs.get(&set.category_id);
            if known_v.is_none() && known_s.is_none() {
                if let Some(max_cat) = summary.category_sets_floor {
                    if set.category_id.0 .0 > max_cat.0 .0 {
                        continue;
                    }
                }
            }
            let cat_ver_floor = summary
                .category_versions_floors
                .get(&set.category_id)
                .copied();
            let cat_sec_floor = summary
                .category_secrets_floors
                .get(&set.category_id)
                .copied();
            let my_cat_epochs: HashMap<SecretVersion, u32> = set
                .versions
                .iter()
                .map(|v| (v.record.version, version_epoch(v, &self.ownership_transfers)))
                .collect();
            let missing_v: Vec<AuthorizedSecretVersionRecord> = set
                .versions
                .iter()
                .filter(|v| {
                    let my_ep = my_cat_epochs
                        .get(&v.record.version)
                        .copied()
                        .unwrap_or(0);
                    if peer_cat_epochs.is_some_and(|m| {
                        m.iter()
                            .any(|(&peer_v, &peer_ep)| peer_ep > my_ep && peer_v <= v.record.version)
                    }) {
                        return false;
                    }
                    match known_v.and_then(|m| m.get(&v.record.version).copied()) {
                        Some(peer_tie) => {
                            let peer_ep = peer_cat_epochs
                                .and_then(|m| m.get(&v.record.version).copied())
                                .unwrap_or(0);
                            (my_ep, Reverse(sig_tie(&v.owner_signature)))
                                > (peer_ep, Reverse(peer_tie))
                        }
                        None => {
                            cat_ver_floor.is_none_or(|min_v| v.record.version >= min_v)
                                || peer_cat_epochs.is_some_and(|m| {
                                    m.iter().any(|(&peer_v, &peer_ep)| {
                                        peer_ep < my_ep && peer_v >= v.record.version
                                    })
                                })
                        }
                    }
                })
                .cloned()
                .collect();
            let missing_s: Vec<AuthorizedEncryptedSecretForMember> = set
                .encrypted_secrets
                .iter()
                .filter(|b| {
                    if let Some(&my_ep) = my_cat_epochs.get(&b.secret.secret_version) {
                        if peer_cat_epochs.is_some_and(|m| {
                            m.iter().any(|(&peer_v, &peer_ep)| {
                                peer_ep > my_ep && peer_v <= b.secret.secret_version
                            })
                        }) {
                            return false;
                        }
                    }
                    match known_s
                        .and_then(|m| m.get(&(b.secret.secret_version, b.secret.member_id)).copied())
                    {
                        Some(peer_tie) => sig_tie(&b.owner_signature) < peer_tie,
                        None => {
                            if let Some(min_v) = cat_ver_floor {
                                let my_ep = my_cat_epochs
                                    .get(&b.secret.secret_version)
                                    .copied()
                                    .unwrap_or(0);
                                let supersedes_peer = peer_cat_epochs.is_some_and(|m| {
                                    m.iter().any(|(&peer_v, &peer_ep)| {
                                        peer_ep < my_ep && peer_v >= b.secret.secret_version
                                    })
                                });
                                if b.secret.secret_version < min_v && !supersedes_peer {
                                    return false;
                                }
                            }
                            if let Some((floor_v, floor_m)) = cat_sec_floor {
                                if b.secret.secret_version < floor_v
                                    || (b.secret.secret_version == floor_v
                                        && b.secret.member_id.0 .0 > floor_m.0 .0)
                                {
                                    return false;
                                }
                            }
                            true
                        }
                    }
                })
                .cloned()
                .collect();
            if !missing_v.is_empty() || !missing_s.is_empty() {
                category_secrets.push(CategorySecretSet {
                    category_id: set.category_id,
                    current_version: set.current_version,
                    versions: missing_v,
                    encrypted_secrets: missing_s,
                });
            }
        }

        let pq_member_keys: Vec<SecretShardPqKeyEntryV1> = self
            .pq_member_keys
            .iter()
            .filter(|e| match summary.pq_member_keys.get(&e.member_id()).copied() {
                Some((ver, tie)) => {
                    e.entry.key.version > ver
                        || (e.entry.key.version == ver && sig_tie(&e.entry.signature) < tie)
                }
                None => summary
                    .pq_keys_floor
                    .is_none_or(|max_id| e.member_id().as_bytes() <= max_id.as_bytes()),
            })
            .cloned()
            .collect();

        let pq_secrets: Vec<AuthorizedPqSecretSet> = self
            .pq_secrets
            .iter()
            .filter(|s| match summary.pq_sets.get(&s.set.scope).copied() {
                Some((peer_ep, ver, tie)) => {
                    let my_ep = pq_set_epoch(s, &self.ownership_transfers);
                    (my_ep, s.set.version, Reverse(sig_tie(&s.signature)))
                        > (peer_ep, ver, Reverse(tie))
                }
                None => summary
                    .pq_sets_floor
                    .as_ref()
                    .is_none_or(|max_scope| s.set.scope <= *max_scope),
            })
            .cloned()
            .collect();

        let delta = SecretShardDeltaV1 {
            owner_keys,
            ownership_transfers: missing_transfers,
            board_versions,
            board_secrets,
            category_secrets,
            pq_member_keys,
            pq_secrets,
        };
        (!delta.is_empty()).then_some(delta)
    }

    /// Hydrate this shard's secrets into a `ChatBoardStateV1` in-memory projection.
    pub fn merge_into_board_state(&self, target: &mut ChatBoardStateV1) {
        let transfers = if target.ownership.transfers.len() >= self.ownership_transfers.len() {
            &target.ownership.transfers
        } else {
            &self.ownership_transfers
        };
        // Board versions
        for v in &self.board_versions {
            match target
                .secrets
                .versions
                .iter_mut()
                .find(|e| e.record.version == v.record.version)
            {
                Some(existing) => {
                    let inc_rank = (
                        version_epoch(v, transfers),
                        Reverse(sig_tie_hash(&v.owner_signature)),
                    );
                    let cur_rank = (
                        version_epoch(existing, transfers),
                        Reverse(sig_tie_hash(&existing.owner_signature)),
                    );
                    if inc_rank > cur_rank {
                        *existing = v.clone();
                    }
                }
                None => target.secrets.versions.push(v.clone()),
            }
        }
        target.secrets.versions.compact_sort_by_key(|v| v.record.version);
        if let Some(max_v) = target.secrets.versions.iter().map(|v| v.record.version).max() {
            target.secrets.current_version = target.secrets.current_version.max(max_v);
        }
        // Board blobs
        for blob in &self.board_secrets {
            match target.secrets.encrypted_secrets.iter_mut().find(|e| {
                e.secret.secret_version == blob.secret.secret_version
                    && e.secret.member_id == blob.secret.member_id
            }) {
                Some(existing) => {
                    if sig_tie_hash(&blob.owner_signature)
                        < sig_tie_hash(&existing.owner_signature)
                    {
                        *existing = blob.clone();
                    }
                }
                None => target.secrets.encrypted_secrets.push(blob.clone()),
            }
        }
        // Category sets
        for incoming_set in &self.category_secrets {
            let set = match target
                .category_secrets
                .categories
                .iter_mut()
                .find(|s| s.category_id == incoming_set.category_id)
            {
                Some(existing) => existing,
                None => {
                    target.category_secrets.categories.push(CategorySecretSet {
                        category_id: incoming_set.category_id,
                        current_version: 0,
                        versions: Vec::new(),
                        encrypted_secrets: Vec::new(),
                    });
                    target.category_secrets.categories.last_mut().unwrap()
                }
            };
            for v in &incoming_set.versions {
                match set
                    .versions
                    .iter_mut()
                    .find(|e| e.record.version == v.record.version)
                {
                    Some(existing) => {
                        let inc_rank = (
                            version_epoch(v, transfers),
                            Reverse(sig_tie_hash(&v.owner_signature)),
                        );
                        let cur_rank = (
                            version_epoch(existing, transfers),
                            Reverse(sig_tie_hash(&existing.owner_signature)),
                        );
                        if inc_rank > cur_rank {
                            *existing = v.clone();
                        }
                    }
                    None => set.versions.push(v.clone()),
                }
            }
            set.versions.compact_sort_by_key(|v| v.record.version);
            if let Some(max_v) = set.versions.iter().map(|v| v.record.version).max() {
                set.current_version = set.current_version.max(max_v);
            }
            for blob in &incoming_set.encrypted_secrets {
                match set.encrypted_secrets.iter_mut().find(|e| {
                    e.secret.secret_version == blob.secret.secret_version
                        && e.secret.member_id == blob.secret.member_id
                }) {
                    Some(existing) => {
                        if sig_tie_hash(&blob.owner_signature)
                            < sig_tie_hash(&existing.owner_signature)
                        {
                            *existing = blob.clone();
                        }
                    }
                    None => set.encrypted_secrets.push(blob.clone()),
                }
            }
        }
        // PQ member keys
        for entry in &self.pq_member_keys {
            match target
                .pq_secrets
                .keys
                .iter_mut()
                .find(|e| e.key.member_id == entry.member_id())
            {
                Some(existing) => {
                    let take = entry.entry.key.version > existing.key.version
                        || (entry.entry.key.version == existing.key.version
                            && sig_tie_hash(&entry.entry.signature)
                                < sig_tie_hash(&existing.signature));
                    if take {
                        *existing = entry.entry.clone();
                    }
                }
                None => target.pq_secrets.keys.push(entry.entry.clone()),
            }
        }
        // PQ sets (merge recipients from this shard into the board's in-memory set)
        for set in &self.pq_secrets {
            let inc_ep = pq_set_epoch(set, transfers);
            match target
                .pq_secrets
                .sets
                .iter_mut()
                .find(|e| e.set.scope == set.set.scope)
            {
                Some(existing) => {
                    let cur_ep = pq_set_epoch(existing, transfers);
                    if (inc_ep, set.set.version) > (cur_ep, existing.set.version) {
                        *existing = set.clone();
                    } else if (inc_ep, set.set.version) == (cur_ep, existing.set.version) {
                        for s in &set.set.secrets {
                            match existing
                                .set
                                .secrets
                                .iter_mut()
                                .find(|e| e.member_id == s.member_id)
                            {
                                Some(cur) => {
                                    if (
                                        s.sealed.as_slice(),
                                        s.nonce,
                                        s.suite,
                                        s.kem_ciphertext.to_bytes(),
                                    ) < (
                                        cur.sealed.as_slice(),
                                        cur.nonce,
                                        cur.suite,
                                        cur.kem_ciphertext.to_bytes(),
                                    ) {
                                        *cur = s.clone();
                                    }
                                }
                                None => existing.set.secrets.push(s.clone()),
                            }
                        }
                        existing
                            .set
                            .secrets
                            .compact_sort_by_key(|s| *s.member_id.as_bytes());
                    }
                }
                None => target.pq_secrets.sets.push(set.clone()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::privacy::BoardCipherSpec;
    use crate::board_state::secret::{EncryptedSecretForMemberV1, SecretVersionRecordV1};
    use crate::crypto::ForaSigningKey;
    use std::time::SystemTime;

    fn owner_sk() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[77u8; 32])
    }

    fn key_with_seed(seed: u64) -> ForaSigningKey {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&seed.to_le_bytes());
        ForaSigningKey::from_bytes(&bytes)
    }

    fn two_keys_same_bucket(start_seed: u64) -> (u16, ForaSigningKey, ForaSigningKey, u64) {
        let mut by_bucket: HashMap<u16, ForaSigningKey> = HashMap::new();
        let mut seed = start_seed;
        loop {
            let sk = key_with_seed(seed);
            let bucket = secret_shard_bucket(&sk.member_id());
            if let Some(first) = by_bucket.remove(&bucket) {
                return (bucket, first, sk, seed + 1);
            }
            by_bucket.insert(bucket, sk);
            seed += 1;
        }
    }

    fn key_not_in_bucket(excluded_bucket: u16, start_seed: u64) -> ForaSigningKey {
        let mut seed = start_seed;
        loop {
            let sk = key_with_seed(seed);
            if secret_shard_bucket(&sk.member_id()) != excluded_bucket {
                return sk;
            }
            seed += 1;
        }
    }

    #[test]
    fn secret_shard_verifies_merges_commutatively_and_rejects_wrong_bucket() {
        let owner = owner_sk();
        let owner_vk = owner.verifying_key();
        let owner_id = owner.member_id();
        let (bucket, m1, m2, next_seed) = two_keys_same_bucket(1);
        let wrong_bucket_member = key_not_in_bucket(bucket, next_seed);

        let params = SecretShardParametersV1 {
            owner: owner.key_set_id(),
            bucket,
        };
        let ver1 = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 1,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::UNIX_EPOCH,
                category_id: None,
            },
            &owner,
        );
        let blob1 = AuthorizedEncryptedSecretForMember::new(
            EncryptedSecretForMemberV1 {
                member_id: m1.member_id(),
                secret_version: 1,
                ciphertext: vec![1, 2, 3, 4],
                nonce: [5u8; 12],
                sender_ephemeral_public_key: [6u8; 32],
                provider: owner_id,
                category_id: None,
            },
            &owner,
        );
        let blob2 = AuthorizedEncryptedSecretForMember::new(
            EncryptedSecretForMemberV1 {
                member_id: m2.member_id(),
                secret_version: 1,
                ciphertext: vec![7, 8, 9, 10],
                nonce: [11u8; 12],
                sender_ephemeral_public_key: [12u8; 32],
                provider: owner_id,
                category_id: None,
            },
            &owner,
        );

        let d1 = SecretShardDeltaV1 {
            owner_keys: Some(owner_vk.clone()),
            board_versions: vec![ver1.clone()],
            board_secrets: vec![blob1.clone()],
            ..Default::default()
        };
        let d2 = SecretShardDeltaV1 {
            owner_keys: Some(owner_vk),
            board_versions: vec![ver1],
            board_secrets: vec![blob2],
            ..Default::default()
        };

        let mut a = SecretShardStateV1::default();
        a.apply_delta(&params, &d1).unwrap();
        a.apply_delta(&params, &d2).unwrap();

        let mut b = SecretShardStateV1::default();
        b.apply_delta(&params, &d2).unwrap();
        b.apply_delta(&params, &d1).unwrap();

        assert_eq!(a, b);
        a.verify(&params).expect("merged shard verifies");

        // Incremental delta from summary of d1 only sends blob2.
        let mut only_d1 = SecretShardStateV1::default();
        only_d1.apply_delta(&params, &d1).unwrap();
        let diff = a.delta(&only_d1.summarize()).expect("missing blob2");
        assert!(diff.board_versions.is_empty());
        assert_eq!(diff.board_secrets.len(), 1);
        assert_eq!(diff.board_secrets[0].secret.member_id, m2.member_id());

        // Wrong bucket blob is rejected.
        let bad_blob = AuthorizedEncryptedSecretForMember::new(
            EncryptedSecretForMemberV1 {
                member_id: wrong_bucket_member.member_id(),
                secret_version: 1,
                ciphertext: vec![1, 2, 3],
                nonce: [0u8; 12],
                sender_ephemeral_public_key: [0u8; 32],
                provider: owner_id,
                category_id: None,
            },
            &owner,
        );
        assert!(a
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    board_secrets: vec![bad_blob],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn empty_category_secret_set_is_rejected_in_verify_and_apply_delta() {
        let owner = owner_sk();
        let owner_vk = owner.verifying_key();
        let (bucket, m1, _, _) = two_keys_same_bucket(10);
        let params = SecretShardParametersV1 {
            owner: owner.key_set_id(),
            bucket,
        };
        let empty_set = CategorySecretSet {
            category_id: MessageId::from_bytes([0x01u8; 32]),
            current_version: 0,
            versions: Vec::new(),
            encrypted_secrets: Vec::new(),
        };
        let mut shard = SecretShardStateV1::default();
        assert!(
            shard
                .apply_delta(
                    &params,
                    &SecretShardDeltaV1 {
                        owner_keys: Some(owner_vk.clone()),
                        category_secrets: vec![empty_set.clone()],
                        ..Default::default()
                    },
                )
                .is_err(),
            "apply_delta must reject empty CategorySecretSet"
        );

        let invalid_state = SecretShardStateV1 {
            owner_keys: Some(owner_vk),
            category_secrets: vec![empty_set],
            ..Default::default()
        };
        assert!(
            invalid_state.verify(&params).is_err(),
            "verify must reject empty CategorySecretSet"
        );
        let _ = m1;
    }

    #[test]
    fn scope_specific_roles_and_category_id_binding_are_enforced() {
        use crate::board_state::pq_secrets::PqSecretSet;
        use crate::board_state::roles::{
            AuthorityProof, AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
            RoleGrantProof,
        };

        let owner = owner_sk();
        let owner_vk = owner.verifying_key();
        let (bucket, m1, _, _) = two_keys_same_bucket(30);
        let dist_sk = key_with_seed(900);
        let trash_sk = key_with_seed(901);
        let params = SecretShardParametersV1 {
            owner: owner.key_set_id(),
            bucket,
        };
        let cat_a = MessageId::from_bytes([0xAAu8; 32]);
        let cat_b = MessageId::from_bytes([0xBBu8; 32]);

        let make_role_proof = |role_id: [u8; 16],
                               holder: &ForaSigningKey,
                               can_dist: bool,
                               can_trash: bool|
         -> AuthorityProof {
            let role = AuthorizedRole::new(
                Role {
                    id: role_id,
                    name: "role".to_string(),
                    generation: 1,
                    can_manage_access: false,
                    can_distribute_keys: can_dist,
                    can_edit_posts: false,
                    can_delete_posts: false,
                    can_close_posts: false,
                    can_pin_posts: false,
                    can_move_posts: false,
                    can_manage_trash: can_trash,
                    can_attach_images: false,
                    can_retire_images: false,
                    scope: Vec::new(),
                    deleted: false,
                    signed_at: SystemTime::UNIX_EPOCH,
                },
                &owner,
            );
            let assignment = AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id,
                    member_id: holder.member_id(),
                    generation: 1,
                    revoked: false,
                    signed_at: SystemTime::UNIX_EPOCH,
                },
                &owner,
            );
            AuthorityProof {
                admin: None,
                grant: Some(Box::new(RoleGrantProof { role, assignment })),
            }
        };

        let dist_proof = make_role_proof([1u8; 16], &dist_sk, true, false);
        let trash_proof = make_role_proof([2u8; 16], &trash_sk, false, true);

        // Distributor role (can_distribute_keys) CANNOT publish board_secrets.
        let board_blob_by_dist = AuthorizedEncryptedSecretForMember::signed_by(
            EncryptedSecretForMemberV1 {
                member_id: m1.member_id(),
                secret_version: 1,
                ciphertext: vec![1, 2, 3],
                nonce: [1u8; 12],
                sender_ephemeral_public_key: [2u8; 32],
                provider: dist_sk.member_id(),
                category_id: None,
            },
            dist_sk.member_id(),
            &dist_sk,
        )
        .with_optional_authority(Some(dist_proof.clone()));
        let mut shard = SecretShardStateV1::default();
        assert!(shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    owner_keys: Some(owner_vk.clone()),
                    board_secrets: vec![board_blob_by_dist],
                    ..Default::default()
                },
            )
            .is_err());

        // Trash manager role CANNOT publish category_secrets or PqScope::Board.
        let cat_blob_by_trash = AuthorizedEncryptedSecretForMember::signed_by(
            EncryptedSecretForMemberV1 {
                member_id: m1.member_id(),
                secret_version: 1,
                ciphertext: vec![1, 2, 3],
                nonce: [1u8; 12],
                sender_ephemeral_public_key: [2u8; 32],
                provider: trash_sk.member_id(),
                category_id: Some(cat_a),
            },
            trash_sk.member_id(),
            &trash_sk,
        )
        .with_optional_authority(Some(trash_proof.clone()));
        assert!(shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    owner_keys: Some(owner_vk.clone()),
                    category_secrets: vec![CategorySecretSet {
                        category_id: cat_a,
                        current_version: 0,
                        versions: Vec::new(),
                        encrypted_secrets: vec![cat_blob_by_trash],
                    }],
                    ..Default::default()
                },
            )
            .is_err());

        // Distributor role CAN publish category_secrets with matching category_id,
        // and CANNOT publish a blob whose category_id is None or mismatched.
        let cat_blob_ok = AuthorizedEncryptedSecretForMember::signed_by(
            EncryptedSecretForMemberV1 {
                member_id: m1.member_id(),
                secret_version: 1,
                ciphertext: vec![4, 5, 6],
                nonce: [3u8; 12],
                sender_ephemeral_public_key: [4u8; 32],
                provider: dist_sk.member_id(),
                category_id: Some(cat_a),
            },
            dist_sk.member_id(),
            &dist_sk,
        )
        .with_optional_authority(Some(dist_proof.clone()));
        let cat_blob_unbound = AuthorizedEncryptedSecretForMember::signed_by(
            EncryptedSecretForMemberV1 {
                member_id: m1.member_id(),
                secret_version: 1,
                ciphertext: vec![4, 5, 6],
                nonce: [3u8; 12],
                sender_ephemeral_public_key: [4u8; 32],
                provider: dist_sk.member_id(),
                category_id: None,
            },
            dist_sk.member_id(),
            &dist_sk,
        )
        .with_optional_authority(Some(dist_proof.clone()));
        assert!(shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    owner_keys: Some(owner_vk.clone()),
                    category_secrets: vec![CategorySecretSet {
                        category_id: cat_a,
                        current_version: 0,
                        versions: Vec::new(),
                        encrypted_secrets: vec![cat_blob_unbound],
                    }],
                    ..Default::default()
                },
            )
            .is_err());

        // Mismatched version record category_id is rejected.
        let wrong_cat_ver = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 1,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::UNIX_EPOCH,
                category_id: Some(cat_b),
            },
            &owner,
        );
        assert!(shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    owner_keys: Some(owner_vk.clone()),
                    category_secrets: vec![CategorySecretSet {
                        category_id: cat_a,
                        current_version: 1,
                        versions: vec![wrong_cat_ver],
                        encrypted_secrets: Vec::new(),
                    }],
                    ..Default::default()
                },
            )
            .is_err());

        // Valid category secret distribution succeeds.
        let valid_cat_ver = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 1,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::UNIX_EPOCH,
                category_id: Some(cat_a),
            },
            &owner,
        );
        shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    owner_keys: Some(owner_vk.clone()),
                    category_secrets: vec![CategorySecretSet {
                        category_id: cat_a,
                        current_version: 1,
                        versions: vec![valid_cat_ver],
                        encrypted_secrets: vec![cat_blob_ok],
                    }],
                    ..Default::default()
                },
            )
            .expect("distributor can publish matching category secret");
        shard.verify(&params).unwrap();

        // PqScope::Trash accepts trash_proof, rejects dist_proof, and rejects version 0.
        let trash_pq = AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Trash,
                secret_version: 1,
                version: 1,
                secrets: Vec::new(),
                signed_at: 1_000,
            },
            &trash_sk,
        )
        .with_optional_authority(Some(trash_proof));
        let trash_pq_by_dist = AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Trash,
                secret_version: 1,
                version: 1,
                secrets: Vec::new(),
                signed_at: 1_000,
            },
            &dist_sk,
        )
        .with_optional_authority(Some(dist_proof));
        assert!(shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    pq_secrets: vec![trash_pq_by_dist],
                    ..Default::default()
                },
            )
            .is_err());
        shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    pq_secrets: vec![trash_pq],
                    ..Default::default()
                },
            )
            .expect("trash manager can publish PqScope::Trash");
        shard.verify(&params).unwrap();

        let zero_ver_pq = AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Board,
                secret_version: 1,
                version: 0,
                secrets: Vec::new(),
                signed_at: 1_000,
            },
            &owner,
        );
        assert!(shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    pq_secrets: vec![zero_ver_pq],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn deposed_former_owner_cannot_inject_higher_version_secret_after_transfer() {
        use crate::board_state::ownership::{OutgoingOwnerAction, OwnerTransferV1};
        use crate::board_state::pq_secrets::PqSecretSet;
        use crate::board_state::rate_limit::system_time_from_ms;

        let founder = owner_sk();
        let successor = key_with_seed(500);
        let (bucket, m1, _, _) = two_keys_same_bucket(600);
        let params = SecretShardParametersV1 {
            owner: founder.key_set_id(),
            bucket,
        };

        let t_v1 = system_time_from_ms(1_000);
        let t_transfer = system_time_from_ms(2_000);
        let t_v2 = system_time_from_ms(3_000);
        let t_attack_post = system_time_from_ms(4_000);
        let t_attack_backdated = system_time_from_ms(1_500);

        let transfer = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founder.member_id(),
                to: successor.member_id(),
                to_key: successor.verifying_key(),
                generation: 1,
                transferred_at: t_transfer,
                outgoing: OutgoingOwnerAction::Member,
            },
            &founder,
        );

        let v1_founder = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 1,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: t_v1,
                category_id: None,
            },
            &founder,
        );
        let v2_successor = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 2,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: t_v2,
                category_id: None,
            },
            &successor,
        );
        let pq_v2_successor = AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Board,
                version: 2,
                secret_version: 2,
                secrets: Vec::new(),
                signed_at: 3_000,
            },
            &successor,
        );

        let mut shard = SecretShardStateV1::default();
        shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    owner_keys: Some(founder.verifying_key()),
                    ownership_transfers: vec![transfer.clone()],
                    board_versions: vec![v1_founder.clone(), v2_successor.clone()],
                    pq_secrets: vec![pq_v2_successor.clone()],
                    ..Default::default()
                },
            )
            .expect("legitimate historical v1 + post-transfer v2 apply cleanly");
        shard.verify(&params).unwrap();

        // 1) Deposed founder tries to push version = u32::MAX with post-transfer timestamp.
        let evil_post_ver = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: u32::MAX,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: t_attack_post,
                category_id: None,
            },
            &founder,
        );
        assert!(
            shard
                .apply_delta(
                    &params,
                    &SecretShardDeltaV1 {
                        board_versions: vec![evil_post_ver],
                        ..Default::default()
                    },
                )
                .is_err(),
            "deposed founder post-transfer version must be rejected"
        );

        // 2) Deposed founder tries to push version = u32::MAX backdated before transfer.
        //    For CRDT commutativity across peers that receive pre-transfer records before
        //    vs after the transfer, apply_delta drops the superseded earlier-epoch version
        //    without displacing the successor's epoch-1 version.
        let evil_backdated_ver = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: u32::MAX,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: t_attack_backdated,
                category_id: None,
            },
            &founder,
        );
        shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    board_versions: vec![evil_backdated_ver.clone()],
                    ..Default::default()
                },
            )
            .expect("superseded earlier-epoch version is ignored commutatively");
        assert_eq!(
            shard.board_versions,
            vec![v1_founder.clone(), v2_successor.clone()],
            "backdated deposed-owner version must not displace successor's version"
        );
        shard.verify(&params).unwrap();

        // Reverse order: peer receives backdated founder version first, then transfer + v2.
        let mut reverse_shard = SecretShardStateV1::default();
        reverse_shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    owner_keys: Some(founder.verifying_key()),
                    board_versions: vec![v1_founder.clone(), evil_backdated_ver],
                    ..Default::default()
                },
            )
            .unwrap();
        reverse_shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    ownership_transfers: vec![transfer],
                    board_versions: vec![v2_successor.clone()],
                    pq_secrets: vec![pq_v2_successor.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        reverse_shard.verify(&params).unwrap();
        assert_eq!(
            reverse_shard, shard,
            "both merge orders must converge identically"
        );

        // 3) Deposed founder tries to push a blob for successor's v2.
        let evil_blob = AuthorizedEncryptedSecretForMember::new(
            EncryptedSecretForMemberV1 {
                member_id: m1.member_id(),
                secret_version: 2,
                ciphertext: vec![9, 9, 9],
                nonce: [1u8; 12],
                sender_ephemeral_public_key: [2u8; 32],
                provider: founder.member_id(),
                category_id: None,
            },
            &founder,
        );
        assert!(
            shard
                .apply_delta(
                    &params,
                    &SecretShardDeltaV1 {
                        board_secrets: vec![evil_blob],
                        ..Default::default()
                    },
                )
                .is_err(),
            "deposed founder cannot sign secret blob for successor's version"
        );

        // 4) Deposed founder tries to push PQ set with version = u32::MAX (post-transfer
        //    timestamp rejected; backdated timestamp cannot displace successor's epoch-1 set).
        let evil_pq_post = AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Board,
                version: u32::MAX,
                secret_version: u32::MAX,
                secrets: Vec::new(),
                signed_at: 4_000,
            },
            &founder,
        );
        assert!(
            shard
                .apply_delta(
                    &params,
                    &SecretShardDeltaV1 {
                        pq_secrets: vec![evil_pq_post],
                        ..Default::default()
                    },
                )
                .is_err(),
            "deposed founder post-transfer PQ set must be rejected"
        );

        let evil_pq_max = AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Board,
                version: u32::MAX,
                secret_version: u32::MAX,
                secrets: Vec::new(),
                signed_at: 1_500,
            },
            &founder,
        );
        assert!(
            shard
                .apply_delta(
                    &params,
                    &SecretShardDeltaV1 {
                        pq_secrets: vec![evil_pq_max],
                        ..Default::default()
                    },
                )
                .is_err(),
            "u32::MAX PQ secret set version must be rejected"
        );

        let evil_pq_backdated = AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Board,
                version: u32::MAX - 1,
                secret_version: u32::MAX - 1,
                secrets: Vec::new(),
                signed_at: 1_500,
            },
            &founder,
        );
        shard
            .apply_delta(
                &params,
                &SecretShardDeltaV1 {
                    pq_secrets: vec![evil_pq_backdated],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            shard.pq_secrets,
            vec![pq_v2_successor],
            "backdated deposed-owner PQ set must not displace successor's PQ set"
        );
        shard.verify(&params).unwrap();
    }
}
