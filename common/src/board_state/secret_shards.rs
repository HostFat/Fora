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

use crate::board_state::admin::AuthorizedAdmin;
use crate::board_state::category_secrets::CategorySecretSet;
use crate::board_state::member::MemberId;
use crate::board_state::member_shards::{
    member_shard_bucket, merge_owner_keys, merge_ownership_transfers, merge_transfer_admins,
    verify_admin_proof_standalone_at, verify_category_distributor_proof_standalone_at,
    verify_member_proof, verify_owner_keys_binding, verify_ownership_epochs,
    verify_trash_proof_standalone_at, MemberProofV1, MAX_TRANSFER_ADMINS, MEMBER_SHARD_COUNT,
};
use crate::board_state::message::MessageId;
use crate::board_state::ownership::{AuthorizedOwnerTransfer, MAX_OWNER_TRANSFERS};
use crate::board_state::pq_secrets::{AuthorizedPqMemberKey, AuthorizedPqSecretSet, PqScope};
use crate::board_state::privacy::SecretVersion;
use crate::board_state::secret::{
    AuthorizedEncryptedSecretForMember, AuthorizedSecretVersionRecord,
};
use crate::crypto::{sig_tie_hash, sig_tie_u64, KeySetId, SignatureSet, VerifyingKeySet};
use crate::ChatBoardStateV1;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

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
    /// Admin appointments supporting succession transfers in `ownership_transfers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_admins: Vec<AuthorizedAdmin>,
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
    pub transfer_admins: Vec<AuthorizedAdmin>,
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
            && self.transfer_admins.is_empty()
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
    pub ownership_transfer_gens: BTreeSet<u64>,
    #[serde(default)]
    pub board_versions: BTreeSet<SecretVersion>,
    #[serde(default)]
    pub board_secrets: BTreeSet<(SecretVersion, MemberId)>,
    #[serde(default)]
    pub category_versions: BTreeMap<MessageId, BTreeSet<SecretVersion>>,
    #[serde(default)]
    pub category_secrets: BTreeMap<MessageId, BTreeSet<(SecretVersion, MemberId)>>,
    #[serde(default)]
    pub pq_member_keys: BTreeMap<MemberId, (u64, u64)>,
    #[serde(default)]
    pub pq_sets: BTreeMap<PqScope, (u32, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_versions_floor: Option<SecretVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_secrets_floor: Option<(SecretVersion, MemberId)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_sets_floor: Option<MessageId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_keys_floor: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sets_floor: Option<PqScope>,
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
}

fn verify_owner_version_record(
    record: &AuthorizedSecretVersionRecord,
    owner_keys: &[VerifyingKeySet],
    expected_category: Option<MessageId>,
) -> Result<(), String> {
    if record.record.category_id != expected_category {
        return Err("secret version record category_id does not match scope".to_string());
    }
    for key in owner_keys {
        if record.verify_signature(key).is_ok() {
            return Ok(());
        }
    }
    Err("invalid secret version record signature".to_string())
}

fn verify_encrypted_blob_standalone(
    blob: &AuthorizedEncryptedSecretForMember,
    params: &SecretShardParametersV1,
    founding_owner_keys: &VerifyingKeySet,
    owner_keys: &[VerifyingKeySet],
    ownership_transfers: &[AuthorizedOwnerTransfer],
    transfer_admins: &[AuthorizedAdmin],
    expected_category: Option<MessageId>,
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

    // Check owner epochs first (handles legacy blobs without explicit signer/signer_key).
    for key in owner_keys {
        if blob.verify_signature(key).is_ok() {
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
            transfer_admins,
            None,
        )
    } else {
        verify_admin_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            blob.authority.as_deref(),
            ownership_transfers,
            transfer_admins,
            None,
        )
    }
}

fn verify_pq_set_standalone(
    entry: &AuthorizedPqSecretSet,
    params: &SecretShardParametersV1,
    founding_owner_keys: &VerifyingKeySet,
    owner_keys: &[VerifyingKeySet],
    ownership_transfers: &[AuthorizedOwnerTransfer],
    transfer_admins: &[AuthorizedAdmin],
) -> Result<(), String> {
    if entry.set.version == 0 {
        return Err("PQ secret set version must be positive".to_string());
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
    for key in owner_keys {
        if entry.verify_signature_with(key).is_ok() {
            return Ok(());
        }
    }
    let signer = entry.signer_id(&crate::board_state::ChatBoardParametersV1 {
        owner: params.owner,
    });
    let signer_key = entry
        .signer_key
        .as_ref()
        .ok_or_else(|| "non-owner PQ secret set is missing signer_key".to_string())?;
    entry.verify_signature_with(signer_key)?;
    let at_ms = (entry.set.signed_at > 0).then_some(entry.set.signed_at);
    match &entry.set.scope {
        PqScope::Board => verify_admin_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            entry.authority.as_deref(),
            ownership_transfers,
            transfer_admins,
            at_ms,
        ),
        PqScope::Trash => verify_trash_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            entry.authority.as_deref(),
            ownership_transfers,
            transfer_admins,
            at_ms,
        ),
        PqScope::Category(_) => verify_category_distributor_proof_standalone_at(
            founding_owner_keys,
            &signer,
            signer_key,
            entry.authority.as_deref(),
            ownership_transfers,
            transfer_admins,
            at_ms,
        ),
    }
}

fn retain_newest_versions(
    versions: &mut Vec<AuthorizedSecretVersionRecord>,
    blobs: &mut Vec<AuthorizedEncryptedSecretForMember>,
    max_blobs: usize,
) {
    versions.sort_by_key(|v| v.record.version);
    versions.dedup_by_key(|v| v.record.version);
    if versions.len() > MAX_RETAINED_SECRET_VERSIONS {
        let drop = versions.len() - MAX_RETAINED_SECRET_VERSIONS;
        versions.drain(0..drop);
    }
    let min_kept = versions.first().map(|v| v.record.version);
    if let Some(min_v) = min_kept {
        blobs.retain(|b| b.secret.secret_version >= min_v);
    }
    if blobs.len() > max_blobs {
        blobs.sort_by(|a, b| {
            b.secret
                .secret_version
                .cmp(&a.secret.secret_version)
                .then_with(|| a.secret.member_id.0 .0.cmp(&b.secret.member_id.0 .0))
        });
        blobs.truncate(max_blobs);
    }
    blobs.sort_by_key(|b| (b.secret.secret_version, b.secret.member_id.0 .0));
}

impl SecretShardStateV1 {
    pub fn verify(&self, params: &SecretShardParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.ownership_transfers.len() > MAX_OWNER_TRANSFERS {
            return Err("too many ownership transfers in secret shard".to_string());
        }
        if self.transfer_admins.len() > MAX_TRANSFER_ADMINS {
            return Err("too many transfer admins in secret shard".to_string());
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
            || !self.transfer_admins.is_empty()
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
        let owner_epochs = verify_ownership_epochs(
            founding_owner_keys,
            &self.ownership_transfers,
            &self.transfer_admins,
        )?;
        let owner_keys: Vec<VerifyingKeySet> = owner_epochs.into_iter().map(|e| e.key).collect();

        let mut seen_bv = HashSet::new();
        for v in &self.board_versions {
            verify_owner_version_record(v, &owner_keys, None)?;
            if !seen_bv.insert(v.record.version) {
                return Err("duplicate board secret version".to_string());
            }
        }
        let mut seen_bs = HashSet::new();
        for blob in &self.board_secrets {
            verify_encrypted_blob_standalone(
                blob,
                params,
                founding_owner_keys,
                &owner_keys,
                &self.ownership_transfers,
                &self.transfer_admins,
                None,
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
            for v in &set.versions {
                verify_owner_version_record(v, &owner_keys, Some(set.category_id))?;
                if !seen_cv.insert(v.record.version) {
                    return Err("duplicate category secret version".to_string());
                }
            }
            if set
                .versions
                .windows(2)
                .any(|pair| pair[0].record.version >= pair[1].record.version)
            {
                return Err("category secret versions are not in canonical order".to_string());
            }
            let mut seen_cs = HashSet::new();
            for blob in &set.encrypted_secrets {
                verify_encrypted_blob_standalone(
                    blob,
                    params,
                    founding_owner_keys,
                    &owner_keys,
                    &self.ownership_transfers,
                    &self.transfer_admins,
                    Some(set.category_id),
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
                &owner_keys,
                &self.ownership_transfers,
                &self.transfer_admins,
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
        if self
            .transfer_admins
            .windows(2)
            .any(|pair| pair[0].admin.id().as_bytes() >= pair[1].admin.id().as_bytes())
        {
            return Err("transfer admins are not in canonical order".to_string());
        }
        if self
            .board_versions
            .windows(2)
            .any(|pair| pair[0].record.version >= pair[1].record.version)
        {
            return Err("board secret versions are not in canonical order".to_string());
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
            || !delta.transfer_admins.is_empty()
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
        merge_ownership_transfers(&mut next.ownership_transfers, &delta.ownership_transfers);
        merge_transfer_admins(&mut next.transfer_admins, &delta.transfer_admins);
        let owner_epochs = verify_ownership_epochs(
            &founding_owner_keys,
            &next.ownership_transfers,
            &next.transfer_admins,
        )?;
        let owner_keys: Vec<VerifyingKeySet> = owner_epochs.into_iter().map(|e| e.key).collect();

        // Board versions
        for v in &delta.board_versions {
            verify_owner_version_record(v, &owner_keys, None)?;
            match next
                .board_versions
                .iter_mut()
                .find(|e| e.record.version == v.record.version)
            {
                Some(existing) => {
                    if sig_tie_hash(&v.owner_signature) < sig_tie_hash(&existing.owner_signature) {
                        *existing = v.clone();
                    }
                }
                None => next.board_versions.push(v.clone()),
            }
        }

        // Board secret blobs
        for blob in &delta.board_secrets {
            verify_encrypted_blob_standalone(
                blob,
                params,
                &founding_owner_keys,
                &owner_keys,
                &next.ownership_transfers,
                &next.transfer_admins,
                None,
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
        retain_newest_versions(
            &mut next.board_versions,
            &mut next.board_secrets,
            MAX_BOARD_SECRETS_PER_SHARD,
        );

        // Category secret sets
        for incoming_set in &delta.category_secrets {
            if incoming_set.versions.is_empty() && incoming_set.encrypted_secrets.is_empty() {
                return Err("empty category secret set is not allowed in delta".to_string());
            }
            for v in &incoming_set.versions {
                verify_owner_version_record(v, &owner_keys, Some(incoming_set.category_id))?;
            }
            for blob in &incoming_set.encrypted_secrets {
                verify_encrypted_blob_standalone(
                    blob,
                    params,
                    &founding_owner_keys,
                    &owner_keys,
                    &next.ownership_transfers,
                    &next.transfer_admins,
                    Some(incoming_set.category_id),
                )?;
            }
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
            for v in &incoming_set.versions {
                match target_set
                    .versions
                    .iter_mut()
                    .find(|e| e.record.version == v.record.version)
                {
                    Some(existing) => {
                        if sig_tie_hash(&v.owner_signature)
                            < sig_tie_hash(&existing.owner_signature)
                        {
                            *existing = v.clone();
                        }
                    }
                    None => target_set.versions.push(v.clone()),
                }
            }
            for blob in &incoming_set.encrypted_secrets {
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
            retain_newest_versions(
                &mut target_set.versions,
                &mut target_set.encrypted_secrets,
                MAX_CATEGORY_SECRETS_PER_SHARD,
            );
            target_set.current_version = target_set
                .versions
                .iter()
                .map(|v| v.record.version)
                .max()
                .unwrap_or(0);
        }
        next.category_secrets
            .retain(|s| !s.versions.is_empty() || !s.encrypted_secrets.is_empty());
        next.category_secrets.sort_by_key(|s| s.category_id.0 .0);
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
            .sort_by_key(|e| *e.member_id().as_bytes());
        next.pq_member_keys.truncate(MAX_PQ_KEYS_PER_SHARD);

        // PQ sealed sets (keep highest version per scope; merge recipients within same version)
        for set in &delta.pq_secrets {
            verify_pq_set_standalone(
                set,
                params,
                &founding_owner_keys,
                &owner_keys,
                &next.ownership_transfers,
                &next.transfer_admins,
            )?;
            match next
                .pq_secrets
                .iter_mut()
                .find(|e| e.set.scope == set.set.scope)
            {
                Some(existing) => {
                    let take = set.set.version > existing.set.version
                        || (set.set.version == existing.set.version
                            && sig_tie_hash(&set.signature) < sig_tie_hash(&existing.signature));
                    if take {
                        *existing = set.clone();
                    }
                }
                None => next.pq_secrets.push(set.clone()),
            }
        }
        next.pq_secrets.sort_by(|a, b| a.set.scope.cmp(&b.set.scope));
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
        SecretShardSummaryV1 {
            has_owner_keys: self.owner_keys.is_some(),
            ownership_transfer_gens: self
                .ownership_transfers
                .iter()
                .map(|t| t.transfer.generation)
                .collect(),
            board_versions: self
                .board_versions
                .iter()
                .map(|v| v.record.version)
                .collect(),
            board_secrets: self
                .board_secrets
                .iter()
                .map(|b| (b.secret.secret_version, b.secret.member_id))
                .collect(),
            category_versions: self
                .category_secrets
                .iter()
                .map(|c| {
                    (
                        c.category_id,
                        c.versions.iter().map(|v| v.record.version).collect(),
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
                            .map(|b| (b.secret.secret_version, b.secret.member_id))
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
                .map(|s| (s.set.scope.clone(), (s.set.version, sig_tie(&s.signature))))
                .collect(),
            board_versions_floor,
            board_secrets_floor,
            category_sets_floor,
            pq_keys_floor,
            pq_sets_floor,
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
            .filter(|t| !summary.ownership_transfer_gens.contains(&t.transfer.generation))
            .cloned()
            .collect();
        let transfer_admins = if missing_transfers.is_empty() {
            Vec::new()
        } else {
            self.transfer_admins.clone()
        };
        let board_versions: Vec<AuthorizedSecretVersionRecord> = self
            .board_versions
            .iter()
            .filter(|v| {
                !summary.board_versions.contains(&v.record.version)
                    && summary
                        .board_versions_floor
                        .is_none_or(|min_v| v.record.version >= min_v)
            })
            .cloned()
            .collect();
        let board_secrets: Vec<AuthorizedEncryptedSecretForMember> = self
            .board_secrets
            .iter()
            .filter(|b| {
                if summary
                    .board_secrets
                    .contains(&(b.secret.secret_version, b.secret.member_id))
                {
                    return false;
                }
                if let Some(min_v) = summary.board_versions_floor {
                    if b.secret.secret_version < min_v {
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
            })
            .cloned()
            .collect();

        let mut category_secrets = Vec::new();
        for set in &self.category_secrets {
            let known_v = summary.category_versions.get(&set.category_id);
            let known_s = summary.category_secrets.get(&set.category_id);
            if known_v.is_none() && known_s.is_none() {
                if let Some(max_cat) = summary.category_sets_floor {
                    if set.category_id.0 .0 > max_cat.0 .0 {
                        continue;
                    }
                }
            }
            let missing_v: Vec<AuthorizedSecretVersionRecord> = set
                .versions
                .iter()
                .filter(|v| !known_v.is_some_and(|s| s.contains(&v.record.version)))
                .cloned()
                .collect();
            let missing_s: Vec<AuthorizedEncryptedSecretForMember> = set
                .encrypted_secrets
                .iter()
                .filter(|b| {
                    !known_s.is_some_and(|s| {
                        s.contains(&(b.secret.secret_version, b.secret.member_id))
                    })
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
                Some((ver, tie)) => {
                    s.set.version > ver || (s.set.version == ver && sig_tie(&s.signature) < tie)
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
            transfer_admins,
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
        // Board versions
        for v in &self.board_versions {
            if !target
                .secrets
                .versions
                .iter()
                .any(|e| e.record.version == v.record.version)
            {
                target.secrets.versions.push(v.clone());
            }
        }
        target.secrets.versions.sort_by_key(|v| v.record.version);
        if let Some(max_v) = target.secrets.versions.iter().map(|v| v.record.version).max() {
            target.secrets.current_version = target.secrets.current_version.max(max_v);
        }
        // Board blobs
        for blob in &self.board_secrets {
            if !target.secrets.encrypted_secrets.iter().any(|e| {
                e.secret.secret_version == blob.secret.secret_version
                    && e.secret.member_id == blob.secret.member_id
            }) {
                target.secrets.encrypted_secrets.push(blob.clone());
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
                if !set
                    .versions
                    .iter()
                    .any(|e| e.record.version == v.record.version)
                {
                    set.versions.push(v.clone());
                }
            }
            set.versions.sort_by_key(|v| v.record.version);
            if let Some(max_v) = set.versions.iter().map(|v| v.record.version).max() {
                set.current_version = set.current_version.max(max_v);
            }
            for blob in &incoming_set.encrypted_secrets {
                if !set.encrypted_secrets.iter().any(|e| {
                    e.secret.secret_version == blob.secret.secret_version
                        && e.secret.member_id == blob.secret.member_id
                }) {
                    set.encrypted_secrets.push(blob.clone());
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
                    if entry.entry.key.version > existing.key.version {
                        *existing = entry.entry.clone();
                    }
                }
                None => target.pq_secrets.keys.push(entry.entry.clone()),
            }
        }
        // PQ sets (merge recipients from this shard into the board's in-memory set)
        for set in &self.pq_secrets {
            match target
                .pq_secrets
                .sets
                .iter_mut()
                .find(|e| e.set.scope == set.set.scope)
            {
                Some(existing) => {
                    if set.set.version > existing.set.version {
                        *existing = set.clone();
                    } else if set.set.version == existing.set.version {
                        for s in &set.set.secrets {
                            if !existing
                                .set
                                .secrets
                                .iter()
                                .any(|e| e.member_id == s.member_id)
                            {
                                existing.set.secrets.push(s.clone());
                            }
                        }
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
}
