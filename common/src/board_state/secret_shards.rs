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
    member_shard_bucket, merge_owner_keys, verify_distributor_proof_standalone_at,
    verify_member_proof, verify_owner_keys_binding, verify_ownership_epochs, MemberProofV1,
    MEMBER_SHARD_COUNT,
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
/// Maximum admin records carried inside an ownership transfer proof snapshot.
const MAX_TRANSFER_ADMINS: usize = 128;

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
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
}

fn verify_owner_version_record(
    record: &AuthorizedSecretVersionRecord,
    owner_keys: &[VerifyingKeySet],
) -> Result<(), String> {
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
    if let Some(cat) = expected_category {
        if let Some(bound) = blob.secret.category_id {
            if bound != cat {
                return Err("category secret blob belongs to another category".to_string());
            }
        }
    }

    // Check owner epochs first (handles legacy blobs without explicit signer/signer_key).
    for key in owner_keys {
        if blob.verify_signature(key).is_ok() {
            return Ok(());
        }
    }
    // Otherwise require distributor/admin authority proof.
    let signer = blob.signer_id(&crate::board_state::ChatBoardParametersV1 {
        owner: params.owner,
    });
    let signer_key = blob
        .signer_key
        .as_ref()
        .ok_or_else(|| "non-owner secret blob is missing signer_key".to_string())?;
    blob.verify_signature_with(signer_key)?;
    verify_distributor_proof_standalone_at(
        founding_owner_keys,
        &signer,
        signer_key,
        blob.authority.as_deref(),
        ownership_transfers,
        transfer_admins,
        None,
    )
}

fn verify_pq_set_standalone(
    entry: &AuthorizedPqSecretSet,
    params: &SecretShardParametersV1,
    founding_owner_keys: &VerifyingKeySet,
    owner_keys: &[VerifyingKeySet],
    ownership_transfers: &[AuthorizedOwnerTransfer],
    transfer_admins: &[AuthorizedAdmin],
) -> Result<(), String> {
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
    verify_distributor_proof_standalone_at(
        founding_owner_keys,
        &signer,
        signer_key,
        entry.authority.as_deref(),
        ownership_transfers,
        transfer_admins,
        at_ms,
    )
}

fn merge_ownership_transfers(
    target: &mut Vec<AuthorizedOwnerTransfer>,
    incoming: &[AuthorizedOwnerTransfer],
) {
    for transfer in incoming {
        match target
            .iter_mut()
            .find(|t| t.transfer.generation == transfer.transfer.generation)
        {
            Some(existing) => {
                if sig_tie_hash(&transfer.signature) < sig_tie_hash(&existing.signature) {
                    *existing = transfer.clone();
                }
            }
            None => target.push(transfer.clone()),
        }
    }
    target.sort_by_key(|t| t.transfer.generation);
    target.truncate(MAX_OWNER_TRANSFERS);
}

fn merge_transfer_admins(target: &mut Vec<AuthorizedAdmin>, incoming: &[AuthorizedAdmin]) {
    for admin in incoming {
        match target
            .iter_mut()
            .find(|a| a.admin.id() == admin.admin.id())
        {
            Some(existing) => {
                if sig_tie_hash(&admin.signature) < sig_tie_hash(&existing.signature) {
                    *existing = admin.clone();
                }
            }
            None => target.push(admin.clone()),
        }
    }
    target.sort_by_key(|a| *a.admin.id().as_bytes());
    target.truncate(MAX_TRANSFER_ADMINS);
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
            verify_owner_version_record(v, &owner_keys)?;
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
            if !seen_cats.insert(set.category_id) {
                return Err("duplicate category secret set".to_string());
            }
            if set.versions.len() > MAX_RETAINED_SECRET_VERSIONS {
                return Err("too many category secret versions in shard".to_string());
            }
            if set.encrypted_secrets.len() > MAX_CATEGORY_SECRETS_PER_SHARD {
                return Err("too many category secret blobs in shard".to_string());
            }
            let mut seen_cv = HashSet::new();
            for v in &set.versions {
                verify_owner_version_record(v, &owner_keys)?;
                if !seen_cv.insert(v.record.version) {
                    return Err("duplicate category secret version".to_string());
                }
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
            verify_owner_version_record(v, &owner_keys)?;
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
            for v in &incoming_set.versions {
                verify_owner_version_record(v, &owner_keys)?;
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
            .filter(|v| !summary.board_versions.contains(&v.record.version))
            .cloned()
            .collect();
        let board_secrets: Vec<AuthorizedEncryptedSecretForMember> = self
            .board_secrets
            .iter()
            .filter(|b| {
                !summary
                    .board_secrets
                    .contains(&(b.secret.secret_version, b.secret.member_id))
            })
            .cloned()
            .collect();

        let mut category_secrets = Vec::new();
        for set in &self.category_secrets {
            let known_v = summary.category_versions.get(&set.category_id);
            let known_s = summary.category_secrets.get(&set.category_id);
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
                None => true,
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
                None => true,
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
}
