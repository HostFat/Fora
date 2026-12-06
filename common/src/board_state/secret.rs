use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::message::MessageId;
use crate::board_state::privacy::{BoardCipherSpec, SecretVersion};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    sig_tie_hash, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::SystemTime;

/// Board secrets state managing encrypted secret distribution
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct BoardSecretsV1 {
    pub current_version: SecretVersion,
    pub versions: Vec<AuthorizedSecretVersionRecord>,
    pub encrypted_secrets: Vec<AuthorizedEncryptedSecretForMember>,
}

pub(crate) fn verify_owner_signature_at<F>(
    parent_state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    at: SystemTime,
    verify: F,
) -> Result<(), String>
where
    F: Fn(&VerifyingKeySet) -> Result<(), String>,
{
    let owner_id = parent_state.ownership.owner_at(parameters, at);
    if parent_state.ownership.is_deactivated_at(&owner_id, at) {
        return Err("Owner key was deactivated before this record".to_string());
    }
    let owner_key = parent_state
        .ownership
        .owner_key_at(parent_state, parameters, at)?;
    verify(&owner_key)
}

fn verify_board_blob_owner_signature(
    parent_state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    encrypted_secret: &AuthorizedEncryptedSecretForMember,
    version_created_at: SystemTime,
    required_algs: &[AlgId],
) -> Result<(), String> {
    let current_owner_id = parent_state.ownership.current_owner(parameters);
    if !parent_state.ownership.is_deactivated_now(&current_owner_id) {
        let current_key = parent_state
            .ownership
            .current_owner_key(parent_state, parameters)?;
        if encrypted_secret
            .verify_signature_with_algs(&current_key, required_algs)
            .is_ok()
        {
            return Ok(());
        }
    }
    verify_owner_signature_at(parent_state, parameters, version_created_at, |key| {
        encrypted_secret
            .verify_signature_with_algs(key, required_algs)
            .map_err(|e| format!("Invalid encrypted secret signature: {}", e))
    })
}

fn version_epoch_u32(parent_state: &ChatBoardStateV1, v: &AuthorizedSecretVersionRecord) -> u32 {
    u32::try_from(parent_state.ownership.epoch_at(v.record.created_at)).unwrap_or(u32::MAX)
}

fn version_rank(
    parent_state: &ChatBoardStateV1,
    v: &AuthorizedSecretVersionRecord,
) -> (u32, std::cmp::Reverse<[u8; 32]>) {
    (
        version_epoch_u32(parent_state, v),
        std::cmp::Reverse(sig_tie_hash(&v.owner_signature)),
    )
}

impl ComposableState for BoardSecretsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = SecretsSummary;
    type Delta = SecretsDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let mut version_times: HashMap<SecretVersion, SystemTime> = HashMap::new();
        if !self.versions.is_empty() || !self.encrypted_secrets.is_empty() {
            let required_algs = parent_state.required_sig_algs()?;
            for version_record in &self.versions {
                if version_record.record.category_id.is_some() {
                    return Err(
                        "Board secret version record cannot specify a category_id".to_string()
                    );
                }
                if version_times
                    .insert(version_record.record.version, version_record.record.created_at)
                    .is_some()
                {
                    return Err(format!(
                        "Duplicate secret version record: {}",
                        version_record.record.version
                    ));
                }
                verify_owner_signature_at(
                    parent_state,
                    parameters,
                    version_record.record.created_at,
                    |key| {
                        version_record
                            .verify_signature_with_algs(key, &required_algs)
                            .map_err(|e| format!("Invalid version record signature: {}", e))
                    },
                )?;
            }

            let mut seen_blobs: HashSet<(SecretVersion, MemberId)> = HashSet::new();
            for encrypted_secret in &self.encrypted_secrets {
                if encrypted_secret.secret.category_id.is_some() {
                    return Err("Board encrypted secret cannot specify a category_id".to_string());
                }
                if encrypted_secret.secret.ciphertext.is_empty()
                    || encrypted_secret.secret.ciphertext.len() > 4096
                {
                    return Err("Board encrypted secret has invalid ciphertext length".to_string());
                }
                let key_pair = (
                    encrypted_secret.secret.secret_version,
                    encrypted_secret.secret.member_id,
                );
                if !seen_blobs.insert(key_pair) {
                    return Err(format!(
                        "Duplicate encrypted secret for version {} and member {:?}",
                        encrypted_secret.secret.secret_version, encrypted_secret.secret.member_id
                    ));
                }
                let created_at = version_times
                    .get(&encrypted_secret.secret.secret_version)
                    .copied()
                    .ok_or_else(|| {
                        format!(
                            "Encrypted secret references non-existent version: {}",
                            encrypted_secret.secret.secret_version
                        )
                    })?;
                verify_board_blob_owner_signature(
                    parent_state,
                    parameters,
                    encrypted_secret,
                    created_at,
                    &required_algs,
                )?;
            }
        }

        // Verify current_version matches the maximum version in versions
        if let Some(max_version) = self.versions.iter().map(|v| v.record.version).max() {
            if self.current_version != max_version {
                return Err(format!(
                    "Current version {} does not match maximum version {}",
                    self.current_version, max_version
                ));
            }
        } else if self.current_version != 0 {
            return Err("Current version is non-zero but no version records exist".to_string());
        }

        Ok(())
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        let version_ids: BTreeSet<SecretVersion> =
            self.versions.iter().map(|v| v.record.version).collect();

        let member_secrets: BTreeSet<(SecretVersion, MemberId)> = self
            .encrypted_secrets
            .iter()
            .map(|s| (s.secret.secret_version, s.secret.member_id))
            .collect();

        let version_ranks = self
            .versions
            .iter()
            .map(|v| {
                (
                    v.record.version,
                    (
                        version_epoch_u32(parent_state, v),
                        crate::crypto::sig_tie_u64(&v.owner_signature),
                    ),
                )
            })
            .collect();

        let secret_ties = self
            .encrypted_secrets
            .iter()
            .map(|s| {
                (
                    (s.secret.secret_version, s.secret.member_id),
                    crate::crypto::sig_tie_u64(&s.owner_signature),
                )
            })
            .collect();

        SecretsSummary {
            current_version: self.current_version,
            version_ids,
            member_secrets,
            version_ranks,
            secret_ties,
        }
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let new_versions: Vec<AuthorizedSecretVersionRecord> = self
            .versions
            .iter()
            .filter(|v| {
                if !old_state_summary.version_ids.contains(&v.record.version) {
                    return true;
                }
                if let Some(&(peer_ep, peer_tie)) =
                    old_state_summary.version_ranks.get(&v.record.version)
                {
                    let my_ep = version_epoch_u32(parent_state, v);
                    let my_tie = crate::crypto::sig_tie_u64(&v.owner_signature);
                    (my_ep, std::cmp::Reverse(my_tie)) > (peer_ep, std::cmp::Reverse(peer_tie))
                } else {
                    false
                }
            })
            .cloned()
            .collect();

        let new_encrypted_secrets: Vec<AuthorizedEncryptedSecretForMember> = self
            .encrypted_secrets
            .iter()
            .filter(|s| {
                let key = (s.secret.secret_version, s.secret.member_id);
                if !old_state_summary.member_secrets.contains(&key) {
                    return true;
                }
                old_state_summary
                    .secret_ties
                    .get(&key)
                    .is_some_and(|&peer_tie| {
                        crate::crypto::sig_tie_u64(&s.owner_signature) < peer_tie
                    })
            })
            .cloned()
            .collect();

        if new_versions.is_empty()
            && new_encrypted_secrets.is_empty()
            && self.current_version <= old_state_summary.current_version
        {
            None
        } else {
            Some(SecretsDelta {
                current_version: if self.current_version > old_state_summary.current_version {
                    Some(self.current_version)
                } else {
                    None
                },
                new_versions,
                new_encrypted_secrets,
            })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            let required_algs = parent_state.required_sig_algs()?;
            let current_owner_id = parent_state.ownership.current_owner(parameters);
            let mut next = self.clone();

            // Verify and merge new version records bound to their owner epoch.
            for version_record in &delta.new_versions {
                if version_record.record.category_id.is_some() {
                    return Err(
                        "Board secret version record cannot specify a category_id".to_string()
                    );
                }
                verify_owner_signature_at(
                    parent_state,
                    parameters,
                    version_record.record.created_at,
                    |key| {
                        version_record
                            .verify_signature_with_algs(key, &required_algs)
                            .map_err(|e| {
                                format!("Invalid version record signature in delta: {}", e)
                            })
                    },
                )?;

                match next
                    .versions
                    .iter_mut()
                    .find(|v| v.record.version == version_record.record.version)
                {
                    Some(existing) => {
                        if version_rank(parent_state, version_record)
                            > version_rank(parent_state, existing)
                        {
                            *existing = version_record.clone();
                        }
                    }
                    None => next.versions.push(version_record.clone()),
                }
            }

            let version_times: HashMap<SecretVersion, SystemTime> = next
                .versions
                .iter()
                .map(|v| (v.record.version, v.record.created_at))
                .collect();

            // Verify and merge new encrypted secrets.
            let members_by_id = parent_state.members.members_by_member_id();
            for encrypted_secret in &delta.new_encrypted_secrets {
                if encrypted_secret.secret.category_id.is_some() {
                    return Err("Board encrypted secret cannot specify a category_id".to_string());
                }
                if encrypted_secret.secret.ciphertext.is_empty()
                    || encrypted_secret.secret.ciphertext.len() > 4096
                {
                    return Err("Board encrypted secret has invalid ciphertext length".to_string());
                }
                let created_at = version_times
                    .get(&encrypted_secret.secret.secret_version)
                    .copied()
                    .ok_or_else(|| {
                        format!(
                            "Encrypted secret references non-existent version: {}",
                            encrypted_secret.secret.secret_version
                        )
                    })?;
                verify_board_blob_owner_signature(
                    parent_state,
                    parameters,
                    encrypted_secret,
                    created_at,
                    &required_algs,
                )
                .map_err(|e| format!("Invalid encrypted secret signature in delta: {}", e))?;

                let member_id = encrypted_secret.secret.member_id;

                // Skip secrets for removed members — they'll be pruned below.
                if member_id != parameters.owner_id()
                    && member_id != current_owner_id
                    && !members_by_id.contains_key(&member_id)
                {
                    continue;
                }

                match next.encrypted_secrets.iter_mut().find(|s| {
                    s.secret.secret_version == encrypted_secret.secret.secret_version
                        && s.secret.member_id == member_id
                }) {
                    Some(existing) => {
                        if sig_tie_hash(&encrypted_secret.owner_signature)
                            < sig_tie_hash(&existing.owner_signature)
                        {
                            *existing = encrypted_secret.clone();
                        }
                    }
                    None => next.encrypted_secrets.push(encrypted_secret.clone()),
                }
            }

            // Validate explicit delta.current_version if higher than known versions,
            // then always derive current_version canonically from max(versions).
            if let Some(new_version) = delta.current_version {
                if new_version > next.current_version
                    && !version_times.contains_key(&new_version)
                {
                    return Err(format!(
                        "Cannot set current version to non-existent version: {}",
                        new_version
                    ));
                }
            }
            next.current_version = next
                .versions
                .iter()
                .map(|v| v.record.version)
                .max()
                .unwrap_or(0);

            // Prune encrypted secrets for removed members (keep founding & current owner).
            let owner_id = parameters.owner_id();
            next.encrypted_secrets.retain(|s| {
                s.secret.member_id == owner_id
                    || s.secret.member_id == current_owner_id
                    || members_by_id.contains_key(&s.secret.member_id)
            });

            *self = next;
        }

        // Sort for deterministic ordering (CRDT convergence requirement)
        self.versions.compact_sort_by_key(|v| v.record.version);
        self.encrypted_secrets
            .compact_sort_by_key(|s| (s.secret.secret_version, s.secret.member_id));

        Ok(())
    }
}

/// Summary of board secrets state for delta calculation
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct SecretsSummary {
    pub current_version: SecretVersion,
    pub version_ids: BTreeSet<SecretVersion>,
    pub member_secrets: BTreeSet<(SecretVersion, MemberId)>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub version_ranks: std::collections::BTreeMap<SecretVersion, (u32, u64)>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub secret_ties: std::collections::BTreeMap<(SecretVersion, MemberId), u64>,
}

/// Delta for board secrets state
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecretsDelta {
    pub current_version: Option<SecretVersion>,
    pub new_versions: Vec<AuthorizedSecretVersionRecord>,
    pub new_encrypted_secrets: Vec<AuthorizedEncryptedSecretForMember>,
}

/// Metadata about a secret version
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SecretVersionRecordV1 {
    pub version: SecretVersion,
    pub cipher_spec: BoardCipherSpec,
    pub created_at: SystemTime,
    /// Category this version belongs to. `None` for the board secret and for
    /// records written before category binding existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_id: Option<MessageId>,
}

/// Authorized secret version record signed by board owner
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedSecretVersionRecord {
    pub record: SecretVersionRecordV1,
    pub owner_signature: SignatureSet,
}

impl AuthorizedSecretVersionRecord {
    pub fn new(record: SecretVersionRecordV1, owner_signing_key: &ForaSigningKey) -> Self {
        let signature = sign_struct(&record, owner_signing_key);
        Self {
            record,
            owner_signature: signature,
        }
    }

    /// Create an AuthorizedSecretVersionRecord with a pre-computed signature.
    /// Use this when signing is done externally (e.g., via delegate).
    pub fn with_signature(record: SecretVersionRecordV1, owner_signature: SignatureSet) -> Self {
        Self {
            record,
            owner_signature,
        }
    }

    pub fn verify_signature(&self, owner_verifying_key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.record, &self.owner_signature, owner_verifying_key)
            .map_err(|e| format!("Invalid signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        owner_verifying_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.record,
            &self.owner_signature,
            owner_verifying_key,
            required,
        )
        .map_err(|e| format!("Invalid signature: {}", e))
    }
}

/// Encrypted secret blob for a specific member
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct EncryptedSecretForMemberV1 {
    pub member_id: MemberId,
    pub secret_version: SecretVersion,
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub sender_ephemeral_public_key: [u8; 32],
    pub provider: MemberId,
    /// Category this blob belongs to. `None` for board secrets and legacy
    /// records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_id: Option<MessageId>,
}

/// Authorized encrypted secret signed by the board owner or by a member whose
/// role may distribute category keys.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct AuthorizedEncryptedSecretForMember {
    pub secret: EncryptedSecretForMemberV1,
    pub owner_signature: SignatureSet,
    /// Who signed it. `None` means the owner. Kept outside the signed payload
    /// so records written before delegated distribution existed still verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<crate::board_state::roles::AuthorityProof>>,
}

impl AuthorizedEncryptedSecretForMember {
    pub fn new(secret: EncryptedSecretForMemberV1, owner_signing_key: &ForaSigningKey) -> Self {
        let signature = sign_struct(&secret, owner_signing_key);
        Self {
            secret,
            owner_signature: signature,
            signer: None,
            signer_key: None,
            authority: None,
        }
    }

    /// A record signed by a member of a role that may distribute keys.
    pub fn signed_by(
        secret: EncryptedSecretForMemberV1,
        signer: MemberId,
        signing_key: &ForaSigningKey,
    ) -> Self {
        let signature = sign_struct(&secret, signing_key);
        Self {
            secret,
            owner_signature: signature,
            signer: Some(signer),
            signer_key: Some(signing_key.verifying_key()),
            authority: None,
        }
    }

    pub fn with_optional_authority(
        mut self,
        proof: Option<crate::board_state::roles::AuthorityProof>,
    ) -> Self {
        self.authority = proof.map(Box::new);
        self
    }

    /// Create an AuthorizedEncryptedSecretForMember with a pre-computed signature.
    /// Use this when signing is done externally (e.g., via delegate).
    pub fn with_signature(
        secret: EncryptedSecretForMemberV1,
        owner_signature: SignatureSet,
    ) -> Self {
        Self {
            secret,
            owner_signature,
            signer: None,
            signer_key: None,
            authority: None,
        }
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    /// Verify against the key of the member recorded in `signer`.
    pub fn verify_signature_with(&self, signing_key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.secret, &self.owner_signature, signing_key)
            .map_err(|e| format!("Invalid signature: {}", e))
    }

    pub fn verify_signature(&self, owner_verifying_key: &VerifyingKeySet) -> Result<(), String> {
        self.verify_signature_with(owner_verifying_key)
    }

    pub fn verify_signature_with_algs(
        &self,
        signing_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.secret,
            &self.owner_signature,
            signing_key,
            required,
        )
        .map_err(|e| format!("Invalid signature: {}", e))
    }
}

impl BoardSecretsV1 {
    /// Check if all current members have encrypted blobs for the current version
    pub fn has_complete_distribution(
        &self,
        members: &HashMap<MemberId, &crate::board_state::member::AuthorizedMember>,
    ) -> bool {
        if self.current_version == 0 {
            return true; // No secrets yet
        }

        let member_ids_with_current: HashSet<MemberId> = self
            .encrypted_secrets
            .iter()
            .filter(|s| s.secret.secret_version == self.current_version)
            .map(|s| s.secret.member_id)
            .collect();

        members
            .keys()
            .all(|id| member_ids_with_current.contains(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::member::{AuthorizedMember, Member};
    use crate::board_state::OwnerKeysV1;
    use rand::RngCore;

    fn random_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    fn create_test_state_and_params() -> (ChatBoardStateV1, ChatBoardParametersV1, ForaSigningKey) {
        let owner_signing_key = random_sk();
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            ..Default::default()
        };
        let params = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        (state, params, owner_signing_key)
    }

    fn create_version_record(
        version: SecretVersion,
        owner_sk: &ForaSigningKey,
    ) -> AuthorizedSecretVersionRecord {
        let record = SecretVersionRecordV1 {
            version,
            cipher_spec: BoardCipherSpec::Aes256Gcm,
            created_at: SystemTime::now(),
            category_id: None,
        };
        AuthorizedSecretVersionRecord::new(record, owner_sk)
    }

    fn create_encrypted_secret(
        member_id: MemberId,
        version: SecretVersion,
        owner_sk: &ForaSigningKey,
    ) -> AuthorizedEncryptedSecretForMember {
        let secret = EncryptedSecretForMemberV1 {
            member_id,
            secret_version: version,
            ciphertext: vec![1, 2, 3, 4],
            nonce: [0u8; 12],
            sender_ephemeral_public_key: [0u8; 32],
            provider: member_id,
            category_id: None,
        };
        AuthorizedEncryptedSecretForMember::new(secret, owner_sk)
    }

    #[test]
    fn test_board_secrets_v1_default() {
        let secrets = BoardSecretsV1::default();
        assert_eq!(secrets.current_version, 0);
        assert!(secrets.versions.is_empty());
        assert!(secrets.encrypted_secrets.is_empty());
    }

    #[test]
    fn test_authorized_secret_version_record() {
        let owner_signing_key = random_sk();
        let owner_verifying_key = owner_signing_key.verifying_key();

        let record = SecretVersionRecordV1 {
            version: 1,
            cipher_spec: BoardCipherSpec::Aes256Gcm,
            created_at: SystemTime::now(),
            category_id: None,
        };

        let authorized_record =
            AuthorizedSecretVersionRecord::new(record.clone(), &owner_signing_key);

        assert_eq!(authorized_record.record, record);
        assert!(authorized_record
            .verify_signature(&owner_verifying_key)
            .is_ok());

        // Test with wrong key
        let wrong_key = random_sk().verifying_key();
        assert!(authorized_record.verify_signature(&wrong_key).is_err());
    }

    #[test]
    fn test_authorized_encrypted_secret_for_member() {
        let owner_signing_key = random_sk();
        let owner_verifying_key = owner_signing_key.verifying_key();
        let member_id = owner_signing_key.member_id();

        let secret = EncryptedSecretForMemberV1 {
            member_id,
            secret_version: 1,
            ciphertext: vec![1, 2, 3, 4],
            nonce: [0u8; 12],
            sender_ephemeral_public_key: [0u8; 32],
            provider: member_id,
            category_id: None,
        };

        let authorized_secret =
            AuthorizedEncryptedSecretForMember::new(secret.clone(), &owner_signing_key);

        assert_eq!(authorized_secret.secret, secret);
        assert!(authorized_secret
            .verify_signature(&owner_verifying_key)
            .is_ok());

        // Test with wrong key
        let wrong_key = random_sk().verifying_key();
        assert!(authorized_secret.verify_signature(&wrong_key).is_err());
    }

    // ============================================================================
    // COMPREHENSIVE COMPOSABLESTATE TESTS
    // ============================================================================

    #[test]
    fn test_verify_empty_state() {
        let (state, params, _) = create_test_state_and_params();
        let secrets = BoardSecretsV1::default();

        assert!(secrets.verify(&state, &params).is_ok());
    }

    #[test]
    fn test_verify_valid_state_with_version() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));

        assert!(secrets.verify(&state, &params).is_ok());
    }

    #[test]
    fn test_verify_fails_with_invalid_version_signature() {
        let (state, params, _owner_sk) = create_test_state_and_params();
        let wrong_sk = random_sk();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &wrong_sk)); // Wrong signature!

        let result = secrets.verify(&state, &params);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("Invalid version record signature"));
    }

    #[test]
    fn test_verify_fails_with_invalid_secret_signature() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();
        let wrong_sk = random_sk();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &wrong_sk)); // Wrong signature!

        let result = secrets.verify(&state, &params);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("Invalid encrypted secret signature"));
    }

    #[test]
    fn test_verify_fails_with_mismatched_current_version() {
        let (state, params, owner_sk) = create_test_state_and_params();

        let mut secrets = BoardSecretsV1 {
            current_version: 2,
            ..Default::default()
        }; // Mismatch!
        secrets.versions.push(create_version_record(1, &owner_sk));

        let result = secrets.verify(&state, &params);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("does not match maximum version"));
    }

    #[test]
    fn test_verify_fails_with_nonzero_current_but_no_versions() {
        let (state, params, _) = create_test_state_and_params();

        let secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        // No versions!

        let result = secrets.verify(&state, &params);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("no version records exist"));
    }

    #[test]
    fn test_summarize_empty_state() {
        let (state, params, _) = create_test_state_and_params();
        let secrets = BoardSecretsV1::default();

        let summary = secrets.summarize(&state, &params);
        assert_eq!(summary.current_version, 0);
        assert!(summary.version_ids.is_empty());
        assert!(summary.member_secrets.is_empty());
    }

    #[test]
    fn test_summarize_with_data() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 2,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets.versions.push(create_version_record(2, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 2, &owner_sk));

        let summary = secrets.summarize(&state, &params);
        assert_eq!(summary.current_version, 2);
        assert_eq!(summary.version_ids.len(), 2);
        assert!(summary.version_ids.contains(&1));
        assert!(summary.version_ids.contains(&2));
        assert_eq!(summary.member_secrets.len(), 2);
        assert!(summary.member_secrets.contains(&(1, owner_id)));
        assert!(summary.member_secrets.contains(&(2, owner_id)));
    }

    #[test]
    fn test_delta_no_changes() {
        let (state, params, _) = create_test_state_and_params();
        let secrets = BoardSecretsV1::default();
        let summary = secrets.summarize(&state, &params);

        let delta = secrets.delta(&state, &params, &summary);
        assert!(delta.is_none());
    }

    #[test]
    fn test_delta_new_version() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));

        let old_summary = SecretsSummary {
            current_version: 0,
            version_ids: BTreeSet::new(),
            member_secrets: BTreeSet::new(),
            ..Default::default()
        };

        let delta = secrets.delta(&state, &params, &old_summary).unwrap();
        assert_eq!(delta.current_version, Some(1));
        assert_eq!(delta.new_versions.len(), 1);
        assert_eq!(delta.new_encrypted_secrets.len(), 1);
    }

    #[test]
    fn test_delta_partial_update() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 2,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets.versions.push(create_version_record(2, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 2, &owner_sk));

        let mut old_summary = SecretsSummary {
            current_version: 1,
            version_ids: BTreeSet::new(),
            member_secrets: BTreeSet::new(),
            ..Default::default()
        };
        old_summary.version_ids.insert(1);
        old_summary.member_secrets.insert((1, owner_id));

        let delta = secrets.delta(&state, &params, &old_summary).unwrap();
        assert_eq!(delta.current_version, Some(2));
        assert_eq!(delta.new_versions.len(), 1);
        assert_eq!(delta.new_versions[0].record.version, 2);
        assert_eq!(delta.new_encrypted_secrets.len(), 1);
        assert_eq!(delta.new_encrypted_secrets[0].secret.secret_version, 2);
    }

    #[test]
    fn test_apply_delta_add_first_version() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1::default();

        let delta = SecretsDelta {
            current_version: Some(1),
            new_versions: vec![create_version_record(1, &owner_sk)],
            new_encrypted_secrets: vec![create_encrypted_secret(owner_id, 1, &owner_sk)],
        };

        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(result.is_ok(), "Failed: {:?}", result.err());
        assert_eq!(secrets.current_version, 1);
        assert_eq!(secrets.versions.len(), 1);
        assert_eq!(secrets.encrypted_secrets.len(), 1);
    }

    #[test]
    fn test_apply_delta_duplicate_version_is_idempotent() {
        let (state, params, owner_sk) = create_test_state_and_params();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        let rec = create_version_record(1, &owner_sk);
        secrets.versions.push(rec.clone());

        let delta = SecretsDelta {
            current_version: None,
            new_versions: vec![rec], // Duplicate!
            new_encrypted_secrets: vec![],
        };

        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(result.is_ok(), "duplicate version should be idempotent: {:?}", result.err());
        assert_eq!(secrets.versions.len(), 1);
    }

    #[test]
    fn test_apply_delta_skips_secret_for_nonexistent_member() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let fake_member_id = random_sk().member_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));

        let delta = SecretsDelta {
            current_version: None,
            new_versions: vec![],
            new_encrypted_secrets: vec![create_encrypted_secret(fake_member_id, 1, &owner_sk)],
        };

        // Should succeed — secret for removed member is silently skipped
        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(
            result.is_ok(),
            "Should skip non-existent member, got: {:?}",
            result.err()
        );
        // The secret should not have been added
        assert!(
            !secrets
                .encrypted_secrets
                .iter()
                .any(|s| s.secret.member_id == fake_member_id),
            "Secret for non-existent member should not be added"
        );
    }

    #[test]
    fn test_apply_delta_rejects_secret_for_nonexistent_version() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1::default();

        let delta = SecretsDelta {
            current_version: None,
            new_versions: vec![],
            new_encrypted_secrets: vec![create_encrypted_secret(owner_id, 99, &owner_sk)], // Version 99 doesn't exist!
        };

        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("non-existent version"));
    }

    #[test]
    fn test_apply_delta_duplicate_member_secret_is_idempotent() {
        let (state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        let enc = create_encrypted_secret(owner_id, 1, &owner_sk);
        secrets.encrypted_secrets.push(enc.clone());

        let delta = SecretsDelta {
            current_version: None,
            new_versions: vec![],
            new_encrypted_secrets: vec![enc], // Duplicate!
        };

        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(result.is_ok(), "duplicate member secret should be idempotent: {:?}", result.err());
        assert_eq!(secrets.encrypted_secrets.len(), 1);
    }

    #[test]
    fn test_apply_delta_stale_current_version_is_idempotent() {
        let (state, params, owner_sk) = create_test_state_and_params();

        let mut secrets = BoardSecretsV1 {
            current_version: 2,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets.versions.push(create_version_record(2, &owner_sk));

        let delta = SecretsDelta {
            current_version: Some(1), // Stale delta should not regress current_version
            new_versions: vec![],
            new_encrypted_secrets: vec![],
        };

        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(result.is_ok(), "stale current_version should be idempotent: {:?}", result.err());
        assert_eq!(secrets.current_version, 2);
    }

    #[test]
    fn test_apply_delta_rejects_nonexistent_current_version() {
        let (state, params, _owner_sk) = create_test_state_and_params();

        let mut secrets = BoardSecretsV1::default();

        let delta = SecretsDelta {
            current_version: Some(99), // Version 99 doesn't exist!
            new_versions: vec![],
            new_encrypted_secrets: vec![],
        };

        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("non-existent version"));
    }

    #[test]
    fn test_apply_delta_prunes_removed_member_secrets() {
        let (mut state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        // Add a member
        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();
        let member_id = member_sk.member_id();

        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk,
            join_proof: None,
            open_join: None,
        };
        let auth_member = AuthorizedMember::new(member, &owner_sk);
        state.members.members.push(auth_member);

        // Set up secrets with both owner and member
        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(member_id, 1, &owner_sk));

        assert_eq!(secrets.encrypted_secrets.len(), 2);

        // Remove the member
        state.members.members.clear();

        // Apply empty delta (triggers pruning)
        let delta = SecretsDelta {
            current_version: None,
            new_versions: vec![],
            new_encrypted_secrets: vec![],
        };

        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(result.is_ok());

        // Member's secret should be pruned, owner's should remain
        assert_eq!(secrets.encrypted_secrets.len(), 1);
        assert_eq!(secrets.encrypted_secrets[0].secret.member_id, owner_id);
    }

    #[test]
    fn secrets_summary_encoding_does_not_depend_on_insertion_order() {
        let mut first = BTreeSet::new();
        first.insert(2);
        first.insert(1);
        let mut second = BTreeSet::new();
        second.insert(1);
        second.insert(2);
        let left = SecretsSummary {
            current_version: 2,
            version_ids: first,
            member_secrets: BTreeSet::new(),
            ..Default::default()
        };
        let right = SecretsSummary {
            current_version: 2,
            version_ids: second,
            member_secrets: BTreeSet::new(),
            ..Default::default()
        };
        let mut left_bytes = Vec::new();
        let mut right_bytes = Vec::new();
        ciborium::ser::into_writer(&left, &mut left_bytes).unwrap();
        ciborium::ser::into_writer(&right, &mut right_bytes).unwrap();
        assert_eq!(left_bytes, right_bytes);
    }

    #[test]
    fn test_has_complete_distribution_empty() {
        let secrets = BoardSecretsV1::default();
        let members = HashMap::new();

        assert!(secrets.has_complete_distribution(&members));
    }

    #[test]
    fn test_has_complete_distribution_complete() {
        let (_state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));

        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: owner_sk.verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let auth_member = AuthorizedMember::new(member, &owner_sk);

        let mut members = HashMap::new();
        members.insert(owner_id, &auth_member);

        assert!(secrets.has_complete_distribution(&members));
    }

    #[test]
    fn test_has_complete_distribution_incomplete() {
        let (_state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();
        let member_id = member_sk.member_id();

        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));
        // Missing secret for member_id!

        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk,
            join_proof: None,
            open_join: None,
        };
        let auth_member = AuthorizedMember::new(member, &owner_sk);

        let mut members = HashMap::new();
        members.insert(member_id, &auth_member);

        assert!(!secrets.has_complete_distribution(&members));
    }

    /// Regression test: apply_delta should succeed when the delta contains
    /// encrypted secrets for a member that was simultaneously removed from
    /// parent_state.members (e.g. ban).
    #[test]
    fn test_apply_delta_with_removed_member_secret() {
        let (mut state, params, owner_sk) = create_test_state_and_params();
        let owner_id = params.owner_id();

        // Add a member
        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();
        let member_id = member_sk.member_id();

        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk,
            join_proof: None,
            open_join: None,
        };
        let auth_member = AuthorizedMember::new(member, &owner_sk);
        state.members.members.push(auth_member);

        // Set up initial secrets with version 1
        let mut secrets = BoardSecretsV1 {
            current_version: 1,
            ..Default::default()
        };
        secrets.versions.push(create_version_record(1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(owner_id, 1, &owner_sk));
        secrets
            .encrypted_secrets
            .push(create_encrypted_secret(member_id, 1, &owner_sk));

        // Now remove the member (simulates ban)
        state.members.members.clear();

        // Delta includes a new secret version with encrypted secret for removed member
        let delta = SecretsDelta {
            current_version: Some(2),
            new_versions: vec![create_version_record(2, &owner_sk)],
            new_encrypted_secrets: vec![
                create_encrypted_secret(owner_id, 2, &owner_sk),
                create_encrypted_secret(member_id, 2, &owner_sk), // member was removed
            ],
        };

        // Previously this would error; now it should succeed
        let result = secrets.apply_delta(&state, &params, &Some(delta));
        assert!(
            result.is_ok(),
            "apply_delta should skip removed member's secret, got: {:?}",
            result.err()
        );

        // Removed member's secrets should be pruned
        assert!(
            !secrets
                .encrypted_secrets
                .iter()
                .any(|s| s.secret.member_id == member_id),
            "Removed member's secrets should be pruned"
        );

        // Owner's secrets should remain
        assert!(
            secrets
                .encrypted_secrets
                .iter()
                .any(|s| s.secret.member_id == owner_id && s.secret.secret_version == 2),
            "Owner's new secret should be present"
        );
    }
}
