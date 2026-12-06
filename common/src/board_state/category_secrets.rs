//! Per-category secrets for restricted categories.
//!
//! A restricted category seals its name and its posts with a key that is not the
//! board key. The key is distributed per member with the same ECIES scheme as
//! board secrets, and only the board owner signs the records.
//!
//! Confidentiality comes from the key: a member without a blob for the category
//! cannot decrypt its name or its posts. The contract validates signatures and
//! versions, not who may read.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::message::MessageId;
use crate::board_state::privacy::SecretVersion;
use crate::board_state::roles::{resolve_signer_key, verify_distributor_authority};
use crate::board_state::secret::{
    AuthorizedEncryptedSecretForMember, AuthorizedSecretVersionRecord,
};
use crate::board_state::ChatBoardParametersV1;
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct CategorySecretsV1 {
    pub categories: Vec<CategorySecretSet>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct CategorySecretSet {
    pub category_id: MessageId,
    pub current_version: SecretVersion,
    pub versions: Vec<AuthorizedSecretVersionRecord>,
    pub encrypted_secrets: Vec<AuthorizedEncryptedSecretForMember>,
}

fn is_board_member(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    member_id: &MemberId,
) -> bool {
    *member_id == parameters.owner_id()
        || *member_id == state.ownership.current_owner(parameters)
        || state
            .members
            .members
            .iter()
            .any(|member| member.member.id() == *member_id)
}

fn verify_blob(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    blob: &AuthorizedEncryptedSecretForMember,
    current_version: u32,
    category_id: MessageId,
    version_created_at: std::time::SystemTime,
) -> Result<(), String> {
    let required_algs = state.required_sig_algs()?;
    let signer = blob.signer_id(parameters);
    let signing_key = resolve_signer_key(state, parameters, &signer, blob.signer_key.as_ref())?;
    blob.verify_signature_with_algs(&signing_key, &required_algs)?;
    verify_distributor_authority(
        state,
        parameters,
        &signer,
        blob.authority.as_deref(),
        version_created_at,
    )
    .map_err(|_| "Category key signer cannot distribute keys".to_string())?;
    if !is_board_member(state, parameters, &blob.secret.member_id) {
        return Err("Category key recipient is not a board member".to_string());
    }
    if let Some(bound_category) = blob.secret.category_id {
        if bound_category != category_id {
            return Err("Category key blob belongs to another category".to_string());
        }
    }
    if blob.secret.secret_version > current_version {
        return Err("Category key blob references a future version".to_string());
    }
    if blob.secret.ciphertext.is_empty() || blob.secret.ciphertext.len() > 4096 {
        return Err("Category key blob has an invalid ciphertext length".to_string());
    }
    Ok(())
}

/// Deterministic order used when two distributors produce a blob for the same
/// member and version. Lower signer id wins, then ciphertext bytes, then
/// signature tie-hash so re-signed identical ciphertexts still converge.
fn blob_precedes(
    candidate: &AuthorizedEncryptedSecretForMember,
    existing: &AuthorizedEncryptedSecretForMember,
    owner_id: MemberId,
) -> bool {
    let candidate_key = (
        candidate.signer.unwrap_or(owner_id).0 .0,
        candidate.secret.ciphertext.as_slice(),
        crate::crypto::sig_tie_hash(&candidate.owner_signature),
    );
    let existing_key = (
        existing.signer.unwrap_or(owner_id).0 .0,
        existing.secret.ciphertext.as_slice(),
        crate::crypto::sig_tie_hash(&existing.owner_signature),
    );
    candidate_key < existing_key
}

fn cat_version_epoch_u32(
    parent_state: &ChatBoardStateV1,
    v: &AuthorizedSecretVersionRecord,
) -> u32 {
    u32::try_from(parent_state.ownership.epoch_at(v.record.created_at)).unwrap_or(u32::MAX)
}

fn cat_version_rank(
    parent_state: &ChatBoardStateV1,
    v: &AuthorizedSecretVersionRecord,
) -> (u32, std::cmp::Reverse<[u8; 32]>) {
    (
        cat_version_epoch_u32(parent_state, v),
        std::cmp::Reverse(crate::crypto::sig_tie_hash(&v.owner_signature)),
    )
}

impl ComposableState for CategorySecretsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = CategorySecretsSummary;
    type Delta = CategorySecretsDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if self.categories.is_empty() {
            return Ok(());
        }
        let required_algs = parent_state.required_sig_algs()?;
        let mut seen = std::collections::HashSet::new();
        for set in &self.categories {
            if !seen.insert(set.category_id) {
                return Err("Duplicate category secret set".to_string());
            }
            let mut version_times: HashMap<SecretVersion, std::time::SystemTime> = HashMap::new();
            for record in &set.versions {
                crate::board_state::secret::verify_owner_signature_at(
                    parent_state,
                    parameters,
                    record.record.created_at,
                    |key| record.verify_signature_with_algs(key, &required_algs),
                )?;
                if let Some(bound_category) = record.record.category_id {
                    if bound_category != set.category_id {
                        return Err(
                            "Category version record belongs to another category".to_string()
                        );
                    }
                }
                if version_times
                    .insert(record.record.version, record.record.created_at)
                    .is_some()
                {
                    return Err("Duplicate category secret version record".to_string());
                }
            }
            let mut seen_blobs = std::collections::HashSet::new();
            for secret in &set.encrypted_secrets {
                let created_at = version_times
                    .get(&secret.secret.secret_version)
                    .copied()
                    .ok_or_else(|| {
                        "Category key blob references a non-existent version".to_string()
                    })?;
                if !seen_blobs.insert((secret.secret.secret_version, secret.secret.member_id)) {
                    return Err("Duplicate category secret blob".to_string());
                }
                verify_blob(
                    parent_state,
                    parameters,
                    secret,
                    set.current_version,
                    set.category_id,
                    created_at,
                )?;
            }
            if let Some(max) = set.versions.iter().map(|v| v.record.version).max() {
                if set.current_version != max {
                    return Err("Category secret version does not match its records".to_string());
                }
            } else if set.current_version != 0 {
                return Err("Category secret version is set without records".to_string());
            }
        }
        Ok(())
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        let mut versions = BTreeSet::new();
        let mut version_ranks = BTreeMap::new();
        let mut member_secrets = BTreeMap::new();
        for set in &self.categories {
            for record in &set.versions {
                versions.insert((set.category_id, record.record.version));
                version_ranks.insert(
                    (set.category_id, record.record.version),
                    (
                        cat_version_epoch_u32(parent_state, record),
                        crate::crypto::sig_tie_u64(&record.owner_signature),
                    ),
                );
            }
            for secret in &set.encrypted_secrets {
                member_secrets.insert(
                    (
                        set.category_id,
                        secret.secret.secret_version,
                        secret.secret.member_id,
                    ),
                    blob_digest(secret),
                );
            }
        }
        CategorySecretsSummary {
            versions,
            member_secrets,
            version_ranks,
        }
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let mut sets = Vec::new();
        for set in &self.categories {
            let versions: Vec<_> = set
                .versions
                .iter()
                .filter(|r| {
                    let key = (set.category_id, r.record.version);
                    if !old_state_summary.versions.contains(&key) {
                        return true;
                    }
                    if let Some(&(peer_ep, peer_tie)) = old_state_summary.version_ranks.get(&key) {
                        let my_ep = cat_version_epoch_u32(parent_state, r);
                        let my_tie = crate::crypto::sig_tie_u64(&r.owner_signature);
                        (my_ep, std::cmp::Reverse(my_tie))
                            > (peer_ep, std::cmp::Reverse(peer_tie))
                    } else {
                        false
                    }
                })
                .cloned()
                .collect();
            let encrypted_secrets: Vec<_> = set
                .encrypted_secrets
                .iter()
                .filter(|s| {
                    old_state_summary
                        .member_secrets
                        .get(&(
                            set.category_id,
                            s.secret.secret_version,
                            s.secret.member_id,
                        ))
                        .map(|digest| *digest != blob_digest(*s))
                        .unwrap_or(true)
                })
                .cloned()
                .collect();
            if !versions.is_empty() || !encrypted_secrets.is_empty() {
                sets.push(CategorySecretSetDelta {
                    category_id: set.category_id,
                    current_version: set.current_version,
                    versions,
                    encrypted_secrets,
                });
            }
        }
        if sets.is_empty() {
            None
        } else {
            Some(CategorySecretsDelta { sets })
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
            let mut next = self.clone();
            for incoming in &delta.sets {
                for record in &incoming.versions {
                    crate::board_state::secret::verify_owner_signature_at(
                        parent_state,
                        parameters,
                        record.record.created_at,
                        |key| record.verify_signature_with_algs(key, &required_algs),
                    )?;
                    if let Some(bound_category) = record.record.category_id {
                        if bound_category != incoming.category_id {
                            return Err(
                                "Category version record belongs to another category".to_string()
                            );
                        }
                    }
                }

                let set = match next
                    .categories
                    .iter_mut()
                    .find(|s| s.category_id == incoming.category_id)
                {
                    Some(set) => set,
                    None => {
                        next.categories.push(CategorySecretSet {
                            category_id: incoming.category_id,
                            current_version: 0,
                            versions: Vec::new(),
                            encrypted_secrets: Vec::new(),
                        });
                        next.categories.last_mut().expect("just pushed")
                    }
                };

                // Merge versions FIRST so incoming blobs can validate against
                // the real post-merge version set and `next_current_version`.
                for record in &incoming.versions {
                    match set
                        .versions
                        .iter_mut()
                        .find(|v| v.record.version == record.record.version)
                    {
                        Some(existing) => {
                            if cat_version_rank(parent_state, record)
                                > cat_version_rank(parent_state, existing)
                            {
                                *existing = record.clone();
                            }
                        }
                        None => set.versions.push(record.clone()),
                    }
                }
                set.versions.compact_sort_by_key(|v| v.record.version);
                set.current_version = set
                    .versions
                    .iter()
                    .map(|v| v.record.version)
                    .max()
                    .unwrap_or(0);

                let version_times: HashMap<SecretVersion, std::time::SystemTime> = set
                    .versions
                    .iter()
                    .map(|v| (v.record.version, v.record.created_at))
                    .collect();

                for secret in &incoming.encrypted_secrets {
                    let created_at = version_times
                        .get(&secret.secret.secret_version)
                        .copied()
                        .ok_or_else(|| {
                            "Category key blob references a non-existent version".to_string()
                        })?;
                    if !is_board_member(parent_state, parameters, &secret.secret.member_id) {
                        // Still verify signature & distributor authority, then skip
                        // blobs for removed members cleanly without failing the merge.
                        let signer = secret.signer_id(parameters);
                        let signing_key = resolve_signer_key(
                            parent_state,
                            parameters,
                            &signer,
                            secret.signer_key.as_ref(),
                        )?;
                        secret.verify_signature_with_algs(&signing_key, &required_algs)?;
                        verify_distributor_authority(
                            parent_state,
                            parameters,
                            &signer,
                            secret.authority.as_deref(),
                            created_at,
                        )
                        .map_err(|_| "Category key signer cannot distribute keys".to_string())?;
                        continue;
                    }
                    verify_blob(
                        parent_state,
                        parameters,
                        secret,
                        set.current_version,
                        incoming.category_id,
                        created_at,
                    )?;
                    // One blob per member and version. When two distributors
                    // produce one, keep the lowest (signer, ciphertext, sig_tie)
                    // so every peer converges on the same record.
                    if let Some(existing) = set.encrypted_secrets.iter_mut().find(|s| {
                        s.secret.secret_version == secret.secret.secret_version
                            && s.secret.member_id == secret.secret.member_id
                    }) {
                        if blob_precedes(secret, existing, parameters.owner_id()) {
                            *existing = secret.clone();
                        }
                    } else {
                        set.encrypted_secrets.push(secret.clone());
                    }
                }

                set.encrypted_secrets
                    .compact_sort_by_key(|s| (s.secret.secret_version, s.secret.member_id));
            }
            next.categories.compact_sort_by_key(|s| s.category_id);
            *self = next;
        }
        Ok(())
    }
}

impl CategorySecretsV1 {
    pub fn set(&self, category_id: &MessageId) -> Option<&CategorySecretSet> {
        self.categories
            .iter()
            .find(|s| s.category_id == *category_id)
    }

    pub fn current_version(&self, category_id: &MessageId) -> Option<SecretVersion> {
        self.set(category_id).map(|s| s.current_version)
    }

    /// The newest blob for this member, if they may read the category.
    pub fn authorized_secret_for(
        &self,
        category_id: &MessageId,
        member: &MemberId,
    ) -> Option<&AuthorizedEncryptedSecretForMember> {
        self.set(category_id).and_then(|set| {
            set.encrypted_secrets
                .iter()
                .filter(|s| s.secret.member_id == *member)
                .max_by_key(|s| s.secret.secret_version)
        })
    }

    /// Members of the category who still need a blob for the current version.
    pub fn members_missing_secret(
        &self,
        category_id: &MessageId,
        members: &[MemberId],
    ) -> Vec<MemberId> {
        let Some(set) = self.set(category_id) else {
            return members.to_vec();
        };
        members
            .iter()
            .filter(|member| {
                !set.encrypted_secrets.iter().any(|s| {
                    s.secret.member_id == **member && s.secret.secret_version == set.current_version
                })
            })
            .copied()
            .collect()
    }

    pub fn versions_by_category(&self) -> HashMap<MessageId, SecretVersion> {
        self.categories
            .iter()
            .map(|s| (s.category_id, s.current_version))
            .collect()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct CategorySecretsSummary {
    pub versions: BTreeSet<(MessageId, SecretVersion)>,
    /// Digest of the blob so two distributors' records for the same member and
    /// version are exchanged and converge on the same one.
    pub member_secrets: BTreeMap<(MessageId, SecretVersion, MemberId), i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub version_ranks: BTreeMap<(MessageId, SecretVersion), (u32, u64)>,
}

fn blob_digest<T: serde::Serialize>(value: &T) -> i64 {
    let mut bytes = Vec::new();
    let _ = ciborium::ser::into_writer(value, &mut bytes);
    freenet_scaffold::util::fast_hash(&bytes).0
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct CategorySecretsDelta {
    pub sets: Vec<CategorySecretSetDelta>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct CategorySecretSetDelta {
    pub category_id: MessageId,
    pub current_version: SecretVersion,
    pub versions: Vec<AuthorizedSecretVersionRecord>,
    pub encrypted_secrets: Vec<AuthorizedEncryptedSecretForMember>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use crate::board_state::privacy::BoardCipherSpec;
    use crate::board_state::secret::{EncryptedSecretForMemberV1, SecretVersionRecordV1};
    use crate::board_state::OwnerKeysV1;
    use crate::crypto::ForaSigningKey;
    use freenet_scaffold::ComposableState;
    use std::time::SystemTime;

    fn owner() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[1u8; 32])
    }

    fn params(owner: &ForaSigningKey) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        }
    }

    fn state_with_category(
        owner: &ForaSigningKey,
    ) -> (ChatBoardStateV1, MessageId, MemberId) {
        use crate::board_state::member::{AuthorizedMember, Member};

        let category_id = MessageId::from_bytes([7u8; 32]);
        let member_key = ForaSigningKey::from_bytes(&[9u8; 32]);
        let member = member_key.member_id();
        let owner_id = owner.member_id();
        let version = SecretVersionRecordV1 {
            version: 1,
            cipher_spec: BoardCipherSpec::Aes256Gcm,
            created_at: SystemTime::now(),
            category_id: None,
        };
        let blob = EncryptedSecretForMemberV1 {
            member_id: member,
            secret_version: 1,
            ciphertext: vec![1, 2, 3],
            nonce: [0u8; 12],
            sender_ephemeral_public_key: [0u8; 32],
            provider: owner_id,
            category_id: None,
        };

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), owner),
            ..Default::default()
        };
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_key.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            owner,
        ));
        state.category_secrets.categories.push(CategorySecretSet {
            category_id,
            current_version: 1,
            versions: vec![AuthorizedSecretVersionRecord::new(version, owner)],
            encrypted_secrets: vec![AuthorizedEncryptedSecretForMember::new(blob, owner)],
        });
        (state, category_id, member)
    }

    #[test]
    fn a_signed_category_secret_set_verifies() {
        let owner = owner();
        let params = params(&owner);
        let (state, category, member) = state_with_category(&owner);

        state.verify(&state.clone(), &params).unwrap();
        assert_eq!(state.category_secrets.current_version(&category), Some(1));
        assert!(state
            .category_secrets
            .authorized_secret_for(&category, &member)
            .is_some());
    }

    #[test]
    fn deltas_carry_category_blobs_to_a_peer() {
        let owner = owner();
        let params = params(&owner);
        let (source, category, member) = state_with_category(&owner);

        // Same board roster, no category secrets yet.
        let mut empty = source.clone();
        empty.category_secrets = CategorySecretsV1::default();

        let summary = empty.category_secrets.summarize(&empty, &params);
        let delta = source
            .category_secrets
            .delta(&source, &params, &summary)
            .expect("there is something to send");
        empty
            .category_secrets
            .apply_delta(&empty.clone(), &params, &Some(delta))
            .unwrap();

        assert!(empty
            .category_secrets
            .authorized_secret_for(&category, &member)
            .is_some());
        assert_eq!(source.category_secrets, empty.category_secrets);
    }

    #[test]
    fn a_member_without_a_blob_is_reported_as_missing() {
        let owner = owner();
        let (state, category, member) = state_with_category(&owner);
        let other = MemberId::from_bytes([11u8; 32]);

        let missing = state
            .category_secrets
            .members_missing_secret(&category, &[member, other]);
        assert_eq!(missing, vec![other]);
    }

    /// Delegated distribution: a member of a role with the permission can sign
    /// a blob for another board member.
    #[test]
    fn a_role_with_permission_can_sign_category_blobs() {
        use crate::board_state::member::{AuthorizedMember, Member};
        use crate::board_state::roles::{
            AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
        };

        let owner = owner();
        let params = params(&owner);
        let owner_id = owner.member_id();
        let distributor_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let recipient_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let distributor = distributor_sk.member_id();
        let recipient = recipient_sk.member_id();
        let role_id = [4u8; 16];

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        for sk in [&distributor_sk, &recipient_sk] {
            state.members.members.push(AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner,
            ));
        }
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "keys".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: true,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: distributor,
                generation: 1,
                revoked: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));

        let category = MessageId::from_bytes([21u8; 32]);
        state.category_secrets.categories.push(CategorySecretSet {
            category_id: category,
            current_version: 0,
            versions: vec![AuthorizedSecretVersionRecord::new(
                SecretVersionRecordV1 {
                    version: 0,
                    cipher_spec: BoardCipherSpec::Aes256Gcm,
                    created_at: SystemTime::now(),
                    category_id: None,
                },
                &owner,
            )],
            encrypted_secrets: vec![AuthorizedEncryptedSecretForMember::signed_by(
                EncryptedSecretForMemberV1 {
                    member_id: recipient,
                    secret_version: 0,
                    ciphertext: vec![7, 8, 9],
                    nonce: [0u8; 12],
                    sender_ephemeral_public_key: [0u8; 32],
                    provider: distributor,
                    category_id: None,
                },
                distributor,
                &distributor_sk,
            )],
        });

        state.category_secrets.verify(&state, &params).unwrap();
        assert!(state
            .category_secrets
            .authorized_secret_for(&category, &recipient)
            .is_some());
    }

    #[test]
    fn an_unauthorized_member_cannot_sign_category_blobs() {
        use crate::board_state::member::{AuthorizedMember, Member};

        let owner = owner();
        let params = params(&owner);
        let owner_id = owner.member_id();
        let signer_sk = ForaSigningKey::from_bytes(&[5u8; 32]);
        let recipient_sk = ForaSigningKey::from_bytes(&[6u8; 32]);
        let signer = signer_sk.member_id();
        let recipient = recipient_sk.member_id();

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        for sk in [&signer_sk, &recipient_sk] {
            state.members.members.push(AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner,
            ));
        }

        let category = MessageId::from_bytes([21u8; 32]);
        state.category_secrets.categories.push(CategorySecretSet {
            category_id: category,
            current_version: 0,
            versions: vec![AuthorizedSecretVersionRecord::new(
                SecretVersionRecordV1 {
                    version: 0,
                    cipher_spec: BoardCipherSpec::Aes256Gcm,
                    created_at: SystemTime::now(),
                    category_id: None,
                },
                &owner,
            )],
            encrypted_secrets: vec![AuthorizedEncryptedSecretForMember::signed_by(
                EncryptedSecretForMemberV1 {
                    member_id: recipient,
                    secret_version: 0,
                    ciphertext: vec![1],
                    nonce: [0u8; 12],
                    sender_ephemeral_public_key: [0u8; 32],
                    provider: signer,
                    category_id: None,
                },
                signer,
                &signer_sk,
            )],
        });

        let error = state.category_secrets.verify(&state, &params).unwrap_err();
        assert!(error.contains("cannot distribute keys"), "{error}");
    }

    /// Cleanup drops blobs for members who left the board, so the state keeps
    /// verifying after removal.
    #[test]
    fn cleanup_drops_blobs_of_pruned_members() {
        let owner = owner();
        let params = params(&owner);
        let (mut state, _, _) = state_with_category(&owner);
        assert_eq!(
            state.category_secrets.categories[0].encrypted_secrets.len(),
            1
        );

        // Simulate the recipient being removed from the board (e.g. banned).
        state.members.members.clear();
        state.normalize(&params).unwrap();
        assert!(
            state.category_secrets.categories[0]
                .encrypted_secrets
                .is_empty(),
            "its blob goes with it"
        );
        state.verify(&state, &params).unwrap();
    }

    /// Two distributors can produce a blob for the same member. Applying the
    /// same two blobs in different orders must converge on one record.
    #[test]
    fn concurrent_distributions_converge() {
        use crate::board_state::member::{AuthorizedMember, Member};
        use crate::board_state::roles::{
            AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
        };

        let owner = owner();
        let params = params(&owner);
        let owner_id = owner.member_id();
        let distributor_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let recipient_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let distributor = distributor_sk.member_id();
        let recipient = recipient_sk.member_id();
        let role_id = [4u8; 16];
        let category = MessageId::from_bytes([22u8; 32]);

        let mut base = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        for sk in [&distributor_sk, &recipient_sk] {
            base.members.members.push(AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner,
            ));
        }
        base.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "keys".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: true,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));
        base.roles.assignments.push(AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: distributor,
                generation: 1,
                revoked: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));

        let version = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 0,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::now(),
                category_id: None,
            },
            &owner,
        );
        let blob_owner = AuthorizedEncryptedSecretForMember::new(
            EncryptedSecretForMemberV1 {
                member_id: recipient,
                secret_version: 0,
                ciphertext: vec![9, 9, 9],
                nonce: [0u8; 12],
                sender_ephemeral_public_key: [0u8; 32],
                provider: owner_id,
                category_id: None,
            },
            &owner,
        );
        let blob_delegate = AuthorizedEncryptedSecretForMember::signed_by(
            EncryptedSecretForMemberV1 {
                member_id: recipient,
                secret_version: 0,
                ciphertext: vec![1, 1, 1],
                nonce: [1u8; 12],
                sender_ephemeral_public_key: [1u8; 32],
                provider: distributor,
                category_id: None,
            },
            distributor,
            &distributor_sk,
        );

        let apply = |secrets: Vec<AuthorizedEncryptedSecretForMember>| {
            let mut state = base.clone();
            let delta = CategorySecretsDelta {
                sets: vec![CategorySecretSetDelta {
                    category_id: category,
                    current_version: 0,
                    versions: vec![version.clone()],
                    encrypted_secrets: secrets,
                }],
            };
            state
                .category_secrets
                .apply_delta(&state.clone(), &params, &Some(delta))
                .unwrap();
            state.category_secrets
        };

        let first = apply(vec![blob_owner.clone(), blob_delegate.clone()]);
        let second = apply(vec![blob_delegate, blob_owner]);
        assert_eq!(first, second, "both orders must keep the same blob");
    }
}
