//! Post-quantum hybrid KEM (`X25519 + ML-KEM-768` via `freenet-crypto`) key
//! records and sealed board/category/trash secrets.
//!
//! Contracts validate every `KemPublicKey` (FIPS 203 modulus + canonical
//! encoding + X25519 non-low-order point check) and `KemCiphertext` algorithm
//! tag, along with hybrid PQ signatures and recipient membership.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::message::MessageId;
use crate::board_state::roles::{
    resolve_signer_key, verify_admin_authority, verify_distributor_authority, AuthorityProof,
};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    AlgId, ForaSigningKey, KemCiphertext, KemPublicKey, SignatureSet, VerifyingKeySet,
    KEM_CONTEXT_BOARD_SECRET, KEM_CONTEXT_CATEGORY_SECRET, KEM_CONTEXT_TRASH_SECRET,
    SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Required hybrid KEM algorithm for PQ member keys and sealed secrets.
pub const PQ_KEM_ALG: AlgId = AlgId::X25519_ML_KEM_768;
/// XChaCha20-Poly1305 nonce length.
pub const PQ_NONCE_LEN: usize = 24;
/// Smallest sealed payload: a 32-byte secret plus the 16-byte tag.
pub const PQ_MIN_SEALED_LEN: usize = 48;
/// Cap for a sealed payload in a set. Board and category secrets are 32 bytes.
pub const PQ_MAX_SEALED_LEN: usize = 4096;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub enum PqScope {
    #[default]
    Board,
    Category(MessageId),
    /// Key for the moderator trash, shared only with `can_manage_trash`.
    Trash,
}

impl PqScope {
    /// Domain-separation context passed to `freenet_crypto::encapsulate` /
    /// `KemSecretKey::decapsulate` for this scope.
    pub fn kem_context(&self) -> &'static [u8] {
        match self {
            PqScope::Board => KEM_CONTEXT_BOARD_SECRET,
            PqScope::Category(_) => KEM_CONTEXT_CATEGORY_SECRET,
            PqScope::Trash => KEM_CONTEXT_TRASH_SECRET,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PqMemberKey {
    pub member_id: MemberId,
    /// Hybrid `X25519 + ML-KEM-768` public key (`freenet-crypto`).
    pub ek: KemPublicKey,
    pub version: u64,
}

impl PqMemberKey {
    /// Validate that `ek` uses `AlgId::X25519_ML_KEM_768` and passes FIPS 203
    /// canonical encoding and X25519 low-order checks.
    pub fn validate_kem_key(&self) -> Result<(), String> {
        if self.ek.alg() != PQ_KEM_ALG {
            return Err(format!(
                "PQ member key must use {} (got {})",
                PQ_KEM_ALG,
                self.ek.alg()
            ));
        }
        self.ek
            .validate()
            .map_err(|e| format!("Invalid PQ member KEM public key: {e}"))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedPqMemberKey {
    pub key: PqMemberKey,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
}

impl AuthorizedPqMemberKey {
    pub fn new(key: PqMemberKey, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&key, signing_key),
            key,
            signer: Some(signing_key.member_id()),
            signer_key: Some(signing_key.verifying_key()),
        }
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn verify_signature_with(&self, key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.key, &self.signature, key)
            .map_err(|e| format!("Invalid PQ member key signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.key,
            &self.signature,
            key,
            required,
        )
        .map_err(|e| format!("Invalid PQ member key signature: {}", e))
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub enum PqSuite {
    /// Hybrid `X25519 + ML-KEM-768` (`freenet-crypto`).
    #[default]
    Hybrid,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PqSealedSecret {
    pub member_id: MemberId,
    /// Hybrid `X25519 + ML-KEM-768` ciphertext (`freenet-crypto`), bundling
    /// both the X25519 ephemeral public key and ML-KEM-768 ciphertext.
    pub kem_ciphertext: KemCiphertext,
    pub nonce: [u8; PQ_NONCE_LEN],
    /// XChaCha20-Poly1305 output.
    pub sealed: Vec<u8>,
    #[serde(default)]
    pub suite: PqSuite,
}

impl PqSealedSecret {
    /// Validate ciphertext algorithm tag (`X25519_ML_KEM_768`) and AEAD payload bounds.
    pub fn validate_ciphertext(&self) -> Result<(), String> {
        if self.kem_ciphertext.alg() != PQ_KEM_ALG {
            return Err(format!(
                "PQ KEM ciphertext must use {} (got {})",
                PQ_KEM_ALG,
                self.kem_ciphertext.alg()
            ));
        }
        if self.sealed.len() < PQ_MIN_SEALED_LEN || self.sealed.len() > PQ_MAX_SEALED_LEN {
            return Err("PQ sealed secret has an invalid length".to_string());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PqSecretSet {
    pub scope: PqScope,
    /// Generation of this set for the scope; a newer set replaces an older one.
    pub version: u32,
    /// Board or category secret version the sealed payloads belong to.
    pub secret_version: u32,
    pub secrets: Vec<PqSealedSecret>,
    /// Signed time, used to resolve the owner or manager at signing time.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub signed_at: i64,
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedPqSecretSet {
    pub set: PqSecretSet,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedPqSecretSet {
    pub fn new(set: PqSecretSet, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&set, signing_key),
            set,
            signer: Some(signing_key.member_id()),
            signer_key: Some(signing_key.verifying_key()),
            authority: None,
        }
    }

    pub fn with_optional_authority(mut self, proof: Option<AuthorityProof>) -> Self {
        self.authority = proof.map(Box::new);
        self
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn verify_signature_with(&self, key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.set, &self.signature, key)
            .map_err(|e| format!("Invalid PQ secret set signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.set,
            &self.signature,
            key,
            required,
        )
        .map_err(|e| format!("Invalid PQ secret set signature: {}", e))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct PqSecretsV1 {
    #[serde(default)]
    pub keys: Vec<AuthorizedPqMemberKey>,
    #[serde(default)]
    pub sets: Vec<AuthorizedPqSecretSet>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct PqSecretSetSummary {
    pub version: u32,
    pub secret_version: u32,
    pub digest: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct PqSecretsSummary {
    pub keys: BTreeMap<MemberId, u64>,
    pub sets: BTreeMap<PqScope, PqSecretSetSummary>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub key_ties: BTreeMap<MemberId, u64>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct PqSecretsDelta {
    #[serde(default)]
    pub keys: Vec<AuthorizedPqMemberKey>,
    #[serde(default)]
    pub sets: Vec<AuthorizedPqSecretSet>,
}

fn key_map(keys: &[AuthorizedPqMemberKey]) -> BTreeMap<MemberId, u64> {
    keys.iter()
        .map(|entry| (entry.key.member_id, entry.key.version))
        .collect()
}

fn key_tie_map(keys: &[AuthorizedPqMemberKey]) -> BTreeMap<MemberId, u64> {
    keys.iter()
        .map(|entry| (entry.key.member_id, crate::crypto::sig_tie_u64(&entry.signature)))
        .collect()
}

/// Deterministic digest of a set, used to order sets that share a version so
/// every peer converges on the same winner after a concurrent update.
fn set_digest(entry: &AuthorizedPqSecretSet) -> u64 {
    let mut bytes = Vec::new();
    let _ = ciborium::ser::into_writer(entry, &mut bytes);
    freenet_scaffold::util::fast_hash(&bytes).0 as u64
}

fn set_map(sets: &[AuthorizedPqSecretSet]) -> BTreeMap<PqScope, PqSecretSetSummary> {
    sets.iter()
        .map(|entry| {
            (
                entry.set.scope.clone(),
                PqSecretSetSummary {
                    version: entry.set.version,
                    secret_version: entry.set.secret_version,
                    digest: set_digest(entry),
                },
            )
        })
        .collect()
}

fn verify_key(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    entry: &AuthorizedPqMemberKey,
) -> Result<(), String> {
    let required_algs = state.required_sig_algs()?;
    let signer = entry.signer_id(parameters);
    if signer != entry.key.member_id {
        return Err("A PQ member key must be signed by its member".to_string());
    }
    if state.ownership.is_deactivated_now(&signer) {
        return Err("A deactivated member cannot publish a PQ member key".to_string());
    }
    let current_owner = state.ownership.current_owner(parameters);
    if entry.key.member_id != parameters.owner_id()
        && entry.key.member_id != current_owner
        && !state
            .members
            .members
            .iter()
            .any(|m| m.member.id() == entry.key.member_id)
    {
        return Err("PQ member key belongs to a non-member".to_string());
    }
    let verifying = resolve_signer_key(state, parameters, &signer, entry.signer_key.as_ref())?;
    entry.verify_signature_with_algs(&verifying, &required_algs)?;
    entry.key.validate_kem_key()?;
    if entry.key.version == 0 {
        return Err("PQ member key version must be positive".to_string());
    }
    Ok(())
}

fn verify_set(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    keys: &BTreeMap<MemberId, &AuthorizedPqMemberKey>,
    entry: &AuthorizedPqSecretSet,
) -> Result<(), String> {
    if entry.set.version == 0 {
        return Err("PQ secret set version must be positive".to_string());
    }
    if entry.set.version == u32::MAX {
        return Err("PQ secret set version cannot be u32::MAX".to_string());
    }
    let required_algs = state.required_sig_algs()?;
    let signer = entry.signer_id(parameters);
    let verifying = resolve_signer_key(state, parameters, &signer, entry.signer_key.as_ref())?;
    entry.verify_signature_with_algs(&verifying, &required_algs)?;
    let is_category = matches!(entry.set.scope, PqScope::Category(_));
    let is_trash = matches!(entry.set.scope, PqScope::Trash);
    let authorized = if is_category {
        verify_distributor_authority(
            state,
            parameters,
            &signer,
            entry.authority.as_deref(),
            crate::board_state::rate_limit::system_time_from_ms(entry.set.signed_at),
        )
        .is_ok()
            || verify_admin_authority(
                state,
                parameters,
                &signer,
                entry.authority.as_deref(),
                8,
                crate::board_state::rate_limit::system_time_from_ms(entry.set.signed_at),
            )
            .is_ok()
    } else if is_trash {
        crate::board_state::roles::verify_trash_authority(
            state,
            parameters,
            &signer,
            entry.authority.as_deref(),
            crate::board_state::rate_limit::system_time_from_ms(entry.set.signed_at),
        )
        .is_ok()
    } else {
        verify_admin_authority(
            state,
            parameters,
            &signer,
            entry.authority.as_deref(),
            8,
            crate::board_state::rate_limit::system_time_from_ms(entry.set.signed_at),
        )
        .is_ok()
    };
    if !authorized {
        return Err("Signer cannot publish PQ secrets for this scope".to_string());
    }
    if entry.set.version == 0 {
        return Err("PQ secret set version must be positive".to_string());
    }
    match &entry.set.scope {
        PqScope::Board => {
            if entry.set.secret_version > state.secrets.current_version {
                return Err("PQ set references a future board secret version".to_string());
            }
        }
        PqScope::Category(category_id) => {
            if !state
                .category_secrets
                .current_version(category_id)
                .map(|version| entry.set.secret_version <= version)
                .unwrap_or(false)
            {
                return Err("PQ set references an unknown category secret version".to_string());
            }
        }
        PqScope::Trash => {}
    }
    if let PqScope::Category(category_id) = &entry.set.scope {
        if !state.sections.exists(category_id) {
            return Err("PQ secret set targets a missing category".to_string());
        }
    }

    let current_owner = state.ownership.current_owner(parameters);
    let mut members = HashSet::new();
    for secret in &entry.set.secrets {
        if !members.insert(secret.member_id) {
            return Err("Duplicate PQ secret for one member".to_string());
        }
        if !state
            .members
            .members
            .iter()
            .any(|member| member.member.id() == secret.member_id)
            && secret.member_id != parameters.owner_id()
            && secret.member_id != current_owner
        {
            return Err("PQ secret targets a member who is not on this board".to_string());
        }
        if !keys.contains_key(&secret.member_id) {
            return Err("PQ secret targets a member without a KEM key".to_string());
        }
        secret.validate_ciphertext()?;
    }
    Ok(())
}

impl PqSecretsV1 {
    /// The current KEM key for a member, if any.
    pub fn key_for(&self, member: MemberId) -> Option<&PqMemberKey> {
        self.keys
            .iter()
            .filter(|entry| entry.key.member_id == member)
            .max_by_key(|entry| entry.key.version)
            .map(|entry| &entry.key)
    }

    /// The latest sealed set for a scope.
    pub fn set_for(&self, scope: &PqScope) -> Option<&PqSecretSet> {
        self.sets
            .iter()
            .filter(|entry| entry.set.scope == *scope)
            .max_by_key(|entry| entry.set.version)
            .map(|entry| &entry.set)
    }

    pub fn cleanup(&mut self, state: &ChatBoardStateV1, parameters: &ChatBoardParametersV1) {
        self.keys
            .retain(|entry| verify_key(state, parameters, entry).is_ok());
        self.keys.compact_sort_by_cached_key(|entry| {
            (
                entry.key.member_id.0 .0,
                std::cmp::Reverse(entry.key.version),
                crate::crypto::sig_tie_hash(&entry.signature),
            )
        });
        self.keys.dedup_by_key(|entry| entry.key.member_id);
        self.keys.compact_sort_by_key(|entry| entry.key.member_id.0 .0);

        // A set is one signed blob, so a secret for a departed member cannot
        // be trimmed without breaking the signature. `verify_set` rejects the
        // whole set instead, and a client that still holds the key republishes
        // it for the remaining managers.
        let key_lookup: BTreeMap<MemberId, &AuthorizedPqMemberKey> = self
            .keys
            .iter()
            .map(|key| (key.key.member_id, key))
            .collect();
        self.sets
            .retain(|entry| verify_set(state, parameters, &key_lookup, entry).is_ok());
        self.sets.compact_sort_by_cached_key(|entry| {
            (
                entry.set.scope.clone(),
                std::cmp::Reverse(entry.set.version),
                std::cmp::Reverse(set_digest(entry)),
            )
        });
        self.sets.dedup_by_key(|entry| entry.set.scope.clone());
        self.sets.compact_sort_by_key(|entry| entry.set.scope.clone());
    }
}

impl ComposableState for PqSecretsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = PqSecretsSummary;
    type Delta = PqSecretsDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let mut member_ids = HashSet::new();
        for entry in &self.keys {
            if !member_ids.insert(entry.key.member_id) {
                return Err("Duplicate PQ member key".to_string());
            }
            verify_key(parent_state, parameters, entry)?;
        }
        let keys: BTreeMap<MemberId, &AuthorizedPqMemberKey> = self
            .keys
            .iter()
            .map(|key| (key.key.member_id, key))
            .collect();
        let mut scopes = HashSet::new();
        for entry in &self.sets {
            if !scopes.insert(entry.set.scope.clone()) {
                return Err("Duplicate PQ secret set".to_string());
            }
            verify_set(parent_state, parameters, &keys, entry)?;
        }
        Ok(())
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        PqSecretsSummary {
            keys: key_map(&self.keys),
            sets: set_map(&self.sets),
            key_ties: key_tie_map(&self.keys),
        }
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state: &Self::Summary,
    ) -> Option<Self::Delta> {
        let keys: Vec<AuthorizedPqMemberKey> = self
            .keys
            .iter()
            .filter(|entry| match old_state.keys.get(&entry.key.member_id).copied() {
                None => true,
                Some(old_ver) if old_ver < entry.key.version => true,
                Some(old_ver) if old_ver == entry.key.version => old_state
                    .key_ties
                    .get(&entry.key.member_id)
                    .is_some_and(|&peer_tie| {
                        crate::crypto::sig_tie_u64(&entry.signature) < peer_tie
                    }),
                Some(_) => false,
            })
            .cloned()
            .collect();
        let sets: Vec<AuthorizedPqSecretSet> = self
            .sets
            .iter()
            .filter(|entry| {
                old_state
                    .sets
                    .get(&entry.set.scope)
                    .map(|old| {
                        old.version < entry.set.version
                            || (old.version == entry.set.version
                                && set_digest(entry) != old.digest)
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        if keys.is_empty() && sets.is_empty() {
            None
        } else {
            Some(PqSecretsDelta { keys, sets })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let Some(delta) = delta else {
            return Ok(());
        };
        let mut candidate = self.clone();
        for entry in &delta.keys {
            verify_key(parent_state, parameters, entry)?;
            match candidate
                .keys
                .iter()
                .find(|existing| existing.key.member_id == entry.key.member_id)
            {
                Some(existing)
                    if existing.key.version > entry.key.version
                        || (existing.key.version == entry.key.version
                            && crate::crypto::sig_tie_hash(&existing.signature)
                                <= crate::crypto::sig_tie_hash(&entry.signature)) => {}
                _ => {
                    candidate
                        .keys
                        .retain(|existing| existing.key.member_id != entry.key.member_id);
                    candidate.keys.push(entry.clone());
                }
            }
        }
        let keys: BTreeMap<MemberId, &AuthorizedPqMemberKey> = candidate
            .keys
            .iter()
            .map(|key| (key.key.member_id, key))
            .collect();
        for entry in &delta.sets {
            verify_set(parent_state, parameters, &keys, entry)?;
            match candidate
                .sets
                .iter()
                .find(|existing| existing.set.scope == entry.set.scope)
            {
                // Equal versions are ordered by digest so two managers that
                // wrote the same version converge on the same set everywhere.
                Some(existing)
                    if existing.set.version > entry.set.version
                        || (existing.set.version == entry.set.version
                            && set_digest(existing) >= set_digest(entry)) => {}
                _ => {
                    candidate
                        .sets
                        .retain(|existing| existing.set.scope != entry.set.scope);
                    candidate.sets.push(entry.clone());
                }
            }
        }
        candidate.keys.compact_sort_by_key(|entry| entry.key.member_id.0 .0);
        candidate.sets.compact_sort_by_key(|entry| entry.set.scope.clone());
        *self = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use crate::board_state::member::{AuthorizedMember, Member, MembersV1};
    use crate::board_state::secret::BoardSecretsV1;
    use crate::board_state::OwnerKeysV1;
    use crate::crypto::{encapsulate, KemSecretKey, ENCAPS_COINS_LEN};
    use rand::RngCore;

    fn random_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    fn board() -> (
        ChatBoardStateV1,
        ChatBoardParametersV1,
        ForaSigningKey,
        ForaSigningKey,
        MemberId,
    ) {
        let owner_sk = random_sk();
        let owner_id = owner_sk.member_id();
        let parameters = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();
        let member_id = member_sk.member_id();
        let member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk,
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk),
            members: MembersV1 {
                members: vec![member],
            },
            secrets: BoardSecretsV1::default(),
            ..Default::default()
        };
        (state, parameters, owner_sk, member_sk, member_id)
    }

    fn key(member_id: MemberId, sk: &ForaSigningKey) -> AuthorizedPqMemberKey {
        AuthorizedPqMemberKey::new(
            PqMemberKey {
                member_id,
                ek: sk.kem_public_key(),
                version: 1,
            },
            sk,
        )
    }

    fn test_ct(recipient_sk: &ForaSigningKey, scope: &PqScope, coin: u8) -> KemCiphertext {
        let pk = recipient_sk.kem_public_key();
        encapsulate(&pk, &[coin; ENCAPS_COINS_LEN], scope.kem_context())
            .expect("encapsulation succeeds")
            .0
    }

    fn set(
        recipient_sk: &ForaSigningKey,
        signer_sk: &ForaSigningKey,
    ) -> AuthorizedPqSecretSet {
        let scope = PqScope::Board;
        AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: scope.clone(),
                version: 1,
                secret_version: 0,
                secrets: vec![PqSealedSecret {
                    member_id: recipient_sk.member_id(),
                    kem_ciphertext: test_ct(recipient_sk, &scope, 1),
                    nonce: [0u8; PQ_NONCE_LEN],
                    sealed: vec![2u8; PQ_MIN_SEALED_LEN],
                    suite: PqSuite::Hybrid,
                }],
                signed_at: 0,
            },
            signer_sk,
        )
    }

    #[test]
    fn owner_can_seal_a_secret_to_a_member_key() {
        let (mut state, parameters, owner_sk, member_sk, member_id) = board();
        state.pq_secrets.keys.push(key(member_id, &member_sk));
        state.pq_secrets.sets.push(set(&member_sk, &owner_sk));
        state
            .pq_secrets
            .verify(&state, &parameters)
            .expect("owner-signed set with a member key is valid");
    }

    #[test]
    fn only_the_owner_or_admin_can_publish_sets() {
        let (mut state, parameters, _owner_sk, member_sk, member_id) = board();
        state.pq_secrets.keys.push(key(member_id, &member_sk));
        state.pq_secrets.sets.push(set(&member_sk, &member_sk));
        assert!(state.pq_secrets.verify(&state, &parameters).is_err());
    }

    #[test]
    fn a_secret_needs_a_member_key() {
        let (mut state, parameters, owner_sk, member_sk, _member_id) = board();
        state.pq_secrets.sets.push(set(&member_sk, &owner_sk));
        assert!(state.pq_secrets.verify(&state, &parameters).is_err());
    }

    #[test]
    fn cleanup_drops_keys_for_missing_members() {
        let (mut state, parameters, owner_sk, member_sk, member_id) = board();
        state.pq_secrets.keys.push(key(member_id, &member_sk));
        state.pq_secrets.sets.push(set(&member_sk, &owner_sk));
        state.members = MembersV1::default();
        let mut pq = std::mem::take(&mut state.pq_secrets);
        pq.cleanup(&state, &parameters);
        assert!(pq.keys.is_empty());
        assert!(pq.sets.is_empty());
    }

    #[test]
    fn wrong_kem_alg_is_rejected() {
        let (mut state, parameters, owner_sk, member_sk, member_id) = board();
        let kem1024 = KemSecretKey::from_seed(AlgId::X25519_ML_KEM_1024, &[9u8; 32]).unwrap();
        let bad_key = AuthorizedPqMemberKey::new(
            PqMemberKey {
                member_id,
                ek: kem1024.public_key().clone(),
                version: 1,
            },
            &member_sk,
        );
        state.pq_secrets.keys.push(bad_key);
        assert!(state.pq_secrets.verify(&state, &parameters).is_err());

        // Valid member key, but wrong ciphertext algorithm (1024 instead of 768)
        state.pq_secrets.keys.clear();
        state.pq_secrets.keys.push(key(member_id, &member_sk));
        let (ct1024, _) = encapsulate(
            kem1024.public_key(),
            &[3u8; ENCAPS_COINS_LEN],
            PqScope::Board.kem_context(),
        )
        .unwrap();
        state.pq_secrets.sets.push(AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: PqScope::Board,
                version: 1,
                secret_version: 0,
                secrets: vec![PqSealedSecret {
                    member_id,
                    kem_ciphertext: ct1024,
                    nonce: [0u8; PQ_NONCE_LEN],
                    sealed: vec![2u8; PQ_MIN_SEALED_LEN],
                    suite: PqSuite::Hybrid,
                }],
                signed_at: 0,
            },
            &owner_sk,
        ));
        assert!(state.pq_secrets.verify(&state, &parameters).is_err());
    }

    #[test]
    fn low_order_x25519_kem_key_is_rejected() {
        let (mut state, parameters, _owner_sk, member_sk, member_id) = board();
        let valid_pk = member_sk.kem_public_key();
        let mut tampered_body = valid_pk.body().to_vec();
        tampered_body[..32].fill(0); // All-zero X25519 low-order point
        let bad_pk = KemPublicKey::new(AlgId::X25519_ML_KEM_768, tampered_body).unwrap();
        let bad = AuthorizedPqMemberKey::new(
            PqMemberKey {
                member_id,
                ek: bad_pk,
                version: 1,
            },
            &member_sk,
        );
        state.pq_secrets.keys.push(bad);
        assert!(state.pq_secrets.verify(&state, &parameters).is_err());
    }

    #[test]
    fn equal_version_sets_converge_on_the_greater_digest() {
        let (state, parameters, owner_sk, member_sk, member_id) = board();
        let mut base = state.clone();
        base.pq_secrets.keys.push(key(member_id, &member_sk));

        let set_a = set(&member_sk, &owner_sk);
        let mut set_b_secret = set(&member_sk, &owner_sk);
        set_b_secret.set.secrets[0].sealed = vec![3u8; PQ_MIN_SEALED_LEN];
        let set_b = AuthorizedPqSecretSet::new(set_b_secret.set.clone(), &owner_sk);
        assert_ne!(set_digest(&set_a), set_digest(&set_b));

        let delta_a = PqSecretsDelta {
            keys: Vec::new(),
            sets: vec![set_a.clone()],
        };
        let delta_b = PqSecretsDelta {
            keys: Vec::new(),
            sets: vec![set_b.clone()],
        };

        let mut ab = base.clone();
        ab.pq_secrets
            .apply_delta(&base, &parameters, &Some(delta_a.clone()))
            .unwrap();
        ab.pq_secrets
            .apply_delta(&base, &parameters, &Some(delta_b.clone()))
            .unwrap();

        let mut ba = base.clone();
        ba.pq_secrets
            .apply_delta(&base, &parameters, &Some(delta_b))
            .unwrap();
        ba.pq_secrets
            .apply_delta(&base, &parameters, &Some(delta_a))
            .unwrap();

        assert_eq!(
            ab.pq_secrets.sets, ba.pq_secrets.sets,
            "both apply orders keep the same set"
        );
        let winner = if set_digest(&set_a) >= set_digest(&set_b) {
            &set_a
        } else {
            &set_b
        };
        assert_eq!(set_digest(&ab.pq_secrets.sets[0]), set_digest(winner));
    }

    #[test]
    fn delta_carries_an_equal_version_set_with_another_digest() {
        let (state, parameters, owner_sk, member_sk, member_id) = board();
        let mut local = state.clone();
        local.pq_secrets.keys.push(key(member_id, &member_sk));
        local.pq_secrets.sets = vec![set(&member_sk, &owner_sk)];

        let mut remote = local.clone();
        let mut other_secret = set(&member_sk, &owner_sk);
        other_secret.set.secrets[0].sealed = vec![3u8; PQ_MIN_SEALED_LEN];
        remote.pq_secrets.sets =
            vec![AuthorizedPqSecretSet::new(other_secret.set.clone(), &owner_sk)];

        let summary = local.pq_secrets.summarize(&local, &parameters);
        let delta = remote.pq_secrets.delta(&local, &parameters, &summary);
        assert!(
            delta.is_some(),
            "an equal-version set with a different digest must travel"
        );
    }

    fn trash_manager_state() -> (
        ChatBoardStateV1,
        ChatBoardParametersV1,
        ForaSigningKey,
        ForaSigningKey,
        MemberId,
    ) {
        use crate::board_state::roles::{
            AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
        };
        let (mut state, parameters, owner_sk, moderator_sk, moderator_id) = board();
        let role_id = [9u8; 16];
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "moderator".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: true,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner_sk,
        ));
        state
            .roles
            .assignments
            .push(AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id,
                    member_id: moderator_id,
                    generation: 1,
                    revoked: false,
                    signed_at: std::time::SystemTime::UNIX_EPOCH,
                },
                &owner_sk,
            ));
        (state, parameters, owner_sk, moderator_sk, moderator_id)
    }

    fn trash_set(
        signer: &ForaSigningKey,
        recipient_sk: &ForaSigningKey,
    ) -> AuthorizedPqSecretSet {
        let scope = PqScope::Trash;
        AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: scope.clone(),
                version: 1,
                secret_version: 1,
                secrets: vec![PqSealedSecret {
                    member_id: recipient_sk.member_id(),
                    kem_ciphertext: test_ct(recipient_sk, &scope, 2),
                    nonce: [0u8; PQ_NONCE_LEN],
                    sealed: vec![2u8; PQ_MIN_SEALED_LEN],
                    suite: PqSuite::Hybrid,
                }],
                signed_at: 100_000,
            },
            signer,
        )
    }

    fn revoke_assignment(state: &mut ChatBoardStateV1, owner_sk: &ForaSigningKey) {
        use crate::board_state::roles::{AuthorizedRoleAssignment, RoleAssignment};
        let assignment = state.roles.assignments[0].assignment.clone();
        state.roles.assignments[0] = AuthorizedRoleAssignment::new(
            RoleAssignment {
                generation: assignment.generation + 1,
                revoked: true,
                signed_at: std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200),
                ..assignment
            },
            owner_sk,
        );
    }

    #[test]
    fn a_trash_set_with_a_departed_member_is_replaced_for_the_remaining_holders() {
        let (mut state, parameters, owner_sk, moderator_sk, moderator_id) = trash_manager_state();
        let owner_id = parameters.owner_id();
        state.pq_secrets.keys.push(key(owner_id, &owner_sk));
        state.pq_secrets.keys.push(key(moderator_id, &moderator_sk));
        let scope = PqScope::Trash;
        let sealed = |sk: &ForaSigningKey| PqSealedSecret {
            member_id: sk.member_id(),
            kem_ciphertext: test_ct(sk, &scope, 4),
            nonce: [0u8; PQ_NONCE_LEN],
            sealed: vec![2u8; PQ_MIN_SEALED_LEN],
            suite: PqSuite::Hybrid,
        };
        state.pq_secrets.sets.push(AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: scope.clone(),
                version: 1,
                secret_version: 1,
                secrets: vec![sealed(&owner_sk), sealed(&moderator_sk)],
                signed_at: 0,
            },
            &owner_sk,
        ));

        // The moderator is banned: it leaves the member list and its KEM key
        // is pruned with it. The set is one signed blob, so the remaining
        // secrets cannot be trimmed without breaking the signature.
        state.members = MembersV1::default();
        state
            .pq_secrets
            .keys
            .retain(|entry| entry.key.member_id != moderator_id);
        let mut pq = std::mem::take(&mut state.pq_secrets);
        pq.cleanup(&state, &parameters);
        assert!(pq.sets.is_empty(), "a set cannot cover a departed member");

        // The owner still holds the key and publishes it again for itself.
        pq.sets.push(AuthorizedPqSecretSet::new(
            PqSecretSet {
                scope: scope.clone(),
                version: 2,
                secret_version: 1,
                secrets: vec![sealed(&owner_sk)],
                signed_at: 0,
            },
            &owner_sk,
        ));
        pq.cleanup(&state, &parameters);
        assert_eq!(pq.sets.len(), 1);
        assert_eq!(pq.sets[0].set.secrets.len(), 1);
        assert_eq!(pq.sets[0].set.secrets[0].member_id, owner_id);
    }

    #[test]
    fn a_trash_set_signed_by_a_manager_survives_losing_the_role() {
        use crate::board_state::roles::{trash_authority_proof, AuthorizedRole, Role};
        let (mut state, parameters, owner_sk, moderator_sk, moderator_id) = trash_manager_state();
        state.pq_secrets.keys.push(key(moderator_id, &moderator_sk));
        let set = trash_set(&moderator_sk, &moderator_sk)
            .with_optional_authority(trash_authority_proof(&state, &moderator_id));
        state.pq_secrets.sets.push(set);
        state
            .pq_secrets
            .verify(&state, &parameters)
            .expect("a trash manager can publish a trash set");

        revoke_assignment(&mut state, &owner_sk);
        assert!(!state.roles.can_manage_trash(&moderator_id));
        state
            .pq_secrets
            .verify(&state, &parameters)
            .expect("the stored grant keeps the set valid after the role is revoked");

        let role = state.roles.roles[0].role.clone();
        state.roles.roles[0] = AuthorizedRole::new(
            Role {
                generation: role.generation + 1,
                deleted: true,
                signed_at: std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200),
                ..role
            },
            &owner_sk,
        );
        state
            .pq_secrets
            .verify(&state, &parameters)
            .expect("the stored grant keeps the set valid after the role is deleted");

        let mut pq = std::mem::take(&mut state.pq_secrets);
        pq.cleanup(&state, &parameters);
        assert_eq!(pq.sets.len(), 1, "cleanup must keep a verifiable set");
    }

    #[test]
    fn a_trash_set_without_a_grant_is_dropped_after_the_role_is_revoked() {
        let (mut state, parameters, owner_sk, moderator_sk, moderator_id) = trash_manager_state();
        state.pq_secrets.keys.push(key(moderator_id, &moderator_sk));
        state
            .pq_secrets
            .sets
            .push(trash_set(&moderator_sk, &moderator_sk));
        state
            .pq_secrets
            .verify(&state, &parameters)
            .expect("a current manager can publish a trash set");

        revoke_assignment(&mut state, &owner_sk);
        assert!(state.pq_secrets.verify(&state, &parameters).is_err());
    }
}
