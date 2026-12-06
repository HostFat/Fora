use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::privacy::SealedBytes;
use crate::board_state::ChatBoardParametersV1;
use crate::board_state::ChatBoardStateV1;
use crate::crypto::{
    sig_tie_hash, sig_tie_u64, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet,
    SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct MemberInfoV1 {
    pub member_info: Vec<AuthorizedMemberInfo>,
}

impl MemberInfoV1 {
    /// Verify only the supplied records. A delta carries the records it
    /// changes; verifying the whole list on every nickname change costs one
    /// signature per member.
    pub fn verify_records(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
        records: &[AuthorizedMemberInfo],
    ) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }
        let required_algs = parent_state.required_sig_algs()?;
        let members_by_id = parent_state.members.members_by_member_id();
        let owner_id = parameters.owner_id();
        let current_owner_id = parent_state.ownership.current_owner(parameters);
        let max_nickname_size = parent_state.configuration.configuration.max_nickname_size;

        for member_info in records {
            if member_info.member_info.preferred_nickname.declared_len() > max_nickname_size {
                return Err(format!(
                    "Nickname declared length {} exceeds max_nickname_size {}",
                    member_info.member_info.preferred_nickname.declared_len(),
                    max_nickname_size
                ));
            }

            let member_id = member_info.member_info.member_id;

            if member_id == owner_id {
                // If this is the founding owner's member info, verify against founding owner's key
                let founding_owner_key = parent_state.founding_owner_keys(parameters)?.clone();
                member_info.verify_signature_with_algs(&founding_owner_key, &required_algs)?;
            } else if member_id == current_owner_id {
                let current_owner_key = parent_state
                    .ownership
                    .current_owner_key(parent_state, parameters)?;
                member_info.verify_signature_with_algs(&current_owner_key, &required_algs)?;
            } else {
                // For non-owner members, verify they exist in members list
                let member = members_by_id.get(&member_id).ok_or_else(|| {
                    format!("MemberInfo exists for non-existent member: {:?}", member_id)
                })?;

                // Verify the signature with member's key
                member_info.verify_signature_with_algs(&member.member.member_vk, &required_algs)?;
            }
        }
        Ok(())
    }
}

impl ComposableState for MemberInfoV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = BTreeMap<MemberId, (u32, u64)>;
    type Delta = Vec<AuthorizedMemberInfo>;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let mut seen = std::collections::HashSet::with_capacity(self.member_info.len());
        for info in &self.member_info {
            if !seen.insert(info.member_info.member_id) {
                return Err(format!(
                    "Duplicate MemberInfo for member {:?}",
                    info.member_info.member_id
                ));
            }
        }
        self.verify_records(parent_state, parameters, &self.member_info)
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        self.member_info
            .iter()
            .map(|info| {
                (
                    info.member_info.member_id,
                    (info.member_info.version, sig_tie_u64(&info.signature)),
                )
            })
            .collect()
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let owner_id = parameters.owner_id();
        let current_owner_id = parent_state.ownership.current_owner(parameters);
        let delta: Vec<AuthorizedMemberInfo> = self
            .member_info
            .iter()
            .filter(|info| {
                let id = info.member_info.member_id;
                let is_owner = id == owner_id || id == current_owner_id;
                match old_state_summary.get(&id).copied() {
                    None => true,
                    Some((old_ver, old_tie)) => {
                        let local_tie = sig_tie_u64(&info.signature);
                        if is_owner {
                            info.member_info.version > old_ver
                                || (info.member_info.version == old_ver && local_tie < old_tie)
                        } else {
                            info.member_info.version < old_ver
                                || (info.member_info.version == old_ver && local_tie < old_tie)
                        }
                    }
                }
            })
            .cloned()
            .collect();

        if delta.is_empty() {
            None
        } else {
            Some(delta)
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let max_nickname_size = parent_state.configuration.configuration.max_nickname_size;
        let owner_id = parameters.owner_id();
        let current_owner_id = parent_state.ownership.current_owner(parameters);

        if let Some(delta) = delta {
            let required_algs = parent_state.required_sig_algs()?;
            let members = parent_state.members.members_by_member_id();
            for member_info in delta {
                let member_id = &member_info.member_info.member_id;

                // Validate nickname declared length
                if member_info.member_info.preferred_nickname.declared_len() > max_nickname_size {
                    return Err(format!(
                        "Nickname declared length {} exceeds max_nickname_size {}",
                        member_info.member_info.preferred_nickname.declared_len(),
                        max_nickname_size
                    ));
                }

                let is_owner = *member_id == owner_id || *member_id == current_owner_id;
                // Check if this is the board owner
                if *member_id == owner_id {
                    // If it's the founding owner, verify against the board owner's key
                    let founding_owner_key = parent_state.founding_owner_keys(parameters)?.clone();
                    member_info.verify_signature_with_algs(&founding_owner_key, &required_algs)?;
                } else if *member_id == current_owner_id {
                    let current_owner_key = parent_state
                        .ownership
                        .current_owner_key(parent_state, parameters)?;
                    member_info.verify_signature_with_algs(&current_owner_key, &required_algs)?;
                } else {
                    // For non-owners, verify they exist and check their signature.
                    // If the member was removed (e.g. banned), skip this entry —
                    // retention cleanup below will handle it.
                    let member = match members.get(member_id) {
                        Some(m) => m,
                        None => continue,
                    };
                    member_info
                        .verify_signature_with_algs(&member.member.member_vk, &required_algs)?;
                }

                // Update or add the member info
                if let Some(existing_info) = self
                    .member_info
                    .iter_mut()
                    .find(|info| info.member_info.member_id == *member_id)
                {
                    if is_owner {
                        let take = member_info.member_info.version
                            > existing_info.member_info.version
                            || (member_info.member_info.version
                                == existing_info.member_info.version
                                && sig_tie_hash(&member_info.signature)
                                    < sig_tie_hash(&existing_info.signature));
                        if take {
                            *existing_info = member_info.clone();
                        }
                    } else if member_info.member_info.version < existing_info.member_info.version
                        || (member_info.member_info.version == existing_info.member_info.version
                            && sig_tie_hash(&member_info.signature)
                                < sig_tie_hash(&existing_info.signature))
                    {
                        // Commutative non-owner rule: the earliest (lowest) version
                        // wins, breaking equal-version ties by lowest `sig_tie_hash`.
                        // Higher-version self-rewrites by non-owners remain ignored.
                        *existing_info = member_info.clone();
                    }
                } else {
                    self.member_info.push(member_info.clone());
                }
            }
        }
        // Always remove any member info that is not in parent_state.members
        let member_map = parent_state.members.members_by_member_id();
        self.member_info.retain(|info| {
            owner_id == info.member_info.member_id
                || current_owner_id == info.member_info.member_id
                || member_map.contains_key(&info.member_info.member_id)
        });

        // Sort for deterministic ordering (CRDT convergence requirement)
        self.member_info
            .compact_sort_by_key(|info| info.member_info.member_id);

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorizedMemberInfo {
    pub member_info: MemberInfo,
    pub signature: SignatureSet,
}

impl AuthorizedMemberInfo {
    pub fn new(member_info: MemberInfo, owner_signing_key: &ForaSigningKey) -> Self {
        let signature = sign_struct(&member_info, owner_signing_key);
        Self {
            member_info,
            signature,
        }
    }

    pub fn new_with_member_key(
        member_info: MemberInfo,
        member_signing_key: &ForaSigningKey,
    ) -> Self {
        let signature = sign_struct(&member_info, member_signing_key);
        Self {
            member_info,
            signature,
        }
    }

    /// Create an AuthorizedMemberInfo with a pre-computed signature.
    /// Use this when signing is done externally (e.g., via delegate).
    pub fn with_signature(member_info: MemberInfo, signature: SignatureSet) -> Self {
        Self {
            member_info,
            signature,
        }
    }

    pub fn verify_signature(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        let founding_owner_key = parent_state.founding_owner_keys(parameters)?.clone();
        let required_algs = parent_state.required_sig_algs()?;
        self.verify_signature_with_algs(&founding_owner_key, &required_algs)
    }

    pub fn verify_signature_with_key(&self, verifying_key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.member_info, &self.signature, verifying_key)
            .map_err(|e| format!("Invalid signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        verifying_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.member_info,
            &self.signature,
            verifying_key,
            required,
        )
        .map_err(|e| format!("Invalid signature: {}", e))
    }

    // Helper method for tests (produces an empty SignatureSet, always rejected by verify_exact)
    #[cfg(test)]
    pub fn with_invalid_signature(mut self) -> Self {
        self.signature = SignatureSet::new(vec![]).unwrap();
        self
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberInfo {
    pub member_id: MemberId,
    pub version: u32,
    pub preferred_nickname: SealedBytes,
}

impl MemberInfo {
    /// Create a new member info with a public nickname
    pub fn new_public(member_id: MemberId, version: u32, nickname: String) -> Self {
        Self {
            member_id,
            version,
            preferred_nickname: SealedBytes::public(nickname.into_bytes()),
        }
    }

    /// Create a new member info with a private nickname
    pub fn new_private(
        member_id: MemberId,
        version: u32,
        ciphertext: Vec<u8>,
        nonce: [u8; 12],
        secret_version: u32,
        declared_len: u32,
    ) -> Self {
        Self {
            member_id,
            version,
            preferred_nickname: SealedBytes::private(
                ciphertext,
                nonce,
                secret_version,
                declared_len,
            ),
        }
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

    fn state_for_owner(owner_sk: &ForaSigningKey) -> (ChatBoardStateV1, ChatBoardParametersV1) {
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            ..Default::default()
        };
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        (state, params)
    }

    fn create_test_member_info(member_id: MemberId) -> MemberInfo {
        MemberInfo::new_public(member_id, 1, "TestUser".to_string())
    }

    #[test]
    fn a_member_cannot_change_its_own_nickname() {
        let owner_sk = ForaSigningKey::from_bytes(&[61u8; 32]);
        let member_sk = ForaSigningKey::from_bytes(&[62u8; 32]);
        let owner_id = owner_sk.member_id();
        let member_id = member_sk.member_id();
        let (mut state, parameters) = state_for_owner(&owner_sk);
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));

        let mut info = MemberInfoV1::default();
        info.apply_delta(
            &state,
            &parameters,
            &Some(vec![AuthorizedMemberInfo::new_with_member_key(
                MemberInfo::new_public(member_id, 1, "First".to_string()),
                &member_sk,
            )]),
        )
        .unwrap();
        assert_eq!(info.member_info[0].member_info.version, 1);

        // A later self-signed rewrite is ignored.
        info.apply_delta(
            &state,
            &parameters,
            &Some(vec![AuthorizedMemberInfo::new_with_member_key(
                MemberInfo::new_public(member_id, 2, "Second".to_string()),
                &member_sk,
            )]),
        )
        .unwrap();
        assert_eq!(info.member_info[0].member_info.version, 1);
        assert_eq!(
            info.member_info[0].member_info.preferred_nickname.to_string_lossy(),
            "First"
        );

        // The owner still publishes its own name.
        let mut owner_info = MemberInfoV1::default();
        for version in 1..=2 {
            owner_info
                .apply_delta(
                    &state,
                    &parameters,
                    &Some(vec![AuthorizedMemberInfo::new_with_member_key(
                        MemberInfo::new_public(owner_id, version, format!("Owner {version}")),
                        &owner_sk,
                    )]),
                )
                .unwrap();
        }
        assert_eq!(owner_info.member_info[0].member_info.version, 2);
    }

    #[test]
    fn test_member_info_v1_default() {
        let default_member_info = MemberInfoV1::default();
        assert!(default_member_info.member_info.is_empty());
    }

    #[test]
    fn test_member_info_v1_verify() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let member_signing_key = random_sk();
        let member_verifying_key = member_signing_key.verifying_key();
        let member_id = member_signing_key.member_id();

        let member_info = create_test_member_info(member_id);
        let authorized_member_info = AuthorizedMemberInfo::new(member_info, &member_signing_key);

        let mut member_info_v1 = MemberInfoV1::default();
        member_info_v1
            .member_info
            .push(authorized_member_info.clone());

        let (mut parent_state, parameters) = state_for_owner(&owner_signing_key);
        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member_verifying_key,
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_signing_key);
        parent_state.members.members.push(authorized_member);

        let result = member_info_v1.verify(&parent_state, &parameters);
        assert!(
            result.is_ok(),
            "Verification failed: {}",
            result.unwrap_err()
        );

        // Test with non-existent member
        let non_existent_member_id = random_sk().member_id();
        let non_existent_member_info = create_test_member_info(non_existent_member_id);
        let non_existent_authorized_member_info =
            AuthorizedMemberInfo::new(non_existent_member_info, &owner_signing_key);
        member_info_v1
            .member_info
            .push(non_existent_authorized_member_info);

        let verify_result = member_info_v1.verify(&parent_state, &parameters);
        assert!(
            verify_result.is_err(),
            "Expected verification to fail, but it succeeded"
        );
        if let Err(err) = verify_result {
            assert!(
                err.contains("MemberInfo exists for non-existent member"),
                "Unexpected error message: {}",
                err
            );
        }

        // Test with invalid signature
        let invalid_authorized_member_info = authorized_member_info.with_invalid_signature();
        member_info_v1.member_info.clear();
        member_info_v1
            .member_info
            .push(invalid_authorized_member_info);

        let verify_result = member_info_v1.verify(&parent_state, &parameters);
        assert!(
            verify_result.is_err(),
            "Expected verification to fail, but it succeeded"
        );
        if let Err(err) = verify_result {
            assert!(
                err.contains("Invalid signature"),
                "Unexpected error message: {}",
                err
            );
        }
    }

    #[test]
    fn test_member_info_v1_summarize() {
        let owner_signing_key = random_sk();
        let member_id = random_sk().member_id();
        let member_info = create_test_member_info(member_id);
        let authorized_member_info = AuthorizedMemberInfo::new(member_info, &owner_signing_key);

        let mut member_info_v1 = MemberInfoV1::default();
        member_info_v1.member_info.push(authorized_member_info);

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let summary = member_info_v1.summarize(&parent_state, &parameters);
        assert_eq!(summary.len(), 1);
        assert!(summary.contains_key(&member_id));
        assert_eq!(summary.get(&member_id).unwrap().0, 1); // Version should be 1
    }

    #[test]
    fn test_member_info_v1_delta() {
        let owner_signing_key = random_sk();
        let member_id1 = random_sk().member_id();
        let member_id2 = random_sk().member_id();

        let member_info1 = create_test_member_info(member_id1);
        let member_info2 = create_test_member_info(member_id2);

        let authorized_member_info1 = AuthorizedMemberInfo::new(member_info1, &owner_signing_key);
        let authorized_member_info2 = AuthorizedMemberInfo::new(member_info2, &owner_signing_key);

        let mut member_info_v1 = MemberInfoV1::default();
        member_info_v1
            .member_info
            .push(authorized_member_info1.clone());
        member_info_v1.member_info.push(authorized_member_info2);

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let mut old_summary = BTreeMap::new();
        old_summary.insert(member_id1, (1, sig_tie_u64(&authorized_member_info1.signature)));

        let delta = member_info_v1.delta(&parent_state, &parameters, &old_summary);

        assert!(delta.is_some());
        let delta = delta.unwrap();
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].member_info.member_id, member_id2);
    }

    #[test]
    fn test_member_info_v1_apply_delta() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let member_signing_key = random_sk();
        let member_verifying_key = member_signing_key.verifying_key();
        let member_id = member_signing_key.member_id();

        let member_info = create_test_member_info(member_id);
        let authorized_member_info =
            AuthorizedMemberInfo::new_with_member_key(member_info, &member_signing_key);

        let mut member_info_v1 = MemberInfoV1::default();
        let delta = vec![authorized_member_info.clone()];

        let (mut parent_state, parameters) = state_for_owner(&owner_signing_key);
        parent_state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_verifying_key,
                join_proof: None,
                open_join: None,
            },
            &owner_signing_key,
        ));

        // Test applying delta with a new member
        let result = member_info_v1.apply_delta(&parent_state, &parameters, &Some(delta));
        assert!(result.is_ok(), "Failed to apply delta: {:?}", result.err());
        assert_eq!(member_info_v1.member_info.len(), 1);
        assert_eq!(member_info_v1.member_info[0], authorized_member_info);

        // A member cannot rewrite its own name after joining.
        let updated_member_info =
            MemberInfo::new_public(member_id, 2, "UpdatedNickname".to_string());
        let updated_authorized_member_info =
            AuthorizedMemberInfo::new_with_member_key(updated_member_info, &member_signing_key);
        let update_delta = vec![updated_authorized_member_info.clone()];

        let result = member_info_v1.apply_delta(&parent_state, &parameters, &Some(update_delta));
        assert!(
            result.is_ok(),
            "Failed to apply update delta: {:?}",
            result.err()
        );
        assert_eq!(member_info_v1.member_info.len(), 1);
        assert_eq!(member_info_v1.member_info[0], authorized_member_info);

        // Test applying delta with a non-existent member (should succeed, entry silently dropped)
        let non_existent_member_id = random_sk().member_id();
        let non_existent_member_info = create_test_member_info(non_existent_member_id);
        let non_existent_authorized_member_info =
            AuthorizedMemberInfo::new_with_member_key(non_existent_member_info, &random_sk());
        let non_existent_delta = vec![non_existent_authorized_member_info];

        let prev_len = member_info_v1.member_info.len();
        let result =
            member_info_v1.apply_delta(&parent_state, &parameters, &Some(non_existent_delta));
        assert!(
            result.is_ok(),
            "Non-existent member should be silently skipped"
        );
        assert_eq!(
            member_info_v1.member_info.len(),
            prev_len,
            "Entry should not be added"
        );

        // Test applying delta with an older version (should not update)
        let older_member_info = MemberInfo::new_public(member_id, 1, "TestUser".to_string());
        let older_authorized_member_info =
            AuthorizedMemberInfo::new_with_member_key(older_member_info, &member_signing_key);
        let older_delta = vec![older_authorized_member_info];

        let result = member_info_v1.apply_delta(&parent_state, &parameters, &Some(older_delta));
        assert!(
            result.is_ok(),
            "Failed to apply older version delta: {:?}",
            result.err()
        );
        assert_eq!(member_info_v1.member_info.len(), 1);
        assert_eq!(member_info_v1.member_info[0].member_info.version, 1);

        // Test applying delta with multiple members
        let new_member_signing_key = random_sk();
        let new_member_verifying_key = new_member_signing_key.verifying_key();
        let new_member_id = new_member_signing_key.member_id();
        let new_member_info = create_test_member_info(new_member_id);
        let new_authorized_member_info =
            AuthorizedMemberInfo::new_with_member_key(new_member_info, &new_member_signing_key);

        parent_state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: new_member_verifying_key,
                join_proof: None,
                open_join: None,
            },
            &owner_signing_key,
        ));

        let multi_delta = vec![
            updated_authorized_member_info.clone(),
            new_authorized_member_info.clone(),
        ];

        let result = member_info_v1.apply_delta(&parent_state, &parameters, &Some(multi_delta));
        assert!(
            result.is_ok(),
            "Failed to apply multi-member delta: {:?}",
            result.err()
        );
        assert_eq!(member_info_v1.member_info.len(), 2);
        assert!(member_info_v1
            .member_info
            .contains(&authorized_member_info));
        assert!(member_info_v1
            .member_info
            .contains(&new_authorized_member_info));
    }

    #[test]
    fn test_authorized_member_info_new_and_verify() {
        let owner_signing_key = random_sk();
        let member_id = random_sk().member_id();
        let member_info = create_test_member_info(member_id);

        let authorized_member_info =
            AuthorizedMemberInfo::new(member_info.clone(), &owner_signing_key);

        let (state, parameters) = state_for_owner(&owner_signing_key);

        assert!(authorized_member_info
            .verify_signature(&state, &parameters)
            .is_ok());

        // Test with wrong key
        let wrong_sk = random_sk();
        let (wrong_state, wrong_parameters) = state_for_owner(&wrong_sk);
        assert!(authorized_member_info
            .verify_signature(&wrong_state, &wrong_parameters)
            .is_err());
    }

    #[test]
    fn test_member_info_v1_delta_scenarios() {
        let owner_signing_key = random_sk();

        let mut member_info_v1 = MemberInfoV1::default();
        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        // Generate 5 member infos
        let member_infos: Vec<AuthorizedMemberInfo> = (0..5)
            .map(|_| {
                let member_id = random_sk().member_id();
                let member_info = create_test_member_info(member_id);
                AuthorizedMemberInfo::new(member_info, &owner_signing_key)
            })
            .collect();

        // Test when all members are new
        member_info_v1.member_info = member_infos.clone();
        let delta = member_info_v1.delta(&parent_state, &parameters, &BTreeMap::new());
        assert_eq!(delta.unwrap().len(), 5);

        // Test when all members are old with same version
        let old_summary: BTreeMap<MemberId, (u32, u64)> = member_infos
            .iter()
            .map(|info| {
                (
                    info.member_info.member_id,
                    (info.member_info.version, sig_tie_u64(&info.signature)),
                )
            })
            .collect();
        let delta = member_info_v1.delta(&parent_state, &parameters, &old_summary);
        assert!(delta.is_none());

        // Test with a mix of new and old members
        let mut old_summary = BTreeMap::new();
        old_summary.insert(
            member_infos[0].member_info.member_id,
            (1, sig_tie_u64(&member_infos[0].signature)),
        );
        old_summary.insert(
            member_infos[1].member_info.member_id,
            (1, sig_tie_u64(&member_infos[1].signature)),
        );
        let delta = member_info_v1.delta(&parent_state, &parameters, &old_summary);
        assert_eq!(delta.unwrap().len(), 3);

        // For non-owners, `apply_delta` keeps the lowest version (dropping higher self-updates),
        // so raising a non-owner's version to 2 must NOT produce a delta against a peer at version 1.
        let mut higher_member_info = member_infos[0].clone();
        higher_member_info.member_info.version = 2;
        member_info_v1.member_info[0] = higher_member_info;

        let delta = member_info_v1.delta(&parent_state, &parameters, &old_summary);
        assert_eq!(delta.unwrap().len(), 3); // only the 3 new members; higher non-owner version is skipped

        // Conversely, if the peer holds a higher non-owner version (2) and we hold the lower
        // canonical version (1), delta MUST include it so peers converge.
        member_info_v1.member_info[0] = member_infos[0].clone();
        old_summary.insert(
            member_infos[0].member_info.member_id,
            (2, sig_tie_u64(&member_infos[0].signature)),
        );
        let delta = member_info_v1.delta(&parent_state, &parameters, &old_summary);
        assert_eq!(delta.unwrap().len(), 4); // 3 new members + 1 lower-version non-owner member
    }

    #[test]
    fn test_member_info_version_handling() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        // Create a member
        let member_signing_key = random_sk();
        let member_verifying_key = member_signing_key.verifying_key();
        let member_id = member_signing_key.member_id();

        // Create initial member info with version 1
        let member_info_v1 = create_test_member_info(member_id);
        let authorized_member_info_v1 =
            AuthorizedMemberInfo::new_with_member_key(member_info_v1, &member_signing_key);

        // Create updated member info with version 2
        let member_info_v2 = MemberInfo::new_public(member_id, 2, "UpdatedNickname".to_string());
        let authorized_member_info_v2 =
            AuthorizedMemberInfo::new_with_member_key(member_info_v2, &member_signing_key);

        // Set up state with version 1
        let mut member_info_state = MemberInfoV1::default();
        member_info_state
            .member_info
            .push(authorized_member_info_v1.clone());

        // Create parent state with the member
        let (mut parent_state, parameters) = state_for_owner(&owner_signing_key);
        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member_verifying_key,
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_signing_key);
        parent_state.members.members.push(authorized_member);

        // Create summary with version 1
        let summary = member_info_state.summarize(&parent_state, &parameters);
        assert_eq!(summary.get(&member_id).unwrap().0, 1);

        // Peer holding version 2 must NOT send a delta to a peer at version 1
        // (avoids anti-entropy spin since non-owner lower version wins).
        let mut updated_state = MemberInfoV1::default();
        updated_state
            .member_info
            .push(authorized_member_info_v2.clone());

        let delta = updated_state.delta(&parent_state, &parameters, &summary);
        assert!(delta.is_none());

        // In the reverse direction, the peer at version 1 sends version 1 to the
        // peer at version 2 so both converge to version 1 without spinning.
        let v2_summary = updated_state.summarize(&parent_state, &parameters);
        let reverse_delta = member_info_state.delta(&parent_state, &parameters, &v2_summary);
        assert!(reverse_delta.is_some());
        assert_eq!(reverse_delta.as_ref().unwrap()[0].member_info.version, 1);
        updated_state
            .apply_delta(&parent_state, &parameters, &reverse_delta)
            .unwrap();
        assert_eq!(updated_state.member_info[0].member_info.version, 1);

        // A direct self-signed higher-version update is still dropped by apply_delta.
        member_info_state
            .apply_delta(
                &parent_state,
                &parameters,
                &Some(vec![authorized_member_info_v2]),
            )
            .unwrap();
        assert_eq!(member_info_state.member_info.len(), 1);
        assert_eq!(member_info_state.member_info[0].member_info.version, 1);
    }

    #[test]
    fn test_board_owner_member_info() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let owner_member_info = create_test_member_info(owner_id);
        let authorized_owner_info =
            AuthorizedMemberInfo::new(owner_member_info, &owner_signing_key);

        let mut member_info_v1 = MemberInfoV1::default();
        member_info_v1.member_info.push(authorized_owner_info);

        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        let result = member_info_v1.verify(&parent_state, &parameters);
        assert!(
            result.is_ok(),
            "Board owner should be allowed to have member info: {:?}",
            result
        );
    }

    #[test]
    fn test_member_info_retention() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        // Create owner's member info
        let owner_member_info = create_test_member_info(owner_id);
        let authorized_owner_info =
            AuthorizedMemberInfo::new(owner_member_info, &owner_signing_key);

        // Create regular member's info
        let member_signing_key = random_sk();
        let member_verifying_key = member_signing_key.verifying_key();
        let member_id = member_signing_key.member_id();
        let member_info = create_test_member_info(member_id);
        let authorized_member_info =
            AuthorizedMemberInfo::new_with_member_key(member_info, &member_signing_key);

        // Set up MemberInfoV1 with both owner and member info
        let mut member_info_v1 = MemberInfoV1::default();
        member_info_v1
            .member_info
            .push(authorized_owner_info.clone());
        member_info_v1
            .member_info
            .push(authorized_member_info.clone());

        // Set up parent state with only the regular member
        let (mut parent_state, parameters) = state_for_owner(&owner_signing_key);
        parent_state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_verifying_key,
                join_proof: None,
                open_join: None,
            },
            &owner_signing_key,
        ));

        // Apply an empty delta to trigger retention logic
        let result = member_info_v1.apply_delta(&parent_state, &parameters, &Some(vec![]));
        assert!(result.is_ok(), "Failed to apply delta: {:?}", result.err());

        // Verify that owner's info is retained even though not in members list
        assert!(
            member_info_v1
                .member_info
                .iter()
                .any(|info| info.member_info.member_id == owner_id),
            "Owner's member info should be retained"
        );

        // Remove the regular member from parent state
        parent_state.members.members.clear();

        // Apply another empty delta
        let result = member_info_v1.apply_delta(&parent_state, &parameters, &Some(vec![]));
        assert!(
            result.is_ok(),
            "Failed to apply second delta: {:?}",
            result.err()
        );

        // Verify that only owner's info remains
        assert_eq!(
            member_info_v1.member_info.len(),
            1,
            "Should only contain owner's info"
        );
        assert_eq!(
            member_info_v1.member_info[0].member_info.member_id, owner_id,
            "Remaining info should be owner's"
        );
    }

    /// Regression test: apply_delta should succeed when the delta contains
    /// member_info for a member that was simultaneously removed from
    /// parent_state.members (e.g. ban).
    #[test]
    fn test_apply_delta_with_removed_member_info() {
        let owner_signing_key = random_sk();
        let owner_id = owner_signing_key.member_id();

        let member_signing_key = random_sk();
        let member_id = member_signing_key.member_id();

        // Start with the member present in both member_info and members list
        let member_info = create_test_member_info(member_id);
        let authorized_member_info =
            AuthorizedMemberInfo::new_with_member_key(member_info, &member_signing_key);

        let mut member_info_v1 = MemberInfoV1 {
            member_info: vec![authorized_member_info.clone()],
        };

        // Parent state with member REMOVED (simulates ban)
        let (parent_state, parameters) = state_for_owner(&owner_signing_key);

        // Delta includes member_info for the now-removed member
        let updated_info = MemberInfo::new_public(member_id, 2, "NewNick".to_string());
        let updated_authorized =
            AuthorizedMemberInfo::new_with_member_key(updated_info, &member_signing_key);
        let delta = vec![updated_authorized];

        // Previously this would error; now it should succeed
        let result = member_info_v1.apply_delta(&parent_state, &parameters, &Some(delta));
        assert!(
            result.is_ok(),
            "apply_delta should skip removed member's info, got: {:?}",
            result.err()
        );

        // The removed member's info should be cleaned up by retention
        assert!(
            !member_info_v1
                .member_info
                .iter()
                .any(|info| info.member_info.member_id == member_id),
            "Removed member's info should be pruned"
        );

        // Owner info (if any) should be unaffected
        let owner_info = create_test_member_info(owner_id);
        let authorized_owner = AuthorizedMemberInfo::new(owner_info, &owner_signing_key);
        member_info_v1.member_info.push(authorized_owner.clone());

        let result = member_info_v1.apply_delta(&parent_state, &parameters, &None);
        assert!(result.is_ok());
        assert_eq!(member_info_v1.member_info.len(), 1);
        assert_eq!(
            member_info_v1.member_info[0].member_info.member_id,
            owner_id
        );
    }
}
