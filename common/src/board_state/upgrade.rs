use crate::board_state::member::MemberId;
use crate::board_state::rate_limit::system_time_from_ms;
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    sig_tie_hash, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, REQUIRED_GOVERNANCE,
    SIGNING_DOMAIN_GOVERNANCE,
};
use crate::util::{sign_struct_with_algs, truncated_base64, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use blake3::Hash;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct OptionalUpgradeV1(pub Option<AuthorizedUpgradeV1>);

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct AuthorizedUpgradeV1 {
    pub upgrade: UpgradeV1,
    pub signature: SignatureSet,
    /// Optional signer key for post-transfer / post-succession owners. When
    /// omitted, verification falls back to the owner key resolved from
    /// `OwnershipV1` (or the founding owner).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct UpgradeSummaryV1 {
    pub epoch: u32,
    pub version: u8,
    pub created_at: i64,
    pub sig_tie: [u8; 32],
}

fn upgrade_summary(u: &AuthorizedUpgradeV1, parent_state: &ChatBoardStateV1) -> UpgradeSummaryV1 {
    let epoch = if u.upgrade.created_at > 0 {
        parent_state
            .ownership
            .epoch_at(system_time_from_ms(u.upgrade.created_at))
    } else {
        0
    };
    UpgradeSummaryV1 {
        epoch: u32::try_from(epoch).unwrap_or(u32::MAX),
        version: u.upgrade.version,
        created_at: u.upgrade.created_at,
        sig_tie: sig_tie_hash(&u.signature),
    }
}

impl ComposableState for OptionalUpgradeV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = Option<UpgradeSummaryV1>;
    type Delta = AuthorizedUpgradeV1;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if let Some(upgrade) = &self.0 {
            upgrade.verify_against(parent_state, parameters)
        } else {
            Ok(())
        }
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        self.0.as_ref().map(|u| upgrade_summary(u, parent_state))
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        match &self.0 {
            Some(upgrade) => {
                let local = upgrade_summary(upgrade, parent_state);
                if old_state_summary.is_none_or(|old| local > old) {
                    Some(upgrade.clone())
                } else {
                    None
                }
            }
            None => None,
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            delta.verify_against(parent_state, parameters)?;
            let incoming = upgrade_summary(delta, parent_state);
            if self
                .0
                .as_ref()
                .is_none_or(|existing| incoming > upgrade_summary(existing, parent_state))
            {
                *self = OptionalUpgradeV1(Some(delta.clone()));
            }
        }
        Ok(())
    }
}

impl AuthorizedUpgradeV1 {
    /// Sign an upgrade pointer using the irreversible governance algorithm set
    /// (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s`).
    pub fn new(upgrade: UpgradeV1, signing_key: &ForaSigningKey) -> Self {
        Self::new_with_algs(upgrade, signing_key, REQUIRED_GOVERNANCE)
    }

    pub fn new_with_algs(
        upgrade: UpgradeV1,
        signing_key: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        Self {
            signature: sign_struct_with_algs(
                SIGNING_DOMAIN_GOVERNANCE,
                &upgrade,
                signing_key,
                algs,
            ),
            upgrade,
            signer_key: Some(signing_key.verifying_key()),
        }
    }

    /// Create an AuthorizedUpgradeV1 with a pre-computed signature.
    pub fn with_signature(upgrade: UpgradeV1, signature: SignatureSet) -> Self {
        Self {
            upgrade,
            signature,
            signer_key: None,
        }
    }

    pub fn validate(&self, verifying_key: &VerifyingKeySet) -> Result<(), String> {
        self.validate_with_algs(verifying_key, REQUIRED_GOVERNANCE)
    }

    pub fn validate_with_algs(
        &self,
        verifying_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_GOVERNANCE,
            &self.upgrade,
            &self.signature,
            verifying_key,
            required,
        )
    }

    /// Verify against the board's owner at `created_at` (or the founding owner
    /// when `created_at == 0`), enforcing SLH-DSA governance signatures.
    pub fn verify_against(
        &self,
        parent_state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        if self.upgrade.owner_member_id != parameters.owner_id() {
            return Err("upgrade owner_member_id does not match board owner".to_string());
        }
        let owner_key = if self.upgrade.created_at > 0 {
            parent_state.ownership.owner_key_at(
                parent_state,
                parameters,
                system_time_from_ms(self.upgrade.created_at),
            )?
        } else {
            parent_state.founding_owner_keys(parameters)?
        };
        if let Some(ref key) = self.signer_key {
            if key != &owner_key {
                return Err("upgrade signer key does not match the board owner".to_string());
            }
        }
        let gov_algs = parent_state.governance_sig_algs()?;
        self.validate_with_algs(&owner_key, &gov_algs)
            .map_err(|e| format!("Invalid upgrade signature: {e}"))
    }
}

impl fmt::Debug for AuthorizedUpgradeV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedUpgrade")
            .field("upgrade", &self.upgrade)
            .field(
                "signature",
                &format_args!("{}", truncated_base64(sig_tie_hash(&self.signature))),
            )
            .finish()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct UpgradeV1 {
    pub owner_member_id: MemberId,
    pub version: u8,
    pub new_chatboard_address: Hash,
    /// Target `CONTRACT_REVISION` of the upgraded board, if known.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub new_revision: u32,
    /// Client timestamp (ms since epoch) when the pointer was issued.
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub created_at: i64,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::member::MemberId;
    use crate::board_state::OwnerKeysV1;
    use crate::crypto::REQUIRED_DEFAULT;

    fn key(byte: u8) -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[byte; 32])
    }

    fn create_test_upgrade(owner_id: MemberId) -> UpgradeV1 {
        UpgradeV1 {
            owner_member_id: owner_id,
            version: 1,
            new_chatboard_address: Hash::from([0; 32]),
            new_revision: 0,
            created_at: 0,
        }
    }

    #[test]
    fn test_authorized_upgrade_new_and_validate() {
        let signing_key = key(1);
        let verifying_key = signing_key.verifying_key();
        let owner_id = signing_key.member_id();

        let upgrade = create_test_upgrade(owner_id);
        let authorized_upgrade = AuthorizedUpgradeV1::new(upgrade.clone(), &signing_key);

        assert_eq!(authorized_upgrade.upgrade, upgrade);
        assert!(authorized_upgrade.validate(&verifying_key).is_ok());

        // Missing SLH-DSA signature must be rejected
        let weak = AuthorizedUpgradeV1::new_with_algs(upgrade, &signing_key, REQUIRED_DEFAULT);
        assert!(weak.validate(&verifying_key).is_err());

        // Wrong key fails
        let wrong_key = key(2).verifying_key();
        assert!(authorized_upgrade.validate(&wrong_key).is_err());
    }

    #[test]
    fn test_optional_upgrade_verify() {
        let owner_signing_key = key(3);
        let owner_id = owner_signing_key.member_id();

        let upgrade = create_test_upgrade(owner_id);
        let authorized_upgrade = AuthorizedUpgradeV1::new(upgrade.clone(), &owner_signing_key);
        let optional_upgrade = OptionalUpgradeV1(Some(authorized_upgrade));

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            ..ChatBoardStateV1::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        assert!(
            optional_upgrade.verify(&parent_state, &parameters).is_ok(),
            "Valid upgrade should pass verification"
        );

        let wrong_upgrade = OptionalUpgradeV1(Some(AuthorizedUpgradeV1::new(upgrade, &key(4))));
        assert!(
            wrong_upgrade.verify(&parent_state, &parameters).is_err(),
            "Upgrade signed by wrong key should fail verification"
        );

        let mismatched_owner_upgrade = OptionalUpgradeV1(Some(AuthorizedUpgradeV1::new(
            create_test_upgrade(key(4).member_id()),
            &owner_signing_key,
        )));
        assert!(
            mismatched_owner_upgrade
                .verify(&parent_state, &parameters)
                .is_err(),
            "Upgrade targeting another board's owner_member_id should fail verification"
        );

        let none_upgrade = OptionalUpgradeV1(None);
        assert!(none_upgrade.verify(&parent_state, &parameters).is_ok());
    }

    #[test]
    fn test_optional_upgrade_summarize() {
        let signing_key = key(5);
        let upgrade = create_test_upgrade(signing_key.member_id());
        let authorized_upgrade = AuthorizedUpgradeV1::new(upgrade, &signing_key);
        let expected_sig_tie = sig_tie_hash(&authorized_upgrade.signature);

        let optional_upgrade = OptionalUpgradeV1(Some(authorized_upgrade));
        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(signing_key.verifying_key()),
            ..ChatBoardStateV1::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: signing_key.key_set_id(),
        };

        assert_eq!(
            optional_upgrade.summarize(&parent_state, &parameters),
            Some(UpgradeSummaryV1 {
                epoch: 0,
                version: 1,
                created_at: 0,
                sig_tie: expected_sig_tie,
            })
        );
        assert_eq!(OptionalUpgradeV1(None).summarize(&parent_state, &parameters), None);
    }

    #[test]
    fn test_optional_upgrade_delta() {
        let signing_key = key(6);
        let upgrade = create_test_upgrade(signing_key.member_id());
        let authorized_upgrade = AuthorizedUpgradeV1::new(upgrade, &signing_key);

        let optional_upgrade = OptionalUpgradeV1(Some(authorized_upgrade.clone()));
        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(signing_key.verifying_key()),
            ..ChatBoardStateV1::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: signing_key.key_set_id(),
        };

        assert_eq!(
            optional_upgrade.delta(&parent_state, &parameters, &None),
            Some(authorized_upgrade)
        );
        assert_eq!(OptionalUpgradeV1(None).delta(&parent_state, &parameters, &None), None);
    }

    #[test]
    fn test_optional_upgrade_apply_delta() {
        let signing_key = key(7);
        let upgrade = create_test_upgrade(signing_key.member_id());
        let authorized_upgrade = AuthorizedUpgradeV1::new(upgrade, &signing_key);

        let mut optional_upgrade = OptionalUpgradeV1(None);
        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(signing_key.verifying_key()),
            ..ChatBoardStateV1::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: signing_key.key_set_id(),
        };

        let delta = authorized_upgrade.clone();
        assert!(optional_upgrade
            .apply_delta(&parent_state, &parameters, &Some(delta.clone()))
            .is_ok());
        assert_eq!(optional_upgrade, OptionalUpgradeV1(Some(delta)));
    }

    #[test]
    fn post_transfer_owner_can_sign_upgrade_pointer() {
        use crate::board_state::member::{AuthorizedMember, Member};
        use crate::board_state::ownership::{
            AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1,
        };

        let founder = key(8);
        let successor = key(9);
        let params = ChatBoardParametersV1 {
            owner: founder.key_set_id(),
        };
        let mut parent = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(founder.verifying_key()),
            ..ChatBoardStateV1::default()
        };
        let successor_member = AuthorizedMember::new(
            Member {
                owner_member_id: founder.member_id(),
                invited_by: founder.member_id(),
                member_vk: successor.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &founder,
        );
        parent.members.members.push(successor_member);
        parent.ownership.transfers.push(AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founder.member_id(),
                to: successor.member_id(),
                to_key: successor.verifying_key(),
                generation: 1,
                transferred_at: system_time_from_ms(1_000),
                outgoing: OutgoingOwnerAction::KeepAdmin,
            },
            &founder,
        ));

        let upgrade = UpgradeV1 {
            owner_member_id: founder.member_id(),
            version: 2,
            new_chatboard_address: blake3::hash(b"rev38_board"),
            new_revision: 38,
            created_at: 2_000,
        };
        let authorized = AuthorizedUpgradeV1::new(upgrade, &successor);
        let mut state = OptionalUpgradeV1::default();
        state
            .apply_delta(&parent, &params, &Some(authorized))
            .expect("post-transfer owner should be allowed to sign upgrade pointer");
        state.verify(&parent, &params).unwrap();
    }

    #[test]
    fn epoch_zero_upgrade_continues_to_verify_after_ownership_transfer() {
        use crate::board_state::ownership::{
            AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1,
        };

        let founder = key(10);
        let successor = key(11);
        let params = ChatBoardParametersV1 {
            owner: founder.key_set_id(),
        };
        let mut parent = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(founder.verifying_key()),
            ..ChatBoardStateV1::default()
        };
        // Founding owner signs a legacy `created_at == 0` upgrade pointer.
        let legacy = AuthorizedUpgradeV1::new(create_test_upgrade(founder.member_id()), &founder);
        let mut state = OptionalUpgradeV1(Some(legacy.clone()));
        state.verify(&parent, &params).unwrap();

        // Ownership transfers to `successor`.
        parent.ownership.transfers.push(AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founder.member_id(),
                to: successor.member_id(),
                to_key: successor.verifying_key(),
                generation: 1,
                transferred_at: system_time_from_ms(1_000),
                outgoing: OutgoingOwnerAction::KeepAdmin,
            },
            &founder,
        ));

        // Legacy `created_at == 0` upgrade must STILL verify against founding owner,
        // summarize at epoch 0, and be superseded by a post-transfer successor upgrade.
        state
            .verify(&parent, &params)
            .expect("created_at == 0 upgrade must still verify after ownership transfer");
        assert_eq!(state.summarize(&parent, &params).unwrap().epoch, 0);

        let next_upgrade = AuthorizedUpgradeV1::new(
            UpgradeV1 {
                owner_member_id: founder.member_id(),
                version: 1,
                new_chatboard_address: blake3::hash(b"post_transfer"),
                new_revision: 39,
                created_at: 2_000,
            },
            &successor,
        );
        state
            .apply_delta(&parent, &params, &Some(next_upgrade.clone()))
            .expect("post-transfer upgrade supersedes epoch-0 upgrade");
        assert_eq!(state.0, Some(next_upgrade));
    }
}
