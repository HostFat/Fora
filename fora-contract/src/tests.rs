//! Contract-level invariant tests.
//!
//! These call the trait methods directly (no node): `validate_state` must
//! refuse a state that `apply_delta`'s cleanup would rewrite, otherwise every
//! peer publishes a slightly different state and anti-entropy heals forever.

#[cfg(test)]
mod tests {
    use crate::Contract;
    use ciborium::ser::into_writer;
    use ed25519_dalek::SigningKey;
    use freenet_stdlib::prelude::{ContractInterface, Parameters, RelatedContracts, State};
    use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::ChatBoardParametersV1;
    use fora_core::ChatBoardStateV1;

    fn parameters(owner: &SigningKey) -> Parameters<'static> {
        let mut bytes = Vec::new();
        into_writer(
            &ChatBoardParametersV1 {
                owner: owner.verifying_key(),
            },
            &mut bytes,
        )
        .unwrap();
        Parameters::from(bytes)
    }

    fn state_bytes(state: &ChatBoardStateV1) -> State<'static> {
        let mut bytes = Vec::new();
        into_writer(state, &mut bytes).unwrap();
        State::from(bytes)
    }

    /// Deterministic signing key: the contract crate builds ed25519-dalek
    /// without the `rand_core` feature.
    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// A board whose admin list is not in canonical order would be rewritten
    /// by `post_apply_cleanup`, so it is not a fixpoint and must be rejected.
    #[test]
    fn validate_state_rejects_a_state_cleanup_would_change() {
        let owner = key(1);
        let owner_params = ChatBoardParametersV1 {
            owner: owner.verifying_key(),
        };

        let admin_a = fora_core::board_state::admin::AuthorizedAdmin::new(
            fora_core::board_state::admin::Admin {
                member_id: fora_core::board_state::member::MemberId::from(&key(2).verifying_key()),
                generation: 1,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        );
        let admin_b = fora_core::board_state::admin::AuthorizedAdmin::new(
            fora_core::board_state::admin::Admin {
                member_id: fora_core::board_state::member::MemberId::from(&key(3).verifying_key()),
                generation: 1,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        );
        let mut state = ChatBoardStateV1 {
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        // Push admins in deliberately descending (non-canonical) order.
        if admin_a.admin.id() < admin_b.admin.id() {
            state.admin.admins.push(admin_b);
            state.admin.admins.push(admin_a);
        } else {
            state.admin.admins.push(admin_a);
            state.admin.admins.push(admin_b);
        }

        let params = parameters(&owner);
        let result = <Contract as ContractInterface>::validate_state(
            params.clone(),
            state_bytes(&state),
            RelatedContracts::default(),
        );
        assert!(
            result.is_err(),
            "a state cleanup would rewrite must be rejected, not stored"
        );

        let mut normalized = state;
        normalized.normalize(&owner_params).unwrap();
        assert!(
            <Contract as ContractInterface>::validate_state(
                params.clone(),
                state_bytes(&normalized),
                RelatedContracts::default(),
            )
            .is_ok(),
            "the normalized slim root state must be accepted"
        );

        // Inline members must be rejected by the slim root contract.
        let mut with_inline_member = normalized;
        with_inline_member.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_params.owner_id(),
                invited_by: owner_params.owner_id(),
                member_vk: key(4).verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        ));
        assert!(
            <Contract as ContractInterface>::validate_state(
                params,
                state_bytes(&with_inline_member),
                RelatedContracts::default(),
            )
            .is_err(),
            "inline members must be rejected on slim root contract"
        );
    }
}
