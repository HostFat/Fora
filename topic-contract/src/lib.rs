//! Freenet contract entry point for `plaza-topic`.
//!
//! Dispatches by `params.part`:
//! - `part == 0`: full topic head (`TopicStateV1`: header, section snapshot,
//!   canonical authority, topic-level actions, page 0 posts, optional
//!   `posts_seal`).
//! - `part > 0`: compact append-only post page (`TopicPageStateV1`: small
//!   signed `TopicPageHeaderV1`, posts, page-local participants/actions,
//!   optional `AuthorizedTopicPageSealV1` + `post_seal_actions`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::*;
use fora_topic_core::{
    decode_delta, decode_page_delta, decode_page_state, decode_page_summary, decode_params,
    decode_state, decode_summary, encode, TopicPageStateV1, TopicPageSummaryV1,
    TopicStateSummaryV1, TopicStateV1, MAX_TOPIC_PAGE_BYTES, MAX_TOPIC_STATE_BYTES,
};

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;

#[allow(dead_code)]
struct Contract;

fn check_size(bytes: &[u8], max: usize, label: &str) -> Result<(), ContractError> {
    if bytes.len() > max {
        return Err(ContractError::Deser(format!(
            "{label} payload too large ({} bytes > {max} byte limit)",
            bytes.len()
        )));
    }
    Ok(())
}

fn contract_error(error: String) -> ContractError {
    ContractError::InvalidUpdateWithInfo { reason: error }
}

fn state_bytes(state: &TopicStateV1) -> Result<Vec<u8>, ContractError> {
    let bytes = encode(state).map_err(contract_error)?;
    if bytes.len() > MAX_TOPIC_STATE_BYTES {
        return Err(contract_error(format!(
            "state exceeds {} bytes",
            MAX_TOPIC_STATE_BYTES
        )));
    }
    Ok(bytes)
}

fn page_state_bytes(state: &TopicPageStateV1) -> Result<Vec<u8>, ContractError> {
    let bytes = encode(state).map_err(contract_error)?;
    if bytes.len() > MAX_TOPIC_PAGE_BYTES {
        return Err(contract_error(format!(
            "topic page exceeds {} bytes",
            MAX_TOPIC_PAGE_BYTES
        )));
    }
    Ok(bytes)
}

fn apply_updates<S, FState, FDelta>(
    current: &mut S,
    data: Vec<UpdateData<'static>>,
    mut apply_state: FState,
    mut apply_delta: FDelta,
) -> Result<bool, ContractError>
where
    FState: FnMut(&mut S, &[u8]) -> Result<(), ContractError>,
    FDelta: FnMut(&mut S, &[u8]) -> Result<(), ContractError>,
{
    let mut applied = false;
    for update in data {
        match update {
            UpdateData::State(new_state) => {
                if !new_state.as_ref().is_empty() {
                    apply_state(current, new_state.as_ref())?;
                    applied = true;
                }
            }
            UpdateData::Delta(delta) => {
                if !delta.as_ref().is_empty() {
                    apply_delta(current, delta.as_ref())?;
                    applied = true;
                }
            }
            UpdateData::StateAndDelta {
                state: state_bytes,
                delta: delta_bytes,
            } => {
                if !state_bytes.as_ref().is_empty() {
                    apply_state(current, state_bytes.as_ref())?;
                    applied = true;
                }
                if !delta_bytes.as_ref().is_empty() {
                    apply_delta(current, delta_bytes.as_ref())?;
                    applied = true;
                }
            }
            _ => {}
        }
    }
    Ok(applied)
}

#[contract(update_validates)]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        params.verify().map_err(contract_error)?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        if params.part > 0 {
            check_size(state.as_ref(), MAX_TOPIC_PAGE_BYTES, "topic page state")?;
            let page = decode_page_state(state.as_ref()).map_err(ContractError::Deser)?;
            page.verify(&params).map_err(contract_error)?;
            let _bytes = page_state_bytes(&page)?;
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_TOPIC_STATE_BYTES, "topic state")?;
        let state = decode_state(state.as_ref()).map_err(ContractError::Deser)?;
        state.verify(&params).map_err(contract_error)?;
        let _bytes = state_bytes(&state)?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        params.verify().map_err(contract_error)?;
        let has_existing = !state.as_ref().is_empty();
        if params.part > 0 {
            let max_incoming = MAX_TOPIC_PAGE_BYTES * 2;
            let mut current = if has_existing {
                check_size(state.as_ref(), MAX_TOPIC_PAGE_BYTES, "topic page state")?;
                decode_page_state(state.as_ref()).map_err(ContractError::Deser)?
            } else {
                TopicPageStateV1::default()
            };
            let applied = apply_updates(
                &mut current,
                data,
                |current, bytes| {
                    check_size(bytes, max_incoming, "incoming topic page state")?;
                    let incoming = decode_page_state(bytes).map_err(ContractError::Deser)?;
                    current
                        .merge(&params, &incoming)
                        .map_err(contract_error)?;
                    Ok(())
                },
                |current, bytes| {
                    check_size(bytes, max_incoming, "topic page delta")?;
                    let delta = decode_page_delta(bytes).map_err(ContractError::Deser)?;
                    current
                        .apply_delta_incremental(&params, &delta)
                        .map_err(contract_error)?;
                    Ok(())
                },
            )?;
            if !applied {
                if !has_existing {
                    return Ok(UpdateModification::valid(Vec::new().into()));
                }
                current.verify(&params).map_err(contract_error)?;
            }
            let bytes = page_state_bytes(&current)?;
            return Ok(UpdateModification::valid(bytes.into()));
        }

        let max_incoming = MAX_TOPIC_STATE_BYTES * 2;
        let mut current = if has_existing {
            check_size(state.as_ref(), MAX_TOPIC_STATE_BYTES, "topic state")?;
            decode_state(state.as_ref()).map_err(ContractError::Deser)?
        } else {
            TopicStateV1::default()
        };
        let applied = apply_updates(
            &mut current,
            data,
            |current, bytes| {
                check_size(bytes, max_incoming, "incoming topic state")?;
                let incoming = decode_state(bytes).map_err(ContractError::Deser)?;
                current
                    .merge(&params, &incoming)
                    .map_err(contract_error)?;
                Ok(())
            },
            |current, bytes| {
                check_size(bytes, max_incoming, "topic delta")?;
                let delta = decode_delta(bytes).map_err(ContractError::Deser)?;
                current
                    .apply_delta_incremental(&params, &delta)
                    .map_err(contract_error)?;
                Ok(())
            },
        )?;
        if !applied {
            if !has_existing {
                return Ok(UpdateModification::valid(Vec::new().into()));
            }
            current.verify(&params).map_err(contract_error)?;
        }

        let bytes = state_bytes(&current)?;
        Ok(UpdateModification::valid(bytes.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        params.verify().map_err(contract_error)?;
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        if params.part > 0 {
            check_size(state.as_ref(), MAX_TOPIC_PAGE_BYTES, "topic page state")?;
            let page = decode_page_state(state.as_ref()).map_err(ContractError::Deser)?;
            let summary = page.summarize();
            let mut bytes = Vec::new();
            into_writer(&summary, &mut bytes)
                .map_err(|error| ContractError::Deser(error.to_string()))?;
            return Ok(StateSummary::from(bytes));
        }
        check_size(state.as_ref(), MAX_TOPIC_STATE_BYTES, "topic state")?;
        let state = decode_state(state.as_ref()).map_err(ContractError::Deser)?;
        let summary = state.summarize();
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        params.verify().map_err(contract_error)?;
        if params.part > 0 {
            check_size(state.as_ref(), MAX_TOPIC_PAGE_BYTES, "topic page state")?;
            check_size(summary.as_ref(), MAX_TOPIC_PAGE_BYTES, "topic page summary")?;
            if state.as_ref().is_empty() {
                return Ok(StateDelta::from(Vec::new()));
            }
            let page = decode_page_state(state.as_ref()).map_err(ContractError::Deser)?;
            let summary = if summary.as_ref().is_empty() {
                TopicPageSummaryV1::default()
            } else {
                decode_page_summary(summary.as_ref()).map_err(ContractError::Deser)?
            };
            return match page.delta(&summary) {
                Some(delta) => {
                    let bytes = encode(&delta).map_err(contract_error)?;
                    Ok(StateDelta::from(bytes))
                }
                None => Ok(StateDelta::from(Vec::new())),
            };
        }
        check_size(state.as_ref(), MAX_TOPIC_STATE_BYTES, "topic state")?;
        check_size(summary.as_ref(), MAX_TOPIC_STATE_BYTES, "topic summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let state = decode_state(state.as_ref()).map_err(ContractError::Deser)?;
        let summary = if summary.as_ref().is_empty() {
            TopicStateSummaryV1::default()
        } else {
            decode_summary(summary.as_ref()).map_err(ContractError::Deser)?
        };
        let delta = state.delta(&summary);
        match delta {
            Some(delta) => {
                let bytes = encode(&delta).map_err(contract_error)?;
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

/// Revision marker: a bump changes the wasm hash and therefore the contract key.
#[no_mangle]
pub extern "C" fn fora_topic_contract_revision() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::privacy::SealedBytes;
    use fora_core::crypto::ForaSigningKey;
    use fora_topic_core::{
        AuthorizedParticipantV1, AuthorizedTopicPageHeaderV1, AuthorizedTopicPageSealV1,
        AuthorizedTopicPolicyV1, AuthorizedTopicPostV1, ParticipantCertificateV1,
        ParticipantRecordV1, TopicActionKind, TopicAuthorityV1, TopicGenerationV1,
        TopicPageDeltaV1, TopicPageHeaderV1, TopicParamsV1, TopicPolicyV1, TopicPostV1,
        DEFAULT_TOPIC_PAGE_SIZE, PROTOCOL_VERSION,
    };

    fn owner() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[1u8; 32])
    }

    fn member() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[2u8; 32])
    }

    #[test]
    fn part_gt_zero_dispatches_compact_append_only_page_lifecycle() {
        let owner_sk = owner();
        let member_sk = member();
        let params = TopicParamsV1::new(owner_sk.key_set_id(), [9u8; 32], 1);
        let params_bytes = Parameters::from(encode(&params).unwrap());

        let member_record = AuthorizedMember::new(
            Member {
                owner_member_id: owner_sk.member_id(),
                invited_by: owner_sk.member_id(),
                member_vk: member_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let participant = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: member_sk.member_id(),
                member_vk: member_sk.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: member_record,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 500,
            },
            &member_sk,
        );
        let policy = TopicPolicyV1 {
            updated_at: 100,
            ..Default::default()
        };
        let header = TopicPageHeaderV1 {
            topic_id: [9u8; 32],
            part: 1,
            header_hash: [0x11u8; 32],
            previous_hash: [0x22u8; 32],
            topic_author: owner_sk.member_id(),
            auto_moderated: false,
            section_chain: Vec::new(),
            allowed_roles: Vec::new(),
            images_allowed: true,
            max_posts: DEFAULT_TOPIC_PAGE_SIZE as u32,
            creator: owner_sk.member_id(),
            created_at: 1_000,
            initial_post_pow_bits: 0,
        };
        let initial_page = TopicPageStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner_sk.verifying_key()),
            header: Some(AuthorizedTopicPageHeaderV1::new(header, &owner_sk)),
            authority: TopicAuthorityV1 {
                policy: Some(AuthorizedTopicPolicyV1::new(policy, &owner_sk)),
                ..Default::default()
            },
            participants: vec![participant],
            generation: TopicGenerationV1 {
                part: 1,
                closed_at: None,
                next_part: None,
                previous_hash: Some([0x22u8; 32]),
                close_proof: None,
            },
            ..Default::default()
        };
        let initial_state = State::from(encode(&initial_page).unwrap());
        assert_eq!(
            Contract::validate_state(
                params_bytes.clone(),
                initial_state.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );

        let summary_before =
            Contract::summarize_state(params_bytes.clone(), initial_state.clone()).unwrap();

        let reply = AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: member_sk.member_id(),
                parent: None,
                content: SealedBytes::public(b"hello page 1".to_vec()),
                images: Vec::new(),
                created_at: 2_000,
                nonce: [3u8; 16],
                post_pow_nonce: None,
            },
            &member_sk,
        );
        let reply_delta = TopicPageDeltaV1 {
            posts: vec![reply.clone()],
            ..Default::default()
        };
        let updated = Contract::update_state(
            params_bytes.clone(),
            initial_state.clone(),
            vec![UpdateData::Delta(StateDelta::from(
                encode(&reply_delta).unwrap(),
            ))],
        )
        .unwrap();
        let updated_state = State::from(updated.new_state.unwrap().into_bytes());

        // get_state_delta sends only the new reply.
        let diff = Contract::get_state_delta(
            params_bytes.clone(),
            updated_state.clone(),
            summary_before,
        )
        .unwrap();
        let decoded_diff = decode_page_delta(diff.as_ref()).unwrap();
        assert_eq!(decoded_diff.posts.len(), 1);
        assert_eq!(decoded_diff.posts[0].id(), reply.id());

        // Seal the page through update_state.
        let decoded_open = decode_page_state(updated_state.as_ref()).unwrap();
        let seal = AuthorizedTopicPageSealV1::new(
            decoded_open.build_seal(&params, 3_000).unwrap(),
            &owner_sk,
            None,
        );
        let sealed_mod = Contract::update_state(
            params_bytes.clone(),
            updated_state,
            vec![UpdateData::Delta(StateDelta::from(
                encode(&TopicPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                })
                .unwrap(),
            ))],
        )
        .unwrap();
        let sealed_state = State::from(sealed_mod.new_state.unwrap().into_bytes());
        assert_eq!(
            Contract::validate_state(
                params_bytes.clone(),
                sealed_state.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );
        let decoded_sealed = decode_page_state(sealed_state.as_ref()).unwrap();
        assert!(decoded_sealed.is_sealed());
        assert!(decoded_sealed.participants.is_empty());
        assert!(decoded_sealed.board_owner_keys.is_some());
    }

    #[test]
    fn update_state_rejects_backdated_close_pow_and_authority_deltas_matching_validate_state() {
        use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};
        use fora_core::board_state::rate_limit::system_time_from_ms;
        use fora_topic_core::{
            AuthorizedTopicActionV1, AuthorizedTopicHeaderV1, TopicActionV1, TopicDeltaV1,
            TopicHeaderV1, TopicPowUpdateV1,
        };

        let owner_sk = owner();
        let member_sk = member();
        let params = TopicParamsV1::new(owner_sk.key_set_id(), [9u8; 32], 0);
        let params_bytes = Parameters::from(encode(&params).unwrap());

        let member_record = AuthorizedMember::new(
            Member {
                owner_member_id: owner_sk.member_id(),
                invited_by: owner_sk.member_id(),
                member_vk: member_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let participant = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: member_sk.member_id(),
                member_vk: member_sk.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: member_record,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 100,
            },
            &member_sk,
        );
        let policy = TopicPolicyV1 {
            updated_at: 100,
            ..Default::default()
        };
        let header = TopicHeaderV1 {
            topic_id: [9u8; 32],
            author: owner_sk.member_id(),
            author_key: owner_sk.verifying_key(),
            section: None,
            section_chain: Vec::new(),
            title: SealedBytes::public(b"Title".to_vec()),
            body: SealedBytes::public(b"Body".to_vec()),
            images: Vec::new(),
            auto_moderated: true,
            initial_post_pow_bits: 0,
            post_pow_nonce: None,
            created_at: 200,
            nonce: [1u8; 16],
        };
        let target = header.id();
        let reply = AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: member_sk.member_id(),
                parent: None,
                content: SealedBytes::public(b"member reply".to_vec()),
                images: Vec::new(),
                created_at: 500,
                nonce: [2u8; 16],
                post_pow_nonce: None,
            },
            &member_sk,
        );
        let mut initial = TopicStateV1 {
            version: PROTOCOL_VERSION,
            board_owner_keys: Some(owner_sk.verifying_key()),
            header: Some(AuthorizedTopicHeaderV1::new(header, &owner_sk)),
            authority: TopicAuthorityV1 {
                policy: Some(AuthorizedTopicPolicyV1::new(policy, &owner_sk)),
                ..Default::default()
            },
            participants: vec![participant],
            ..Default::default()
        };
        initial.posts.insert(reply.id(), reply);
        initial.normalize();
        let initial_state = State::from(encode(&initial).unwrap());
        assert_eq!(
            Contract::validate_state(
                params_bytes.clone(),
                initial_state.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );

        // 1) Backdated Close (t=400 <= reply t=500) must be rejected by update_state.
        let backdated_close = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Close,
                target,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 400,
                signer: owner_sk.member_id(),
                replaces_images: false,
            },
            &owner_sk,
            None,
        );
        assert!(Contract::update_state(
            params_bytes.clone(),
            initial_state.clone(),
            vec![UpdateData::Delta(StateDelta::from(
                encode(&TopicDeltaV1 {
                    actions: vec![backdated_close],
                    ..Default::default()
                })
                .unwrap(),
            ))],
        )
        .is_err());

        // 2) Backdated SetPostPow(8) (t=400 <= reply t=500) must be rejected by update_state.
        let backdated_pow = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::SetPostPow,
                target,
                payload: SealedBytes::public(encode(&TopicPowUpdateV1 { pow_bits: 8 }).unwrap()),
                generation: 1,
                created_at: 400,
                signer: owner_sk.member_id(),
                replaces_images: false,
            },
            &owner_sk,
            None,
        );
        assert!(Contract::update_state(
            params_bytes.clone(),
            initial_state.clone(),
            vec![UpdateData::Delta(StateDelta::from(
                encode(&TopicDeltaV1 {
                    actions: vec![backdated_pow],
                    ..Default::default()
                })
                .unwrap(),
            ))],
        )
        .is_err());

        // 3) Backdated authority ban (t=400 <= reply t=500) must be rejected by update_state.
        let mut banned_auth = initial.authority.clone();
        banned_auth.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_sk.member_id(),
                banned_at: system_time_from_ms(400),
                banned_user: member_sk.member_id(),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_sk.member_id(),
            &owner_sk,
        ));
        assert!(Contract::update_state(
            params_bytes,
            initial_state,
            vec![UpdateData::Delta(StateDelta::from(
                encode(&TopicDeltaV1 {
                    authority: Some(banned_auth),
                    ..Default::default()
                })
                .unwrap(),
            ))],
        )
        .is_err());
    }

    #[test]
    fn invalid_params_rejected_even_on_empty_state_and_data() {
        // #69 Low: params.verify() must run unconditionally even on empty state/data.
        let bad_version = TopicParamsV1 {
            protocol_version: PROTOCOL_VERSION + 1,
            board_owner: owner().key_set_id(),
            topic_id: [1u8; 32],
            part: 0,
        };
        let bad_part = TopicParamsV1 {
            protocol_version: PROTOCOL_VERSION,
            board_owner: owner().key_set_id(),
            topic_id: [1u8; 32],
            part: fora_topic_core::MAX_PARTS + 1,
        };

        for bad in [bad_version, bad_part] {
            let p = Parameters::from(encode(&bad).unwrap());
            assert!(
                Contract::validate_state(
                    p.clone(),
                    State::from(Vec::new()),
                    RelatedContracts::default()
                )
                .is_err(),
                "validate_state must reject invalid params on empty state"
            );
            assert!(
                Contract::update_state(p.clone(), State::from(Vec::new()), Vec::new()).is_err(),
                "update_state must reject invalid params on empty state and data"
            );
            assert!(
                Contract::summarize_state(p.clone(), State::from(Vec::new())).is_err(),
                "summarize_state must reject invalid params on empty state"
            );
            assert!(
                Contract::get_state_delta(
                    p,
                    State::from(Vec::new()),
                    StateSummary::from(Vec::new())
                )
                .is_err(),
                "get_state_delta must reject invalid params on empty state"
            );
        }
    }
}
