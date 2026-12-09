//! Isolated Freenet Community Fork contract for Fora.
//!
//! One contract instance per forked public forum, keyed by
//! `ForkParametersV1 { fork_owner }`. Enforces write-once provenance genesis,
//! self-signed 1-click inherited member claims, copy-on-write topic
//! continuations, and author-only pre-fork post overlays.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_fork_core::{
    ForkDeltaV1, ForkParametersV1, ForkStateV1, ForkSummaryV1, MAX_FORK_STATE_BYTES,
};

const MAX_PARAMETERS_BYTES: usize = 4 * 1024;

fn check_size(bytes: &[u8], limit: usize, label: &str) -> Result<(), ContractError> {
    if bytes.len() > limit {
        return Err(ContractError::InvalidUpdateWithInfo {
            reason: format!("{label} exceeds {limit} bytes"),
        });
    }
    Ok(())
}

fn decode_cbor_exact<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, ContractError> {
    let mut cursor = bytes;
    let value: T = ciborium::de::from_reader(&mut cursor)
        .map_err(|error| ContractError::Deser(error.to_string()))?;
    if !cursor.is_empty() {
        return Err(ContractError::Deser(format!(
            "trailing {} bytes after CBOR value",
            cursor.len()
        )));
    }
    Ok(value)
}

#[allow(dead_code)]
struct ForkContract;

#[contract]
impl ContractInterface for ForkContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: ForkParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_FORK_STATE_BYTES, "state")?;
        let fork_state: ForkStateV1 = decode_cbor_exact(state.as_ref())?;
        fork_state
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("fork state does not verify: {error}"),
            })?;
        let mut encoded = Vec::new();
        into_writer(&fork_state, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_FORK_STATE_BYTES, "state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: ForkParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let is_initial = state.as_ref().is_empty();
        let mut fork_state = if is_initial {
            ForkStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_FORK_STATE_BYTES, "state")?;
            decode_cbor_exact::<ForkStateV1>(state.as_ref())?
        };

        let apply_state =
            |fs: &mut ForkStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_FORK_STATE_BYTES, "incoming state")?;
                let next: ForkStateV1 = decode_cbor_exact(bytes)?;
                if next.is_empty() {
                    return Ok(false);
                }
                fs.merge_state(&params, &next).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("fork state does not verify: {error}"),
                    }
                })
            };

        let apply_delta =
            |fs: &mut ForkStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_FORK_STATE_BYTES, "delta")?;
                let delta: ForkDeltaV1 = decode_cbor_exact(bytes)?;
                if delta.is_empty() {
                    return Ok(false);
                }
                fs.apply_delta(&params, &delta).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("fork delta does not verify: {error}"),
                    }
                })
            };

        let mut applied = false;
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    applied |= apply_state(&mut fork_state, bytes.as_ref())?;
                }
                UpdateData::Delta(bytes) => {
                    applied |= apply_delta(&mut fork_state, bytes.as_ref())?;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    applied |= apply_state(&mut fork_state, state_bytes.as_ref())?;
                    applied |= apply_delta(&mut fork_state, delta_bytes.as_ref())?;
                }
                _ => {}
            }
        }

        if !applied && !is_initial {
            return Ok(UpdateModification::valid(state));
        }

        let mut encoded = Vec::new();
        into_writer(&fork_state, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_FORK_STATE_BYTES, "state")?;
        Ok(UpdateModification::valid(State::from(encoded)))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: ForkParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            let mut empty = Vec::new();
            into_writer(&ForkSummaryV1::default(), &mut empty)
                .map_err(|error| ContractError::Deser(error.to_string()))?;
            return Ok(StateSummary::from(empty));
        }
        check_size(state.as_ref(), MAX_FORK_STATE_BYTES, "state")?;
        let fork_state: ForkStateV1 = decode_cbor_exact(state.as_ref())?;
        let summary = fork_state.summarize();
        let mut encoded = Vec::new();
        into_writer(&summary, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_FORK_STATE_BYTES, "summary")?;
        Ok(StateSummary::from(encoded))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: ForkParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_FORK_STATE_BYTES, "state")?;
        let fork_state: ForkStateV1 = decode_cbor_exact(state.as_ref())?;
        let peer_summary: ForkSummaryV1 = if summary.as_ref().is_empty() {
            ForkSummaryV1::default()
        } else {
            check_size(summary.as_ref(), MAX_FORK_STATE_BYTES, "summary")?;
            decode_cbor_exact(summary.as_ref())?
        };
        let Some(delta) = fork_state.delta_against(&peer_summary) else {
            return Ok(StateDelta::from(Vec::new()));
        };
        let mut encoded = Vec::new();
        into_writer(&delta, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_FORK_STATE_BYTES, "delta")?;
        Ok(StateDelta::from(encoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_fork_core::{
        fork_key_set_id, AuthorizedForkGenesisV1, ForkGenesisV1, ForkMemberClaimV1,
        InheritedMemberV1, SigningKeySet, HYBRID_DEFAULT,
    };

    fn to_cbor<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        into_writer(v, &mut buf).unwrap();
        buf
    }

    #[test]
    fn contract_roundtrip_validate_update_summarize_delta() {
        let owner_sk = SigningKeySet::from_seed(&[7u8; 32], HYBRID_DEFAULT).unwrap();
        let origin_sk = SigningKeySet::from_seed(&[8u8; 32], HYBRID_DEFAULT).unwrap();
        let member_sk = SigningKeySet::from_seed(&[9u8; 32], HYBRID_DEFAULT).unwrap();

        let fork_owner = fork_key_set_id(&owner_sk.verifying_keys());
        let origin_id = fork_key_set_id(&origin_sk.verifying_keys());
        let member_id = fork_key_set_id(&member_sk.verifying_keys());

        let params = ForkParametersV1::new(fork_owner);
        let params_raw = Parameters::from(to_cbor(&params));

        let genesis = ForkGenesisV1 {
            origin_board_id: origin_id,
            origin_board_name: "Origin Forum".to_string(),
            origin_owner_id: origin_id,
            origin_owner_name: "Founder".to_string(),
            fork_timestamp_ms: 1_750_000_000_000,
            inherited_members: vec![InheritedMemberV1 {
                member_id,
                nickname: "Member1".to_string(),
                was_owner: false,
                topic_count: 2,
                reply_count: 5,
            }],
            inherited_sections: vec![],
            archived_topics: vec![],
            claim_invite_code: None,
        };
        let auth_gen = AuthorizedForkGenesisV1::sign(
            &params,
            genesis,
            owner_sk.verifying_keys(),
            &owner_sk,
        )
        .unwrap();
        let initial_state = ForkStateV1 {
            genesis: Some(auth_gen),
            ..Default::default()
        };
        let state_bytes = State::from(to_cbor(&initial_state));

        let v = ForkContract::validate_state(
            params_raw.clone(),
            state_bytes.clone(),
            RelatedContracts::default(),
        )
        .expect("validate initial state");
        assert_eq!(v, ValidateResult::Valid);

        let claim = ForkMemberClaimV1::sign(
            &params,
            origin_id,
            member_sk.verifying_keys(),
            &member_sk,
            1_750_000_005_000,
            "Member1".to_string(),
        )
        .unwrap();
        let delta = ForkDeltaV1 {
            claims: vec![claim],
            ..Default::default()
        };

        let updated = ForkContract::update_state(
            params_raw.clone(),
            state_bytes.clone(),
            vec![UpdateData::Delta(StateDelta::from(to_cbor(&delta)))],
        )
        .expect("update with claim");
        let new_state = updated.new_state.expect("new state");

        let summary_old = ForkContract::summarize_state(params_raw.clone(), state_bytes).unwrap();
        let diff =
            ForkContract::get_state_delta(params_raw, new_state, summary_old).expect("get delta");
        assert!(!diff.as_ref().is_empty());
    }
}
