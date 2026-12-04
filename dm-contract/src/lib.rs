//! Freenet contract entry point for `plaza-dm`.
//!
//! Validates conversation state, applies incremental deltas, exposes compact
//! summaries with retention horizons, and serves incremental deltas.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::*;
use fora_dm_core::{
    decode_delta, decode_params, decode_state, decode_summary, encode, DmStateSummaryV1, DmStateV1,
    MAX_STATE_BYTES,
};

#[allow(dead_code)]
struct Contract;

fn contract_error(error: String) -> ContractError {
    ContractError::InvalidUpdateWithInfo { reason: error }
}

fn state_bytes(state: &DmStateV1) -> Result<Vec<u8>, ContractError> {
    let bytes = encode(state).map_err(contract_error)?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(contract_error(format!(
            "state exceeds {} bytes",
            MAX_STATE_BYTES
        )));
    }
    Ok(bytes)
}

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;

fn check_size(bytes: &[u8], label: &str) -> Result<(), ContractError> {
    if bytes.len() > MAX_STATE_BYTES {
        return Err(contract_error(format!(
            "{label} exceeds {} bytes",
            MAX_STATE_BYTES
        )));
    }
    Ok(())
}

fn check_params_size(bytes: &[u8]) -> Result<(), ContractError> {
    if bytes.len() > MAX_PARAMETERS_BYTES {
        return Err(contract_error(format!(
            "parameters exceed {} bytes",
            MAX_PARAMETERS_BYTES
        )));
    }
    Ok(())
}

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_params_size(parameters.as_ref())?;
        let params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), "state")?;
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
        check_params_size(parameters.as_ref())?;
        let params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        let mut initialized = !state.as_ref().is_empty();
        let mut current = if initialized {
            check_size(state.as_ref(), "state")?;
            decode_state(state.as_ref()).map_err(ContractError::Deser)?
        } else {
            DmStateV1::default()
        };

        for update in data {
            match update {
                UpdateData::State(new_state) => {
                    if new_state.as_ref().is_empty() {
                        continue;
                    }
                    check_size(new_state.as_ref(), "incoming state")?;
                    let incoming =
                        decode_state(new_state.as_ref()).map_err(ContractError::Deser)?;
                    if !initialized {
                        current = incoming;
                        initialized = true;
                    } else {
                        current.merge(&params, &incoming).map_err(contract_error)?;
                    }
                }
                UpdateData::Delta(delta) => {
                    if delta.as_ref().is_empty() {
                        continue;
                    }
                    check_size(delta.as_ref(), "delta")?;
                    let delta = decode_delta(delta.as_ref()).map_err(ContractError::Deser)?;
                    current
                        .apply_delta(&params, &delta)
                        .map_err(contract_error)?;
                    initialized = true;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        check_size(state_bytes.as_ref(), "incoming state")?;
                        let incoming =
                            decode_state(state_bytes.as_ref()).map_err(ContractError::Deser)?;
                        if !initialized {
                            current = incoming;
                            initialized = true;
                        } else {
                            current.merge(&params, &incoming).map_err(contract_error)?;
                        }
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), "delta")?;
                        let delta =
                            decode_delta(delta_bytes.as_ref()).map_err(ContractError::Deser)?;
                        current
                            .apply_delta(&params, &delta)
                            .map_err(contract_error)?;
                        initialized = true;
                    }
                }
                UpdateData::RelatedState { .. } => {}
                _ => {}
            }
        }

        if !initialized {
            return Ok(UpdateModification::valid(Vec::new().into()));
        }

        current.verify(&params).map_err(contract_error)?;
        let bytes = state_bytes(&current)?;
        Ok(UpdateModification::valid(bytes.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_params_size(parameters.as_ref())?;
        let _params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        check_size(state.as_ref(), "state")?;
        let state = decode_state(state.as_ref()).map_err(ContractError::Deser)?;
        let summary = state.summarize();
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&bytes, "summary")?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_params_size(parameters.as_ref())?;
        let _params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), "state")?;
        let state = decode_state(state.as_ref()).map_err(ContractError::Deser)?;
        let summary = if summary.as_ref().is_empty() {
            DmStateSummaryV1::default()
        } else {
            check_size(summary.as_ref(), "summary")?;
            decode_summary(summary.as_ref()).map_err(ContractError::Deser)?
        };
        let delta = state.delta(&summary);
        match delta {
            Some(delta) => {
                let mut bytes = Vec::new();
                into_writer(&delta, &mut bytes)
                    .map_err(|error| ContractError::Deser(error.to_string()))?;
                check_size(&bytes, "delta")?;
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

/// Revision marker: a bump changes the wasm hash and therefore the contract key.
#[no_mangle]
pub extern "C" fn fora_dm_contract_revision() -> u32 {
    5
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_dm_core::{
        device_id, identity_id, kem_secret_from_seed, signing_key_set_from_seed,
        AuthorizedDmMessage, DmMessage, DmParamsV1, DmStateDeltaV1, CONTENT_TYPE_TEXT,
        PROTOCOL_VERSION,
    };

    #[test]
    fn contract_enforces_sizes_fixpoint_and_incremental_delta() {
        let creator_id_sk = signing_key_set_from_seed(&[1u8; 32]);
        let creator_dev_sk = signing_key_set_from_seed(&[2u8; 32]);
        let creator_kem = kem_secret_from_seed(&[3u8; 32]);
        let params = DmParamsV1::root([9u8; 32]);
        let params_bytes = encode(&params).unwrap();

        // Oversized raw parameters / state / delta / summary rejected.
        assert!(Contract::validate_state(
            Parameters::from(vec![0u8; MAX_PARAMETERS_BYTES + 1]),
            State::from(Vec::new()),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(Contract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(vec![0u8; MAX_STATE_BYTES + 1]),
            RelatedContracts::default(),
        )
        .is_err());

        let mut state_a = DmStateV1::new(
            [7u8; 32],
            &creator_id_sk,
            &creator_dev_sk,
            creator_kem.public_key().clone(),
            1_000,
        );
        let msg1 = AuthorizedDmMessage::new(
            DmMessage {
                id: [0u8; 32],
                author: identity_id(&creator_id_sk),
                device: device_id(&creator_dev_sk),
                key_version: 0,
                created_at: 1_100,
                content_type: CONTENT_TYPE_TEXT,
                ciphertext: b"first".to_vec(),
                nonce: [1u8; 24],
                reply_to: None,
                declared_len: 5,
            },
            &creator_dev_sk,
        );
        state_a
            .apply_delta(
                &params,
                &DmStateDeltaV1 {
                    messages: Some(vec![msg1.clone()]),
                    ..Default::default()
                },
            )
            .expect("msg1");

        let state_a_bytes = encode(&state_a).unwrap();
        assert_eq!(
            Contract::validate_state(
                Parameters::from(params_bytes.clone()),
                State::from(state_a_bytes.clone()),
                RelatedContracts::default(),
            )
            .expect("valid state"),
            ValidateResult::Valid
        );

        let summary_a = Contract::summarize_state(
            Parameters::from(params_bytes.clone()),
            State::from(state_a_bytes.clone()),
        )
        .expect("summary_a");

        // Add msg2 to state_b; delta against summary_a must carry ONLY msg2.
        let mut state_b = state_a.clone();
        let msg2 = AuthorizedDmMessage::new(
            DmMessage {
                id: [0u8; 32],
                author: identity_id(&creator_id_sk),
                device: device_id(&creator_dev_sk),
                key_version: 0,
                created_at: 1_200,
                content_type: CONTENT_TYPE_TEXT,
                ciphertext: b"second".to_vec(),
                nonce: [2u8; 24],
                reply_to: Some(msg1.message.id),
                declared_len: 6,
            },
            &creator_dev_sk,
        );
        state_b
            .apply_delta(
                &params,
                &DmStateDeltaV1 {
                    messages: Some(vec![msg2.clone()]),
                    ..Default::default()
                },
            )
            .expect("msg2");

        let state_b_bytes = encode(&state_b).unwrap();
        let delta_bytes = Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(state_b_bytes.clone()),
            summary_a,
        )
        .expect("delta");
        assert!(!delta_bytes.as_ref().is_empty());
        let decoded_delta = decode_delta(delta_bytes.as_ref()).expect("decode delta");
        assert!(decoded_delta.meta.is_none());
        assert!(decoded_delta.members.is_none());
        let sent_msgs = decoded_delta.messages.expect("only missing message");
        assert_eq!(sent_msgs.len(), 1);
        assert_eq!(sent_msgs[0].message.id, msg2.message.id);

        // Applying incremental delta to state_a converges to state_b.
        let updated = Contract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(state_a_bytes),
            vec![UpdateData::Delta(delta_bytes)],
        )
        .expect("apply delta");
        let converged = updated.new_state.expect("converged");
        let summary_converged = Contract::summarize_state(
            Parameters::from(params_bytes.clone()),
            converged,
        )
        .expect("summary_converged");
        let empty = Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(state_b_bytes.clone()),
            summary_converged,
        )
        .expect("synced delta");
        assert!(empty.as_ref().is_empty());

        // Oversized summary rejected.
        assert!(Contract::get_state_delta(
            Parameters::from(params_bytes),
            State::from(state_b_bytes),
            StateSummary::from(vec![0u8; MAX_STATE_BYTES + 1]),
        )
        .is_err());
    }

    #[test]
    fn continuation_part_validates_and_rejects_mismatched_secret_or_keys() {
        let creator_id_sk = signing_key_set_from_seed(&[11u8; 32]);
        let creator_dev_sk = signing_key_set_from_seed(&[12u8; 32]);
        let creator_kem = kem_secret_from_seed(&[13u8; 32]);
        let conv_id = [42u8; 32];
        let root_state = DmStateV1::new(
            conv_id,
            &creator_id_sk,
            &creator_dev_sk,
            creator_kem.public_key().clone(),
            1_000,
        );

        let part1_params = DmParamsV1::for_part(conv_id, 1);
        let part1_params_bytes = encode(&part1_params).unwrap();
        let mut part1_state = root_state.new_continuation_part();
        let msg = AuthorizedDmMessage::new(
            DmMessage {
                id: [0u8; 32],
                author: identity_id(&creator_id_sk),
                device: device_id(&creator_dev_sk),
                key_version: 0,
                created_at: 2_000,
                content_type: CONTENT_TYPE_TEXT,
                ciphertext: b"part-1-msg".to_vec(),
                nonce: [7u8; 24],
                reply_to: None,
                declared_len: 10,
            },
            &creator_dev_sk,
        );
        part1_state
            .apply_delta(
                &part1_params,
                &DmStateDeltaV1 {
                    messages: Some(vec![msg]),
                    ..Default::default()
                },
            )
            .expect("apply part 1 message");
        let part1_bytes = encode(&part1_state).unwrap();
        assert_eq!(
            Contract::validate_state(
                Parameters::from(part1_params_bytes),
                State::from(part1_bytes.clone()),
                RelatedContracts::default(),
            )
            .expect("valid part 1"),
            ValidateResult::Valid
        );

        // Wrong contract_secret for part > 0 is rejected.
        let wrong_params = DmParamsV1 {
            protocol_version: PROTOCOL_VERSION,
            contract_secret: [99u8; 32],
            part: 1,
        };
        assert!(Contract::validate_state(
            Parameters::from(encode(&wrong_params).unwrap()),
            State::from(part1_bytes),
            RelatedContracts::default(),
        )
        .is_err());
    }
}
