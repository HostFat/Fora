//! Freenet contract entry point for `plaza-dm`.
//!
//! This is the skeleton contract: it validates state, applies deltas, exposes
//! a version summary and serves full deltas. Encryption and the client UI are
//! outside this crate.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::*;
use plaza_dm_core::{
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
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), "state")?;
        let params = decode_params(parameters.as_ref()).map_err(ContractError::Deser)?;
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
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

/// Revision marker: a bump changes the wasm hash and therefore the contract key.
#[no_mangle]
pub extern "C" fn plaza_dm_contract_revision() -> u32 {
    2
}
