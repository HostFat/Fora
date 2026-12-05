use ciborium::{de::from_reader, ser::into_writer};
use freenet_stdlib::prelude::*;

use freenet_scaffold::ComposableState;
use freenet_stdlib::prelude::ContractError;
use fora_core::board_state::{
    ChatBoardParametersV1, ChatBoardStateV1Delta, ChatBoardStateV1Summary,
};
use fora_core::ChatBoardStateV1;

// NOTE: Crypto helper modules intentionally not compiled by default.
// They are retained under examples/docs to avoid accidental inclusion.

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;
/// Root board governance state cap (1 MiB). Members, profiles, mail addresses,
/// secrets, moderation feeds, and topics live in dedicated sharded contracts.
const MAX_STATE_BYTES: usize = 1 * 1024 * 1024;

fn check_size(bytes: &[u8], max: usize, label: &str) -> Result<(), ContractError> {
    if bytes.len() > max {
        return Err(ContractError::Deser(format!(
            "{label} payload too large ({} bytes > {max} byte limit)",
            bytes.len()
        )));
    }
    Ok(())
}

#[allow(dead_code)]
struct Contract;

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, freenet_stdlib::prelude::ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters = from_reader::<ChatBoardParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        let bytes = state.as_ref();
        // allow empty board_state
        if bytes.is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(bytes, MAX_STATE_BYTES, "state")?;
        let chat_state = from_reader::<ChatBoardStateV1, &[u8]>(bytes)
            .map_err(|e| ContractError::Deser(e.to_string()))?;

        chat_state
            .verify_slim_root()
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("Slim root invariant failed: {}", e),
            })?;
        chat_state
            .verify_with_section(&parameters, None)
            .map(|_| ValidateResult::Valid)
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("State verification failed: {}", e),
            })?;

        // A state that `apply_delta`'s cleanup would change is not a fixpoint.
        // Accepting it would make every peer publish a slightly different
        // state, so anti-entropy would heal forever instead of converging.
        let mut normalized = chat_state.clone();
        normalized
            .normalize(&parameters)
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("State cleanup failed: {}", e),
            })?;
        if normalized != chat_state {
            return Err(ContractError::InvalidUpdateWithInfo {
                reason: "State is not normalized: applying cleanup would change it".to_string(),
            });
        }

        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, freenet_stdlib::prelude::ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters = from_reader::<ChatBoardParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        let mut initialized = !state.as_ref().is_empty();
        let mut chat_state = if initialized {
            check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
            from_reader::<ChatBoardStateV1, &[u8]>(state.as_ref())
                .map_err(|e| ContractError::Deser(e.to_string()))?
        } else {
            ChatBoardStateV1::default()
        };

        let mut full_verify = false;
        for update in data {
            match update {
                UpdateData::State(new_state) => {
                    if new_state.as_ref().is_empty() {
                        continue;
                    }
                    check_size(new_state.as_ref(), MAX_STATE_BYTES, "incoming state")?;
                    let new_state = from_reader::<ChatBoardStateV1, &[u8]>(new_state.as_ref())
                        .map_err(|e| ContractError::Deser(e.to_string()))?;
                    if !initialized {
                        chat_state = new_state;
                        chat_state.normalize(&parameters).map_err(|e| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("Initial state cleanup failed: {}", e),
                            }
                        })?;
                        initialized = true;
                    } else {
                        chat_state
                            .merge(&chat_state.clone(), &parameters, &new_state)
                            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                                reason: e.to_string(),
                            })?;
                    }
                    full_verify = true;
                }
                UpdateData::Delta(d) => {
                    if d.as_ref().is_empty() {
                        continue;
                    }
                    check_size(d.as_ref(), MAX_STATE_BYTES, "delta")?;
                    let delta = from_reader::<ChatBoardStateV1Delta, &[u8]>(d.as_ref())
                        .map_err(|e| ContractError::Deser(e.to_string()))?;
                    let delta_verify = initialized
                        && matches!(
                            chat_state.mode,
                            fora_core::board_state::BoardModeV1::SectionedTopicIndex
                        )
                        && delta.version.is_none()
                        && delta.configuration.is_none()
                        && delta.ownership.is_none();
                    chat_state
                        .apply_delta(&chat_state.clone(), &parameters, &Some(delta.clone()))
                        .map_err(|e| ContractError::InvalidUpdateWithInfo {
                            reason: e.to_string(),
                        })?;
                    initialized = true;
                    if delta_verify {
                        chat_state
                            .verify_delta(&delta, &parameters)
                            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                                reason: format!("Delta does not verify: {e}"),
                            })?;
                        chat_state
                            .verify_sectioned_layout(&parameters, None)
                            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                                reason: format!("Delta violates sectioned layout: {e}"),
                            })?;
                    } else {
                        full_verify = true;
                    }
                }
                UpdateData::StateAndDelta { state, delta } => {
                    if !state.as_ref().is_empty() {
                        check_size(state.as_ref(), MAX_STATE_BYTES, "incoming state")?;
                        let new_state = from_reader::<ChatBoardStateV1, &[u8]>(state.as_ref())
                            .map_err(|e| ContractError::Deser(e.to_string()))?;
                        if !initialized {
                            chat_state = new_state;
                            chat_state.normalize(&parameters).map_err(|e| {
                                ContractError::InvalidUpdateWithInfo {
                                    reason: format!("Initial state cleanup failed: {}", e),
                                }
                            })?;
                            initialized = true;
                        } else {
                            chat_state
                                .merge(&chat_state.clone(), &parameters, &new_state)
                                .map_err(|e| ContractError::InvalidUpdateWithInfo {
                                    reason: e.to_string(),
                                })?;
                        }
                        full_verify = true;
                    }
                    if !delta.as_ref().is_empty() {
                        check_size(delta.as_ref(), MAX_STATE_BYTES, "delta")?;
                        let delta = from_reader::<ChatBoardStateV1Delta, &[u8]>(delta.as_ref())
                            .map_err(|e| ContractError::Deser(e.to_string()))?;
                        chat_state
                            .apply_delta(&chat_state.clone(), &parameters, &Some(delta))
                            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                                reason: e.to_string(),
                            })?;
                        initialized = true;
                        full_verify = true;
                    }
                }
                _ => {}
            }
        }

        if !initialized {
            return Ok(UpdateModification::valid(Vec::new().into()));
        }

        // State merges and deltas that touch authority, members or messages
        // can invalidate cross-part invariants; only a topic-index delta on an
        // index board can skip the full verification. The topic part already
        // validated every record it applied.
        chat_state
            .verify_slim_root()
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("Slim root invariant failed: {}", e),
            })?;
        if full_verify {
            chat_state
                .verify_with_section(&parameters, None)
                .map_err(|e| ContractError::InvalidUpdateWithInfo {
                    reason: format!("Merged state does not verify: {}", e),
                })?;
        }

        let mut updated_state = vec![];
        into_writer(&chat_state, &mut updated_state)
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&updated_state, MAX_STATE_BYTES, "updated state")?;

        Ok(UpdateModification::valid(updated_state.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, freenet_stdlib::prelude::ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters = from_reader::<ChatBoardParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        let state = state.as_ref();
        if state.is_empty() {
            return Ok(StateSummary::from(vec![]));
        }
        check_size(state, MAX_STATE_BYTES, "state")?;
        let state = from_reader::<ChatBoardStateV1, &[u8]>(state)
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        let summary = state.summarize(&state, &parameters);
        let mut summary_bytes = vec![];
        into_writer(&summary, &mut summary_bytes)
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        Ok(StateSummary::from(summary_bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, freenet_stdlib::prelude::ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters = from_reader::<ChatBoardParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(vec![]));
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
        check_size(summary.as_ref(), MAX_STATE_BYTES, "summary")?;
        let chat_state = from_reader::<ChatBoardStateV1, &[u8]>(state.as_ref())
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        let summary = if summary.as_ref().is_empty() {
            let empty = ChatBoardStateV1::default();
            empty.summarize(&empty, &parameters)
        } else {
            from_reader::<ChatBoardStateV1Summary, &[u8]>(summary.as_ref())
                .map_err(|e| ContractError::Deser(e.to_string()))?
        };
        let delta = chat_state.delta(&chat_state, &parameters, &summary);
        match delta {
            Some(d) => {
                let mut delta_bytes = vec![];
                into_writer(&d, &mut delta_bytes)
                    .map_err(|e| ContractError::Deser(e.to_string()))?;
                Ok(StateDelta::from(delta_bytes))
            }
            None => Ok(StateDelta::from(vec![])),
        }
    }
}

#[cfg(test)]
mod tests;

/// Exported revision marker: a bump changes the wasm hash and therefore the
/// board contract key, which is what exercises the rekey path.
#[no_mangle]
pub extern "C" fn fora_contract_revision() -> u32 {
    fora_core::CONTRACT_REVISION
}
