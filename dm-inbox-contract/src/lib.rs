//! Personal per-member DM inbox contract.
//!
//! Each member's public verifying key defines an independent inbox contract
//! completely outside the board state. Senders deposit ECIES-encrypted DM
//! invite envelopes; only the recipient can decrypt them and dismiss entries.

use ciborium::{de::from_reader, ser::into_writer};
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use plaza_core::dm_inbox::{
    DmInboxDeltaV1, DmInboxParametersV1, DmInboxStateV1, DmInboxSummaryV1,
    MAX_DM_INBOX_STATE_BYTES,
};

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;

fn check_size(bytes: &[u8], limit: usize, label: &str) -> Result<(), ContractError> {
    if bytes.len() > limit {
        return Err(ContractError::InvalidUpdateWithInfo {
            reason: format!("{label} exceeds {limit} bytes"),
        });
    }
    Ok(())
}

#[allow(dead_code)]
struct DmInboxContract;

#[contract]
impl ContractInterface for DmInboxContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
        let inbox = from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        inbox
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("dm inbox state does not verify: {error}"),
            })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let mut inbox = if state.as_ref().is_empty() {
            DmInboxStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
            from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_DM_INBOX_STATE_BYTES, "incoming state")?;
                    let next = from_reader::<DmInboxStateV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    inbox
                        .apply_delta(
                            &params,
                            &DmInboxDeltaV1 {
                                entries: next.entries,
                                dismissed: next.dismissed,
                            },
                        )
                        .map_err(|error| ContractError::InvalidUpdateWithInfo {
                            reason: format!("dm inbox state does not verify: {error}"),
                        })?;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_DM_INBOX_STATE_BYTES, "delta")?;
                    let delta = from_reader::<DmInboxDeltaV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    inbox.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("dm inbox delta does not verify: {error}"),
                        }
                    })?;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        check_size(
                            state_bytes.as_ref(),
                            MAX_DM_INBOX_STATE_BYTES,
                            "incoming state",
                        )?;
                        let next = from_reader::<DmInboxStateV1, &[u8]>(state_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        inbox
                            .apply_delta(
                                &params,
                                &DmInboxDeltaV1 {
                                    entries: next.entries,
                                    dismissed: next.dismissed,
                                },
                            )
                            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                                reason: format!("dm inbox state does not verify: {error}"),
                            })?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_DM_INBOX_STATE_BYTES, "delta")?;
                        let delta = from_reader::<DmInboxDeltaV1, &[u8]>(delta_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        inbox.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("dm inbox delta does not verify: {error}"),
                            }
                        })?;
                    }
                }
                _ => {}
            }
        }
        let mut updated = Vec::new();
        into_writer(&inbox, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_DM_INBOX_STATE_BYTES, "updated state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let inbox = if state.as_ref().is_empty() {
            DmInboxStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
            from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        let summary = inbox.summarize();
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
        let inbox = from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        let old_summary = if summary.as_ref().is_empty() {
            DmInboxSummaryV1::default()
        } else {
            check_size(summary.as_ref(), MAX_DM_INBOX_STATE_BYTES, "summary")?;
            from_reader::<DmInboxSummaryV1, &[u8]>(summary.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        match inbox.delta(&old_summary) {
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

#[no_mangle]
pub extern "C" fn dm_inbox_contract_revision() -> u32 {
    1
}
