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
        inbox
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("dm inbox state does not verify: {error}"),
            })?;
        let mut updated = Vec::new();
        into_writer(&inbox, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_DM_INBOX_STATE_BYTES, "updated state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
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
        check_size(&bytes, MAX_DM_INBOX_STATE_BYTES, "summary")?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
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
                check_size(&bytes, MAX_DM_INBOX_STATE_BYTES, "delta")?;
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

#[no_mangle]
pub extern "C" fn dm_inbox_contract_revision() -> u32 {
    2
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use plaza_core::dm_inbox::DmInboxEntryV1;

    fn encode<T: serde::Serialize>(val: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        into_writer(val, &mut bytes).expect("cbor");
        bytes
    }

    #[test]
    fn contract_enforces_size_limits_and_fixpoint() {
        let recipient_sk = SigningKey::from_bytes(&[1u8; 32]);
        let sender_a = SigningKey::from_bytes(&[2u8; 32]);
        let sender_b = SigningKey::from_bytes(&[3u8; 32]);
        let params = DmInboxParametersV1::new(recipient_sk.verifying_key());
        let params_bytes = encode(&params);

        // Oversized raw parameters / state / summary / delta rejected before CBOR decode.
        assert!(DmInboxContract::validate_state(
            Parameters::from(vec![0u8; MAX_PARAMETERS_BYTES + 1]),
            State::from(Vec::new()),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(DmInboxContract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(vec![0u8; MAX_DM_INBOX_STATE_BYTES + 1]),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(DmInboxContract::summarize_state(
            Parameters::from(vec![0u8; MAX_PARAMETERS_BYTES + 1]),
            State::from(Vec::new()),
        )
        .is_err());

        let e1 = DmInboxEntryV1::new(
            &params.recipient_vk,
            [0u8; 32],
            &sender_a,
            1_000,
            [1u8; 32],
            [1u8; 12],
            vec![1, 2, 3],
        );
        let e2 = DmInboxEntryV1::new(
            &params.recipient_vk,
            [0u8; 32],
            &sender_b,
            2_000,
            [2u8; 32],
            [2u8; 12],
            vec![4, 5, 6],
        );

        let delta = DmInboxDeltaV1 {
            entries: vec![e1.clone(), e2.clone()],
            dismissed: Vec::new(),
        };
        let mod_res = DmInboxContract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(Vec::new()),
            vec![UpdateData::Delta(StateDelta::from(encode(&delta)))],
        )
        .expect("update_state succeeds");
        let new_state = mod_res.new_state.expect("new_state");

        assert_eq!(
            DmInboxContract::validate_state(
                Parameters::from(params_bytes.clone()),
                new_state.clone(),
                RelatedContracts::default(),
            )
            .expect("canonical validates"),
            ValidateResult::Valid
        );

        // Non-canonical order rejected by validate_state.
        let non_canonical = DmInboxStateV1 {
            entries: vec![e1, e2], // ascending instead of descending!
            dismissed: Vec::new(),
        };
        assert!(DmInboxContract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(encode(&non_canonical)),
            RelatedContracts::default(),
        )
        .is_err());

        // Synced summary produces empty delta.
        let summary = DmInboxContract::summarize_state(
            Parameters::from(params_bytes.clone()),
            new_state.clone(),
        )
        .expect("summarize");
        let empty_delta = DmInboxContract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            new_state.clone(),
            summary,
        )
        .expect("delta");
        assert!(empty_delta.as_ref().is_empty());

        // Oversized summary rejected.
        assert!(DmInboxContract::get_state_delta(
            Parameters::from(params_bytes),
            new_state,
            StateSummary::from(vec![0u8; MAX_DM_INBOX_STATE_BYTES + 1]),
        )
        .is_err());
    }
}
