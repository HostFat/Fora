//! Isolated Freenet contract for per-board topic tags and Q&A accepted answers.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_topic_meta_core::{
    TopicMetaDeltaV1, TopicMetaParametersV1, TopicMetaStateV1, TopicMetaSummaryV1,
    MAX_META_STATE_BYTES,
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
struct TopicMetaContract;

#[contract]
impl ContractInterface for TopicMetaContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: TopicMetaParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_META_STATE_BYTES, "state")?;
        let meta: TopicMetaStateV1 = decode_cbor_exact(state.as_ref())?;
        meta.verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("topic meta state does not verify: {error}"),
            })?;
        let mut encoded = Vec::new();
        into_writer(&meta, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_META_STATE_BYTES, "state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: TopicMetaParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let is_initial = state.as_ref().is_empty();
        let mut meta = if is_initial {
            TopicMetaStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_META_STATE_BYTES, "state")?;
            decode_cbor_exact::<TopicMetaStateV1>(state.as_ref())?
        };

        let apply_state =
            |m: &mut TopicMetaStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_META_STATE_BYTES, "incoming state")?;
                let next: TopicMetaStateV1 = decode_cbor_exact(bytes)?;
                if next.records.is_empty() {
                    return Ok(false);
                }
                m.merge_state(&params, &next).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("topic meta state does not verify: {error}"),
                    }
                })
            };

        let apply_delta =
            |m: &mut TopicMetaStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_META_STATE_BYTES, "delta")?;
                let delta: TopicMetaDeltaV1 = decode_cbor_exact(bytes)?;
                if delta.is_empty() {
                    return Ok(false);
                }
                m.apply_delta(&params, &delta).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("topic meta delta does not verify: {error}"),
                    }
                })
            };

        let mut applied = false;
        for update in data {
            match update {
                UpdateData::State(bytes) => applied |= apply_state(&mut meta, bytes.as_ref())?,
                UpdateData::Delta(bytes) => applied |= apply_delta(&mut meta, bytes.as_ref())?,
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    applied |= apply_state(&mut meta, state_bytes.as_ref())?;
                    applied |= apply_delta(&mut meta, delta_bytes.as_ref())?;
                }
                _ => {}
            }
        }

        if !applied && !is_initial {
            return Ok(UpdateModification::valid(state));
        }

        let mut encoded = Vec::new();
        into_writer(&meta, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_META_STATE_BYTES, "state")?;
        Ok(UpdateModification::valid(State::from(encoded)))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: TopicMetaParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            let mut empty = Vec::new();
            into_writer(&TopicMetaSummaryV1::default(), &mut empty)
                .map_err(|error| ContractError::Deser(error.to_string()))?;
            return Ok(StateSummary::from(empty));
        }
        check_size(state.as_ref(), MAX_META_STATE_BYTES, "state")?;
        let meta: TopicMetaStateV1 = decode_cbor_exact(state.as_ref())?;
        let mut encoded = Vec::new();
        into_writer(&meta.summarize(), &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_META_STATE_BYTES, "summary")?;
        Ok(StateSummary::from(encoded))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: TopicMetaParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_META_STATE_BYTES, "state")?;
        let meta: TopicMetaStateV1 = decode_cbor_exact(state.as_ref())?;
        let peer_summary: TopicMetaSummaryV1 = if summary.as_ref().is_empty() {
            TopicMetaSummaryV1::default()
        } else {
            check_size(summary.as_ref(), MAX_META_STATE_BYTES, "summary")?;
            decode_cbor_exact(summary.as_ref())?
        };
        let Some(delta) = meta.delta_against(&peer_summary) else {
            return Ok(StateDelta::from(Vec::new()));
        };
        let mut encoded = Vec::new();
        into_writer(&delta, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_META_STATE_BYTES, "delta")?;
        Ok(StateDelta::from(encoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_topic_meta_core::{
        meta_key_set_id, parse_tags_input, SigningKeySet, TagsPayloadV1, TopicMetaRecordV1,
        HYBRID_DEFAULT,
    };

    fn to_cbor<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut buf = Vec::new();
        into_writer(v, &mut buf).unwrap();
        buf
    }

    #[test]
    fn contract_roundtrip_tags_and_accepted_answer() {
        let owner_sk = SigningKeySet::from_seed(&[5u8; 32], HYBRID_DEFAULT).unwrap();
        let params = TopicMetaParametersV1::new(meta_key_set_id(&owner_sk.verifying_keys()));
        let params_raw = Parameters::from(to_cbor(&params));

        let rec = TopicMetaRecordV1::sign(
            &params,
            [42u8; 32],
            TagsPayloadV1::Public(parse_tags_input("rust, freenet")),
            Some([99u8; 32]),
            owner_sk.verifying_keys(),
            &owner_sk,
            1,
            1_750_000_000_000,
        )
        .unwrap();

        let init = TopicMetaStateV1 { records: vec![rec] };
        let state_raw = State::from(to_cbor(&init));
        assert_eq!(
            TopicMetaContract::validate_state(
                params_raw.clone(),
                state_raw.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );
        let empty_sum =
            TopicMetaContract::summarize_state(params_raw.clone(), State::from(Vec::new()))
                .unwrap();
        let diff =
            TopicMetaContract::get_state_delta(params_raw, state_raw, empty_sum).unwrap();
        assert!(!diff.as_ref().is_empty());
    }
}
