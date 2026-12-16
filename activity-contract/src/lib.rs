//! A small per-board stream of recent topic activity.
//!
//! The board index no longer changes on every reply. This contract keeps the
//! latest `MAX_ACTIVITY_ENTRIES` topics; the client overlays it on the board
//! index for reply counts, pending approvals and the recent ordering.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_core::board_state::activity::{
    ActivityDeltaV1, ActivityParametersV1, ActivityStateV1, ActivitySummaryV1,
};
use fora_core::util::decode_cbor_exact;

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;
const MAX_STATE_BYTES: usize = 2 * 1024 * 1024;

fn check_size(bytes: &[u8], max: usize, label: &str) -> Result<(), ContractError> {
    if bytes.len() > max {
        return Err(ContractError::Deser(format!(
            "{label} payload too large ({} bytes > {max} byte limit)",
            bytes.len()
        )));
    }
    Ok(())
}

macro_rules! decode_exact {
    ($ty:ty, $bytes:expr) => {
        decode_cbor_exact::<$ty>($bytes).map_err(ContractError::Deser)
    };
}

#[allow(dead_code)]
struct ActivityContract;

#[contract(update_validates)]
impl ContractInterface for ActivityContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(ActivityParametersV1, parameters.as_ref())?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "activity state")?;
        let activity = decode_exact!(ActivityStateV1, state.as_ref())?;
        activity
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("activity state does not verify: {error}"),
            })?;
        let mut canonical = Vec::new();
        into_writer(&activity, &mut canonical)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&canonical, MAX_STATE_BYTES, "canonical activity state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(ActivityParametersV1, parameters.as_ref())?;
        let has_existing = !state.as_ref().is_empty();
        let mut activity = if !has_existing {
            ActivityStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "activity state")?;
            decode_exact!(ActivityStateV1, state.as_ref())?
        };
        let mut applied = false;
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "incoming activity state")?;
                    // A state update is additive: it lets a client create the
                    // contract or repair it without dropping entries written
                    // by other clients. The recent window caps the result.
                    let next = decode_exact!(ActivityStateV1, bytes.as_ref())?;
                    activity
                        .apply_delta(
                            &params,
                            &ActivityDeltaV1 {
                                owner_keys: next.owner_keys,
                                entries: next.entries,
                            },
                        )
                        .map_err(|error| ContractError::InvalidUpdateWithInfo {
                            reason: format!("activity state does not verify: {error}"),
                        })?;
                    applied = true;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "activity delta")?;
                    let delta = decode_exact!(ActivityDeltaV1, bytes.as_ref())?;
                    activity.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("activity delta does not verify: {error}"),
                        }
                    })?;
                    applied = true;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        check_size(
                            state_bytes.as_ref(),
                            MAX_STATE_BYTES,
                            "incoming activity state",
                        )?;
                        let next = decode_exact!(ActivityStateV1, state_bytes.as_ref())?;
                        activity
                            .apply_delta(
                                &params,
                                &ActivityDeltaV1 {
                                    owner_keys: next.owner_keys,
                                    entries: next.entries,
                                },
                            )
                            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                                reason: format!("activity state does not verify: {error}"),
                            })?;
                        applied = true;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_STATE_BYTES, "activity delta")?;
                        let delta = decode_exact!(ActivityDeltaV1, delta_bytes.as_ref())?;
                        activity.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("activity delta does not verify: {error}"),
                            }
                        })?;
                        applied = true;
                    }
                }
                _ => {}
            }
        }
        if !applied {
            if !has_existing {
                return Ok(UpdateModification::valid(Vec::new().into()));
            }
            activity
                .verify(&params)
                .map_err(|error| ContractError::InvalidUpdateWithInfo {
                    reason: format!("activity state does not verify: {error}"),
                })?;
        }
        let mut updated = Vec::new();
        into_writer(&activity, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_STATE_BYTES, "updated activity state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let _params = decode_exact!(ActivityParametersV1, parameters.as_ref())?;
        let activity = if state.as_ref().is_empty() {
            ActivityStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "activity state")?;
            decode_exact!(ActivityStateV1, state.as_ref())?
        };
        let summary = activity.summarize();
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
        let _params = decode_exact!(ActivityParametersV1, parameters.as_ref())?;
        check_size(state.as_ref(), MAX_STATE_BYTES, "activity state")?;
        check_size(summary.as_ref(), MAX_STATE_BYTES, "activity summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let activity = decode_exact!(ActivityStateV1, state.as_ref())?;
        let old_summary = if summary.as_ref().is_empty() {
            ActivitySummaryV1::default()
        } else {
            decode_exact!(ActivitySummaryV1, summary.as_ref())?
        };
        match activity.delta(&old_summary) {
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
pub extern "C" fn fora_activity_contract_revision() -> u32 {
    fora_core::CONTRACT_REVISION
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::de::from_reader;
    use fora_core::board_state::activity::ActivityEntryV1;
    use fora_core::board_state::message::MessageId;
    use fora_core::board_state::topics::{AuthorizedTopicActivityV1, TopicActivityV1};
    use fora_core::crypto::ForaSigningKey;
    use fora_core::util::sign_struct;

    macro_rules! cbor {
        ($value:expr) => {{
            let mut out = Vec::new();
            into_writer($value, &mut out).unwrap();
            out
        }};
    }

    fn make_entry(key: &ForaSigningKey, topic: u8, generation: u64, last: i64) -> ActivityEntryV1 {
        let topic_id = MessageId::from_bytes([topic; 32]);
        let value = TopicActivityV1 {
            topic_id,
            part: 0,
            last_activity: last,
            last_post_id: None,
            reply_count: generation as u32,
            pending_approvals: 0,
            generation,
        };
        ActivityEntryV1 {
            topic_id,
            part: 0,
            activity: AuthorizedTopicActivityV1 {
                signature: sign_struct(&value, key),
                activity: value,
                signer: Some(key.member_id()),
                signer_key: Some(key.verifying_key()),
            },
            proof: None,
        }
    }

    #[test]
    fn summarize_and_get_state_delta_round_trip() {
        let key = ForaSigningKey::from_bytes(&[3u8; 32]);
        let params = Parameters::from(cbor!(&ActivityParametersV1 {
            owner: key.key_set_id(),
            section: Some(MessageId::from_bytes([9u8; 32])),
        }));

        let peer_a = ActivityContract::update_state(
            params.clone(),
            State::from(Vec::new()),
            vec![UpdateData::Delta(
                cbor!(&ActivityDeltaV1 {
                    owner_keys: Some(key.verifying_key()),
                    entries: vec![make_entry(&key, 1, 1, 100)],
                })
                .into(),
            )],
        )
        .unwrap()
        .new_state
        .unwrap();

        let peer_b = ActivityContract::update_state(
            params.clone(),
            peer_a.clone(),
            vec![UpdateData::Delta(
                cbor!(&ActivityDeltaV1 {
                    owner_keys: None,
                    entries: vec![make_entry(&key, 1, 2, 200), make_entry(&key, 2, 1, 300)],
                })
                .into(),
            )],
        )
        .unwrap()
        .new_state
        .unwrap();

        let summary_a = ActivityContract::summarize_state(params.clone(), peer_a.clone()).unwrap();
        let delta_bytes =
            ActivityContract::get_state_delta(params.clone(), peer_b.clone(), summary_a).unwrap();
        let decoded_delta: ActivityDeltaV1 = from_reader(delta_bytes.as_ref()).unwrap();
        assert_eq!(decoded_delta.entries.len(), 2);

        let synced_a = ActivityContract::update_state(
            params.clone(),
            peer_a,
            vec![UpdateData::Delta(delta_bytes)],
        )
        .unwrap()
        .new_state
        .unwrap();
        assert_eq!(synced_a.as_ref(), peer_b.as_ref());

        let summary_synced = ActivityContract::summarize_state(params.clone(), synced_a).unwrap();
        let empty_delta =
            ActivityContract::get_state_delta(params, peer_b, summary_synced).unwrap();
        assert!(empty_delta.as_ref().is_empty());
    }
}
