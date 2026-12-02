//! Permissionless Public Board Directory contract for FreeTalk Plaza.
//!
//! Stores up to 100 public boards (union of Top-50 `Active Now` and Top-50
//! `Top (30d)` buckets), secured by owner Ed25519 signatures, BLAKE3 PoW,
//! daily salted author-tag deduplication, and deterministic CRDT compaction.

use ciborium::{de::from_reader, ser::into_writer};
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use plaza_directory_core::{
    DirectoryDeltaV1, DirectoryParametersV1, DirectoryStateV1, DirectorySummaryV1,
    MAX_DIRECTORY_STATE_BYTES,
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

#[allow(dead_code)]
struct DirectoryContract;

#[contract]
impl ContractInterface for DirectoryContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DirectoryParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
        let dir = from_reader::<DirectoryStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        dir.verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("directory state does not verify: {error}"),
            })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DirectoryParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let mut dir = if state.as_ref().is_empty() {
            DirectoryStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
            from_reader::<DirectoryStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_DIRECTORY_STATE_BYTES, "incoming state")?;
                    let next = from_reader::<DirectoryStateV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    dir.merge_state(&params, &next).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("directory state does not verify: {error}"),
                        }
                    })?;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_DIRECTORY_STATE_BYTES, "delta")?;
                    let delta = from_reader::<DirectoryDeltaV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    dir.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("directory delta does not verify: {error}"),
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
                            MAX_DIRECTORY_STATE_BYTES,
                            "incoming state",
                        )?;
                        let next = from_reader::<DirectoryStateV1, &[u8]>(state_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        dir.merge_state(&params, &next).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("directory state does not verify: {error}"),
                            }
                        })?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_DIRECTORY_STATE_BYTES, "delta")?;
                        let delta = from_reader::<DirectoryDeltaV1, &[u8]>(delta_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        dir.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("directory delta does not verify: {error}"),
                            }
                        })?;
                    }
                }
                _ => {}
            }
        }
        dir.verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("directory state does not verify: {error}"),
            })?;
        let mut updated = Vec::new();
        into_writer(&dir, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_DIRECTORY_STATE_BYTES, "updated state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DirectoryParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let dir = if state.as_ref().is_empty() {
            DirectoryStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
            from_reader::<DirectoryStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        let summary = dir.summarize();
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&bytes, MAX_DIRECTORY_STATE_BYTES, "summary")?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DirectoryParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
        let dir = from_reader::<DirectoryStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        let old_summary = if summary.as_ref().is_empty() {
            DirectorySummaryV1::default()
        } else {
            check_size(summary.as_ref(), MAX_DIRECTORY_STATE_BYTES, "summary")?;
            from_reader::<DirectorySummaryV1, &[u8]>(summary.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        match dir.delta(&old_summary) {
            Some(delta) => {
                let mut bytes = Vec::new();
                into_writer(&delta, &mut bytes)
                    .map_err(|error| ContractError::Deser(error.to_string()))?;
                check_size(&bytes, MAX_DIRECTORY_STATE_BYTES, "delta")?;
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

#[no_mangle]
pub extern "C" fn directory_contract_revision() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use plaza_directory_core::{DirectoryActivityPingV1, DirectoryListingV1, MS_PER_DAY};

    fn encode<T: serde::Serialize>(val: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        into_writer(val, &mut bytes).expect("cbor");
        bytes
    }

    #[test]
    fn contract_roundtrip_update_validate_and_delta() {
        assert_eq!(directory_contract_revision(), 1);
        let params = DirectoryParametersV1::default();
        let params_bytes = encode(&params);

        let owner_sk = SigningKey::from_bytes(&[9u8; 32]);
        let author_sk = SigningKey::from_bytes(&[10u8; 32]);
        let ts = 400 * MS_PER_DAY;

        let listing = DirectoryListingV1::new_signed(
            &params,
            &owner_sk,
            "Public Forum".into(),
            "Open discussions".into(),
            "en".into(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        let ping = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &author_sk.verifying_key(),
            ts + 1234,
        )
        .unwrap();

        let delta = DirectoryDeltaV1 {
            listings: vec![listing],
            pings: vec![ping],
        };
        let mod_res = DirectoryContract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(Vec::new()),
            vec![UpdateData::Delta(encode(&delta).into())],
        )
        .expect("update_state succeeds");
        let new_state = mod_res.new_state.expect("new state bytes");

        let valid = DirectoryContract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(new_state.as_ref().to_vec()),
            RelatedContracts::default(),
        )
        .expect("validate_state");
        assert_eq!(valid, ValidateResult::Valid);

        let summary = DirectoryContract::summarize_state(
            Parameters::from(params_bytes.clone()),
            State::from(new_state.as_ref().to_vec()),
        )
        .expect("summarize");

        let empty_delta = DirectoryContract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(new_state.as_ref().to_vec()),
            summary,
        )
        .expect("get_state_delta");
        assert!(empty_delta.as_ref().is_empty());

        // Reject oversized incoming state.
        let oversized = vec![0u8; MAX_DIRECTORY_STATE_BYTES + 1];
        assert!(DirectoryContract::validate_state(
            Parameters::from(params_bytes),
            State::from(oversized),
            RelatedContracts::default(),
        )
        .is_err());
    }
}
