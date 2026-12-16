//! Permissionless Public Board Directory contract for FreeTalk Plaza.
//!
//! Stores up to 100 public boards (union of Top-50 `Active Now` and Top-50
//! `Top (30d)` buckets), secured by owner hybrid post-quantum signatures
//! (`Ed25519 + ML-DSA-65`), BLAKE3 PoW, daily salted author-tag deduplication,
//! and deterministic CRDT compaction.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_directory_core::{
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
struct DirectoryContract;

#[contract(update_validates)]
impl ContractInterface for DirectoryContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: DirectoryParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
        let dir: DirectoryStateV1 = decode_cbor_exact(state.as_ref())?;
        dir.verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("directory state does not verify: {error}"),
            })?;
        let mut encoded = Vec::new();
        into_writer(&dir, &mut encoded)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&encoded, MAX_DIRECTORY_STATE_BYTES, "state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: DirectoryParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let is_initial = state.as_ref().is_empty();
        let mut dir = if is_initial {
            DirectoryStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
            decode_cbor_exact::<DirectoryStateV1>(state.as_ref())?
        };
        let apply_state =
            |dir: &mut DirectoryStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_DIRECTORY_STATE_BYTES, "incoming state")?;
                let next: DirectoryStateV1 = decode_cbor_exact(bytes)?;
                if next.entries.is_empty() && next.delisted.is_empty() {
                    return Ok(false);
                }
                dir.merge_state(&params, &next).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("directory state does not verify: {error}"),
                    }
                })?;
                Ok(true)
            };
        let apply_delta =
            |dir: &mut DirectoryStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_DIRECTORY_STATE_BYTES, "delta")?;
                let delta: DirectoryDeltaV1 = decode_cbor_exact(bytes)?;
                if delta.is_empty() {
                    return Ok(false);
                }
                dir.apply_delta(&params, &delta).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("directory delta does not verify: {error}"),
                    }
                })?;
                Ok(true)
            };
        let mut applied = false;
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    applied |= apply_state(&mut dir, bytes.as_ref())?;
                }
                UpdateData::Delta(bytes) => {
                    applied |= apply_delta(&mut dir, bytes.as_ref())?;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    applied |= apply_state(&mut dir, state_bytes.as_ref())?;
                    applied |= apply_delta(&mut dir, delta_bytes.as_ref())?;
                }
                _ => {}
            }
        }
        // Incremental non-empty deltas/merges already verify every incoming record
        // and run canonical compaction; reserve full re-verification over the entire
        // existing state for `validate_state()` and no-op/empty updates.
        if !applied && !is_initial {
            dir.verify(&params)
                .map_err(|error| ContractError::InvalidUpdateWithInfo {
                    reason: format!("directory state does not verify: {error}"),
                })?;
        }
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
        let params: DirectoryParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let dir = if state.as_ref().is_empty() {
            DirectoryStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
            decode_cbor_exact::<DirectoryStateV1>(state.as_ref())?
        };
        let summary = dir.summarize_with_params(&params);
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
        let params: DirectoryParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        check_size(summary.as_ref(), MAX_DIRECTORY_STATE_BYTES, "summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_DIRECTORY_STATE_BYTES, "state")?;
        let dir: DirectoryStateV1 = decode_cbor_exact(state.as_ref())?;
        let old_summary = if summary.as_ref().is_empty() {
            DirectorySummaryV1::default()
        } else {
            decode_cbor_exact::<DirectorySummaryV1>(summary.as_ref())?
        };
        match dir.delta_with_params(&params, &old_summary) {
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
    use fora_directory_core::{
        key_set_id, AlgId, DirectoryActivityPingV1, DirectoryListingV1, SigningKeySet,
        HYBRID_DEFAULT, MS_PER_DAY,
    };

    const OWNER_ALGS: &[AlgId] = &[
        AlgId::ED25519,
        AlgId::ML_DSA_65,
        AlgId::SLH_DSA_SHA2_128S,
    ];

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

        let owner_seed = [9u8; 32];
        let owner_vks = SigningKeySet::from_seed(&owner_seed, OWNER_ALGS)
            .expect("owner full sk")
            .verifying_keys();
        let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT).expect("owner sk");

        let author_vks = SigningKeySet::from_seed(&[10u8; 32], HYBRID_DEFAULT)
            .expect("author sk")
            .verifying_keys();
        let author_id = key_set_id(b"fora-v2-member", &author_vks).expect("author id");
        let ts = 400 * MS_PER_DAY;

        let listing = DirectoryListingV1::new_signed(
            &params,
            owner_vks,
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
            &author_id,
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

        // Reject oversized incoming state (> 2 MiB).
        let oversized = vec![0u8; MAX_DIRECTORY_STATE_BYTES + 1];
        assert!(DirectoryContract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(oversized),
            RelatedContracts::default(),
        )
        .is_err());

        // Reject oversized summary even when state is empty.
        assert!(DirectoryContract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(Vec::new()),
            StateSummary::from(vec![0u8; MAX_DIRECTORY_STATE_BYTES + 1]),
        )
        .is_err());

        // Reject trailing bytes after CBOR state.
        let mut trailing_state = new_state.as_ref().to_vec();
        trailing_state.push(0x00);
        assert!(DirectoryContract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(trailing_state),
            RelatedContracts::default(),
        )
        .is_err());

        // Empty CBOR map `{}` (`0xa0`) delta must NOT bypass verifying corrupted base state (#42).
        let mut corrupted: DirectoryStateV1 =
            decode_cbor_exact(new_state.as_ref()).expect("decode valid state");
        corrupted.entries[0].listing.name = "Tampered Name".to_string();
        assert!(DirectoryContract::update_state(
            Parameters::from(params_bytes),
            State::from(encode(&corrupted)),
            vec![UpdateData::Delta(StateDelta::from(vec![0xa0]))],
        )
        .is_err());
    }
}
