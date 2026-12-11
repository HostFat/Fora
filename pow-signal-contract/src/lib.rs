//! Isolated Freenet contract for 72h epoch-sharded `Deboosted / Contested`
//! PoW Signal (`fora-pow-signal-contract`), shared by both Imageboards and Forums.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_pow_signal_core::{PowSignalParamsV1, PowSignalStateV1, MAX_STATE_BYTES};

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
        .map_err(|e| ContractError::Deser(e.to_string()))?;
    if !cursor.is_empty() {
        return Err(ContractError::Deser(format!(
            "trailing {} bytes after CBOR value",
            cursor.len()
        )));
    }
    Ok(value)
}

#[allow(dead_code)]
struct PowSignalContract;

#[contract]
impl ContractInterface for PowSignalContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: PowSignalParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
        let st: PowSignalStateV1 = decode_cbor_exact(state.as_ref())?;
        st.verify(&params)
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: PowSignalParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let mut current = if state.as_ref().is_empty() {
            PowSignalStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
            let st: PowSignalStateV1 = decode_cbor_exact(state.as_ref())?;
            st.verify(&params)
                .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
            st
        };

        for item in data {
            let incoming: Vec<&[u8]> = match &item {
                UpdateData::State(s) => vec![s.as_ref()],
                UpdateData::Delta(d) => vec![d.as_ref()],
                UpdateData::StateAndDelta { state: s, delta: d } => vec![s.as_ref(), d.as_ref()],
                _ => Vec::new(),
            };
            for bytes in incoming {
                if bytes.is_empty() {
                    continue;
                }
                check_size(bytes, MAX_STATE_BYTES, "incoming state")?;
                let next: PowSignalStateV1 = decode_cbor_exact(bytes)?;
                current
                    .merge(&params, &next)
                    .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
            }
        }

        let mut out = Vec::new();
        into_writer(&current, &mut out).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&out, MAX_STATE_BYTES, "encoded state")?;
        Ok(UpdateModification::valid(out.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        Ok(StateSummary::from(
            blake3::hash(state.as_ref()).as_bytes().to_vec(),
        ))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        if !summary.as_ref().is_empty()
            && summary.as_ref() == blake3::hash(state.as_ref()).as_bytes()
        {
            return Ok(StateDelta::from(Vec::new()));
        }
        let params: PowSignalParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        let st: PowSignalStateV1 = decode_cbor_exact(state.as_ref())?;
        st.verify(&params)
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        Ok(StateDelta::from(state.as_ref().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_pow_signal_core::{
        mine_ballot, PowSignalBallotV1, PowSignalDirection, PowSignalScope, MIN_POW_BITS,
        POW_ALG_BLAKE3_V1,
    };

    fn to_cbor<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        into_writer(v, &mut out).unwrap();
        out
    }

    #[test]
    fn contract_validates_merges_and_rejects_bad_pow() {
        let params = PowSignalParamsV1::new(PowSignalScope::ImageboardsDirectory, 777);
        let p_bytes = Parameters::from(to_cbor(&params));
        let target = [3u8; 32];

        // Empty state is valid
        let res = PowSignalContract::validate_state(
            p_bytes.clone(),
            State::from(Vec::new()),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(res, ValidateResult::Valid);

        // Valid ballot merges cleanly
        let b1 = mine_ballot(
            &params,
            target,
            PowSignalDirection::Deboost,
            11,
            MIN_POW_BITS,
            0,
            2_000_000,
        )
        .unwrap();
        let mut st1 = PowSignalStateV1::default();
        st1.insert_ballot(&params, b1).unwrap();
        let st1_bytes = to_cbor(&st1);

        let updated = PowSignalContract::update_state(
            p_bytes.clone(),
            State::from(Vec::new()),
            vec![UpdateData::State(State::from(st1_bytes.clone()))],
        )
        .unwrap();
        let merged_bytes = updated.new_state.unwrap().as_ref().to_vec();
        let merged: PowSignalStateV1 = decode_cbor_exact(&merged_bytes).unwrap();
        assert_eq!(merged.targets.get(&target).unwrap().deboost.len(), 1);

        // Invalid PoW is rejected
        let bad = PowSignalBallotV1 {
            target_id: target,
            direction: PowSignalDirection::Deboost,
            alg: POW_ALG_BLAKE3_V1,
            salt: 999,
            nonce: 0,
        };
        if bad.pow_bits(&params) < MIN_POW_BITS {
            let mut bad_st = PowSignalStateV1::default();
            bad_st
                .targets
                .entry(target)
                .or_default()
                .deboost
                .push(bad);
            let err = PowSignalContract::validate_state(
                p_bytes,
                State::from(to_cbor(&bad_st)),
                RelatedContracts::default(),
            );
            assert!(err.is_err(), "insufficient PoW must fail validate_state");
        }
    }
}
