//! Isolated Freenet contract for dormant Argon2id (16 MiB, t=1, p=1) fallback
//! 72h epoch-sharded `Deboosted / Contested` PoW Signal (`fora-pow-signal-argon2-contract`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_pow_signal_argon2_core::{
    PowSignalArgon2ParamsV1, PowSignalArgon2StateV1, MAX_STATE_BYTES,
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
struct PowSignalArgon2Contract;

#[contract]
impl ContractInterface for PowSignalArgon2Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: PowSignalArgon2ParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
        let st: PowSignalArgon2StateV1 = decode_cbor_exact(state.as_ref())?;
        let _ = st
            .verify(&params)
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: PowSignalArgon2ParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let mut current = if state.as_ref().is_empty() {
            PowSignalArgon2StateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
            let st: PowSignalArgon2StateV1 = decode_cbor_exact(state.as_ref())?;
            let _ = st
                .verify(&params)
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
                let next: PowSignalArgon2StateV1 = decode_cbor_exact(bytes)?;
                let _ = current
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
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: PowSignalArgon2ParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
        let cur_hash = blake3::hash(state.as_ref());
        if summary.as_ref() == cur_hash.as_bytes() {
            return Ok(StateDelta::from(Vec::new()));
        }
        Ok(StateDelta::from(state.as_ref().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_pow_signal_argon2_core::{
        mine_ballot, PowSignalDirection, PowSignalScope, MIN_POW_BITS,
    };

    fn to_cbor<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        into_writer(v, &mut out).unwrap();
        out
    }

    #[test]
    fn argon2_contract_validates_and_merges() {
        let params = PowSignalArgon2ParamsV1::new(PowSignalScope::ImageboardsDirectory, 55);
        let p_bytes = to_cbor(&params);
        let target = [3u8; 32];
        let (b1, _) = mine_ballot(
            &params,
            target,
            PowSignalDirection::Deboost,
            1,
            MIN_POW_BITS,
            0,
            2_000,
        )
        .unwrap();
        let mut st = PowSignalArgon2StateV1::default();
        st.insert_ballot(&params, b1).unwrap();
        let s_bytes = to_cbor(&st);

        assert_eq!(
            PowSignalArgon2Contract::validate_state(
                Parameters::from(p_bytes.clone()),
                State::from(s_bytes.clone()),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );

        let updated = PowSignalArgon2Contract::update_state(
            Parameters::from(p_bytes),
            State::from(Vec::new()),
            vec![UpdateData::State(s_bytes.into())],
        )
        .unwrap();
        let decoded: PowSignalArgon2StateV1 =
            decode_cbor_exact(updated.new_state.unwrap().as_ref()).unwrap();
        assert_eq!(decoded, st);
    }
}
