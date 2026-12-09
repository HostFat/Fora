//! Isolated Freenet contract for contract-enforced ephemeral forums, sections,
//! and topics (`fora-ephemeral-contract`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_ephemeral_core::{
    EphemeralBoardStateV1, EphemeralParametersV1, EphemeralScopeV1, EphemeralStateV1,
    EphemeralTopicStateV1, MAX_STATE_BYTES,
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

fn empty_state_for(params: &EphemeralParametersV1) -> EphemeralStateV1 {
    match params.scope {
        EphemeralScopeV1::Board { .. } => EphemeralStateV1::Board(EphemeralBoardStateV1::default()),
        EphemeralScopeV1::Topic { .. } => EphemeralStateV1::Topic(EphemeralTopicStateV1::default()),
    }
}

#[allow(dead_code)]
struct EphemeralContract;

#[contract]
impl ContractInterface for EphemeralContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: EphemeralParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
        let st: EphemeralStateV1 = decode_cbor_exact(state.as_ref())?;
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
        let params: EphemeralParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let mut current = if state.as_ref().is_empty() {
            empty_state_for(&params)
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
            let st: EphemeralStateV1 = decode_cbor_exact(state.as_ref())?;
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
                let next: EphemeralStateV1 = decode_cbor_exact(bytes)?;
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
        let hash = blake3::hash(state.as_ref());
        Ok(StateSummary::from(hash.as_bytes().to_vec()))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let hash = blake3::hash(state.as_ref());
        if summary.as_ref() == hash.as_bytes() {
            Ok(StateDelta::from(Vec::new()))
        } else {
            Ok(StateDelta::from(state.as_ref().to_vec()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_ephemeral_core::{
        identity_key_set_id, EphemeralModeV1, EphemeralTextV1, EphemeralTopicOpV1, SigningKeySet,
        HYBRID_DEFAULT,
    };

    #[test]
    fn ephemeral_contract_roundtrip() {
        let sk = SigningKeySet::from_seed(&[0x77; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let owner = identity_key_set_id(&vk);
        let params = EphemeralParametersV1::topic(
            owner,
            [0x12; 32],
            24 * 60 * 60 * 1000,
            EphemeralModeV1::TopicFromCreation,
            false,
        );
        let op = EphemeralTopicOpV1::sign(
            &params,
            EphemeralTextV1::Public("24h topic".into()),
            EphemeralTextV1::Public("Body".into()),
            1_700_000_000_000,
            vk,
            &sk,
        )
        .unwrap();
        let st = EphemeralStateV1::Topic(EphemeralTopicStateV1 {
            op: Some(op),
            ..Default::default()
        });
        let mut p_bytes = Vec::new();
        into_writer(&params, &mut p_bytes).unwrap();
        let mut s_bytes = Vec::new();
        into_writer(&st, &mut s_bytes).unwrap();
        let valid = EphemeralContract::validate_state(
            Parameters::from(p_bytes),
            State::from(s_bytes),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(valid, ValidateResult::Valid);
    }
}
