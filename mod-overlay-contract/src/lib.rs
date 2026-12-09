//! Isolated Freenet contract for Official Partial Redactions, Official Moderator
//! Notes, and Community Soft Moderation Overlays (`fora-mod-overlay-contract`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_mod_overlay_core::{
    ModOverlayContractStateV1, ModOverlayParametersV1, MAX_STATE_BYTES,
};

const MAX_PARAMETERS_BYTES: usize = 8 * 1024;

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
struct ModOverlayContract;

#[contract]
impl ContractInterface for ModOverlayContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: ModOverlayParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
        let st: ModOverlayContractStateV1 = decode_cbor_exact(state.as_ref())?;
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
        let params: ModOverlayParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let mut current = if state.as_ref().is_empty() {
            ModOverlayContractStateV1::empty_for(&params)
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "state")?;
            let st: ModOverlayContractStateV1 = decode_cbor_exact(state.as_ref())?;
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
                let next: ModOverlayContractStateV1 = decode_cbor_exact(bytes)?;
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
        Ok(StateSummary::from(blake3::hash(state.as_ref()).as_bytes().to_vec()))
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
        let params: ModOverlayParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        let st: ModOverlayContractStateV1 = decode_cbor_exact(state.as_ref())?;
        st.verify(&params)
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        Ok(StateDelta::from(state.as_ref().to_vec()))
    }
}
