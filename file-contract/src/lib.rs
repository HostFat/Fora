//! Isolated Freenet contract for universal file attachments (`fora-file-contract`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_file_core::{FileParametersV1, FileStateV1, MAX_FILE_STATE_BYTES};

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
struct FileContract;

#[contract]
impl ContractInterface for FileContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: FileParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_FILE_STATE_BYTES, "state")?;
        let file_state: FileStateV1 = decode_cbor_exact(state.as_ref())?;
        file_state
            .validate(&params)
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: FileParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let mut current: Option<FileStateV1> = if state.as_ref().is_empty() {
            None
        } else {
            check_size(state.as_ref(), MAX_FILE_STATE_BYTES, "state")?;
            let st: FileStateV1 = decode_cbor_exact(state.as_ref())?;
            st.validate(&params)
                .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
            Some(st)
        };

        for item in data {
            let incoming_bytes: Option<&[u8]> = match &item {
                UpdateData::State(s) => Some(s.as_ref()),
                UpdateData::Delta(d) => Some(d.as_ref()),
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    if !d.as_ref().is_empty() {
                        Some(d.as_ref())
                    } else {
                        Some(s.as_ref())
                    }
                }
                _ => None,
            };
            if let Some(bytes) = incoming_bytes {
                if bytes.is_empty() {
                    continue;
                }
                check_size(bytes, MAX_FILE_STATE_BYTES, "incoming state")?;
                let next: FileStateV1 = decode_cbor_exact(bytes)?;
                next.validate(&params)
                    .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
                match &mut current {
                    None => current = Some(next),
                    Some(cur) => cur
                        .merge(&params, &next)
                        .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?,
                }
            }
        }

        let Some(final_state) = current else {
            return Ok(UpdateModification::valid(Vec::<u8>::new().into()));
        };
        let mut out = Vec::new();
        into_writer(&final_state, &mut out).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&out, MAX_FILE_STATE_BYTES, "encoded state")?;
        Ok(UpdateModification::valid(out.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(vec![0u8]));
        }
        let st: FileStateV1 = decode_cbor_exact(state.as_ref())?;
        Ok(StateSummary::from(vec![if st.retired { 2u8 } else { 1u8 }]))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let st: FileStateV1 = decode_cbor_exact(state.as_ref())?;
        let peer_tag = summary.as_ref().first().copied().unwrap_or(0);
        let my_tag = if st.retired { 2u8 } else { 1u8 };
        if my_tag > peer_tag {
            Ok(StateDelta::from(state.as_ref().to_vec()))
        } else {
            Ok(StateDelta::from(Vec::new()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_file_core::{file_sha256, identity_key_set_id, SigningKeySet, HYBRID_DEFAULT};

    #[test]
    fn file_contract_roundtrip() {
        let sk = SigningKeySet::from_seed(&[0x55; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let id = identity_key_set_id(&vk);
        let payload = b"hello pdf".to_vec();
        let params = FileParametersV1::new(file_sha256(&payload), id, id, id);
        let st = FileStateV1::sign_single(
            &params,
            "note.txt".into(),
            "text/plain".into(),
            payload.len() as u64,
            payload,
            None,
            None,
            vk,
            &sk,
        )
        .unwrap();
        let mut p_bytes = Vec::new();
        into_writer(&params, &mut p_bytes).unwrap();
        let mut s_bytes = Vec::new();
        into_writer(&st, &mut s_bytes).unwrap();
        let valid = FileContract::validate_state(
            Parameters::from(p_bytes),
            State::from(s_bytes),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(valid, ValidateResult::Valid);
    }
}
