//! Isolated Freenet contract for per-board voluntary identity attestations
//! (`fora-attestation-contract`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_attestation_core::{
    AttestationDeltaV1, AttestationParametersV1, AttestationStateV1, MAX_ATTESTATION_STATE_BYTES,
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
struct AttestationContract;

#[contract]
impl ContractInterface for AttestationContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: AttestationParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_ATTESTATION_STATE_BYTES, "state")?;
        let st: AttestationStateV1 = decode_cbor_exact(state.as_ref())?;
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
        let params: AttestationParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        let mut current = if state.as_ref().is_empty() {
            AttestationStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_ATTESTATION_STATE_BYTES, "state")?;
            let st: AttestationStateV1 = decode_cbor_exact(state.as_ref())?;
            st.verify(&params)
                .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
            st
        };

        for item in data {
            match item {
                UpdateData::State(s) if !s.as_ref().is_empty() => {
                    check_size(s.as_ref(), MAX_ATTESTATION_STATE_BYTES, "incoming state")?;
                    let next: AttestationStateV1 = decode_cbor_exact(s.as_ref())?;
                    current
                        .merge_state(&params, &next)
                        .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
                }
                UpdateData::Delta(d) if !d.as_ref().is_empty() => {
                    check_size(d.as_ref(), MAX_ATTESTATION_STATE_BYTES, "delta")?;
                    let delta: AttestationDeltaV1 = decode_cbor_exact(d.as_ref())?;
                    current
                        .apply_delta(&params, &delta)
                        .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
                }
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    if !s.as_ref().is_empty() {
                        check_size(s.as_ref(), MAX_ATTESTATION_STATE_BYTES, "incoming state")?;
                        let next: AttestationStateV1 = decode_cbor_exact(s.as_ref())?;
                        current
                            .merge_state(&params, &next)
                            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
                    }
                    if !d.as_ref().is_empty() {
                        check_size(d.as_ref(), MAX_ATTESTATION_STATE_BYTES, "delta")?;
                        let delta: AttestationDeltaV1 = decode_cbor_exact(d.as_ref())?;
                        current
                            .apply_delta(&params, &delta)
                            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
                    }
                }
                _ => {}
            }
        }

        let mut out = Vec::new();
        into_writer(&current, &mut out).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&out, MAX_ATTESTATION_STATE_BYTES, "encoded state")?;
        Ok(UpdateModification::valid(out.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        let st: AttestationStateV1 = decode_cbor_exact(state.as_ref())?;
        let summary: Vec<([u8; 32], [u8; 32], u64)> = st
            .records
            .iter()
            .map(|r| (r.subject_member_id, r.attestation_id, r.revision))
            .collect();
        let mut out = Vec::new();
        into_writer(&summary, &mut out).map_err(|e| ContractError::Deser(e.to_string()))?;
        Ok(StateSummary::from(out))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let st: AttestationStateV1 = decode_cbor_exact(state.as_ref())?;
        let peer: Vec<([u8; 32], [u8; 32], u64)> = if summary.as_ref().is_empty() {
            Vec::new()
        } else {
            decode_cbor_exact(summary.as_ref()).unwrap_or_default()
        };
        let peer_map: std::collections::BTreeMap<([u8; 32], [u8; 32]), u64> = peer
            .into_iter()
            .map(|(m, a, rev)| ((m, a), rev))
            .collect();
        let missing: Vec<_> = st
            .records
            .into_iter()
            .filter(|r| {
                peer_map
                    .get(&(r.subject_member_id, r.attestation_id))
                    .is_none_or(|&peer_rev| r.revision > peer_rev)
            })
            .collect();
        if missing.is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let mut out = Vec::new();
        into_writer(&AttestationDeltaV1 { records: missing }, &mut out)
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        Ok(StateDelta::from(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_attestation_core::{
        AttestationPayloadV1, AttestationRecordV1, AttestedRoleV1, RoleReputationAttestationV1,
        SigningKeySet, HYBRID_DEFAULT,
    };

    #[test]
    fn attestation_contract_roundtrip() {
        let sk = SigningKeySet::from_seed(&[0x44; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let id = fora_attestation_core::identity_key_set_id(&vk);
        let rep = RoleReputationAttestationV1::sign(
            id,
            "Origin".into(),
            id,
            "Founder".into(),
            AttestedRoleV1::Owner,
            12,
            45,
            1_700_000_000_000,
            vk.clone(),
            &sk,
        )
        .unwrap();
        let payload = AttestationPayloadV1::RoleReputation(Box::new(rep));
        let params = AttestationParametersV1::new([0x99; 32]);
        let rec = AttestationRecordV1::sign(
            &params,
            payload.deterministic_id(),
            Some(payload),
            vk,
            &sk,
            1,
            1_700_000_000_100,
        )
        .unwrap();
        let st = AttestationStateV1 { records: vec![rec] };
        let mut p_bytes = Vec::new();
        into_writer(&params, &mut p_bytes).unwrap();
        let mut s_bytes = Vec::new();
        into_writer(&st, &mut s_bytes).unwrap();
        let valid = AttestationContract::validate_state(
            Parameters::from(p_bytes),
            State::from(s_bytes),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(valid, ValidateResult::Valid);
    }
}
