//! Isolated Freenet contract for unified Media v2 (`fora-media-v2-contract`):
//! images + HTML5 videos up to 20 MiB (1 MiB chunks), E2E encryption, and
//! Owner-delegated Safety Mod physical retirement (`1-of-N` or `2-of-N`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_media_v2_core::{MediaParametersV2, MediaStateV2, MAX_MEDIA_STATE_BYTES};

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
struct MediaV2Contract;

#[contract]
impl ContractInterface for MediaV2Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: MediaParametersV2 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_MEDIA_STATE_BYTES, "state")?;
        let st: MediaStateV2 = decode_cbor_exact(state.as_ref())?;
        st.validate(&params)
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: MediaParametersV2 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let mut current: Option<MediaStateV2> = if state.as_ref().is_empty() {
            None
        } else {
            check_size(state.as_ref(), MAX_MEDIA_STATE_BYTES, "state")?;
            let st: MediaStateV2 = decode_cbor_exact(state.as_ref())?;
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
                check_size(bytes, MAX_MEDIA_STATE_BYTES, "incoming state")?;
                let next: MediaStateV2 = decode_cbor_exact(bytes)?;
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
        check_size(&out, MAX_MEDIA_STATE_BYTES, "encoded state")?;
        Ok(UpdateModification::valid(out.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(vec![0u8]));
        }
        let st: MediaStateV2 = decode_cbor_exact(state.as_ref())?;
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
        let st: MediaStateV2 = decode_cbor_exact(state.as_ref())?;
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
    use fora_media_v2_core::{
        identity_key_set_id, media_sha256, OwnerDelegatorRole, SafetyModDelegationPayloadV1,
        SafetyModDelegationV1, SigningKeySet, HYBRID_DEFAULT,
    };

    #[test]
    fn media_v2_contract_roundtrip_and_delegated_retire() {
        let owner_sk = SigningKeySet::from_seed(&[0x11; 32], HYBRID_DEFAULT).unwrap();
        let owner_vk = owner_sk.verifying_keys();
        let owner_id = identity_key_set_id(&owner_vk);
        let mod_sk = SigningKeySet::from_seed(&[0x22; 32], HYBRID_DEFAULT).unwrap();
        let mod_vk = mod_sk.verifying_keys();
        let mod_id = identity_key_set_id(&mod_vk);

        let payload = b"mp4-demo".to_vec();
        let params = MediaParametersV2::new(media_sha256(&payload), owner_id, owner_id, owner_id);
        let live = MediaStateV2::sign_single(
            &params,
            "demo.mp4".into(),
            "video/mp4".into(),
            640,
            360,
            payload.len() as u64,
            payload,
            None,
            None,
            owner_vk.clone(),
            &owner_sk,
        )
        .unwrap();

        let del = SafetyModDelegationV1::sign(
            SafetyModDelegationPayloadV1 {
                board_owner_founding: owner_id,
                mod_id,
                quorum_required: 1,
                issued_epoch: 1,
                label: "Mod".into(),
            },
            OwnerDelegatorRole::OwnerFounding,
            owner_vk,
            &owner_sk,
        )
        .unwrap();
        let att = MediaStateV2::sign_safety_mod_attestation(&params, del, mod_vk, &mod_sk).unwrap();
        let retired = MediaStateV2::from_delegated_retirements(&params, 1, vec![att]).unwrap();

        let mut p_bytes = Vec::new();
        into_writer(&params, &mut p_bytes).unwrap();
        let mut live_bytes = Vec::new();
        into_writer(&live, &mut live_bytes).unwrap();
        let mut ret_bytes = Vec::new();
        into_writer(&retired, &mut ret_bytes).unwrap();

        let valid = MediaV2Contract::validate_state(
            Parameters::from(p_bytes.clone()),
            State::from(live_bytes.clone()),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(valid, ValidateResult::Valid);

        let updated = MediaV2Contract::update_state(
            Parameters::from(p_bytes),
            State::from(live_bytes),
            vec![UpdateData::State(State::from(ret_bytes))],
        )
        .unwrap();
        let decoded: MediaStateV2 = decode_cbor_exact(updated.new_state.unwrap().as_ref()).unwrap();
        assert!(decoded.retired);
    }
}
