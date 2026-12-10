//! Isolated Freenet contract for Fora Imageboards (`fora-imageboard-contract`).

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_imageboard_core::{ImageboardParamsV1, ImageboardStateV1, MAX_IB_STATE_BYTES};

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
struct ImageboardContract;

#[contract]
impl ContractInterface for ImageboardContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params: ImageboardParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_IB_STATE_BYTES, "state")?;
        let st: ImageboardStateV1 = decode_cbor_exact(state.as_ref())?;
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
        let params: ImageboardParamsV1 = decode_cbor_exact(parameters.as_ref())?;
        params
            .verify()
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let mut current: Option<ImageboardStateV1> = if state.as_ref().is_empty() {
            None
        } else {
            check_size(state.as_ref(), MAX_IB_STATE_BYTES, "state")?;
            let st: ImageboardStateV1 = decode_cbor_exact(state.as_ref())?;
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
                check_size(bytes, MAX_IB_STATE_BYTES, "incoming state")?;
                let next: ImageboardStateV1 = decode_cbor_exact(bytes)?;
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
        check_size(&out, MAX_IB_STATE_BYTES, "encoded state")?;
        Ok(UpdateModification::valid(out.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        // Compact 8-byte summary digest so peers exchange state when hashes diverge.
        let mut sum = [0u8; 8];
        let mut acc = 0xcbf29ce484222325u64;
        for &b in state.as_ref() {
            acc ^= b as u64;
            acc = acc.wrapping_mul(0x100000001b3);
        }
        sum.copy_from_slice(&acc.to_le_bytes());
        Ok(StateSummary::from(sum.to_vec()))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let mine = Self::summarize_state(Parameters::from(Vec::new()), state.clone())?;
        if summary.as_ref() == mine.as_ref() {
            Ok(StateDelta::from(Vec::new()))
        } else {
            Ok(StateDelta::from(state.as_ref().to_vec()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_imageboard_core::{
        identity_key_set_id, AnonymityMode, BoardConfigV1, IbBoardStateV1, SigningKeySet,
        HYBRID_DEFAULT,
    };

    #[test]
    fn imageboard_contract_board_roundtrip() {
        let sk = SigningKeySet::from_seed(&[0x77; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let owner = identity_key_set_id(&vk);
        let salt = [3u8; 16];
        let params = ImageboardParamsV1::Board {
            protocol_version: fora_imageboard_core::PROTOCOL_VERSION,
            owner_founding: owner,
            salt,
            fork_of: None,
        };
        let cfg = BoardConfigV1 {
            slug: "general".into(),
            title: "General".into(),
            description: "Anything".into(),
            nsfw: false,
            max_threads: 100,
            bump_limit: 300,
            require_media_for_thread: false,
            anonymity_mode: AnonymityMode::PerThreadId,
            pow_bits_reply: 18,
            pow_bits_thread: 20,
            pow_bits_media: 20,
            quarantine_after_media: 30,
            freeze_after_media: 60,
            canary_window_days: 14,
            safety_mod_quorum: 1,
            safety_mods: Vec::new(),
            owner_stepped_down: false,
            fork_origin_scope: None,
        };
        let board = IbBoardStateV1::sign_new(owner, salt, None, cfg, 1000, vk, &sk).unwrap();
        let st = ImageboardStateV1::Board(board);
        let mut p_bytes = Vec::new();
        into_writer(&params, &mut p_bytes).unwrap();
        let mut s_bytes = Vec::new();
        into_writer(&st, &mut s_bytes).unwrap();
        let res = ImageboardContract::validate_state(
            Parameters::from(p_bytes),
            State::from(s_bytes),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(res, ValidateResult::Valid);
    }
}
