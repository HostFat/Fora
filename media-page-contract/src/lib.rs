//! Isolated content-addressed immutable Freenet media page contract (`fora-media-page-contract`).
//!
//! Serves directly via Freenet's `/v1/contract/web/<ID>/` HTTP gateway while cryptographically
//! guaranteeing on-contract that:
//! - The media payload matches `params.sha256` and a whitelisted safe image/video format;
//! - `index.html` matches the canonical verified viewer template byte-for-byte;
//! - Once created, the page is permanently immutable (`update_state` rejects any mutation).

use fora_media_page_core::{
    verify_canonical_media_page_state, MediaPageParamsV1, MAX_STATE_BYTES,
};
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};

#[allow(dead_code)]
struct MediaPageContract;

#[contract]
impl ContractInterface for MediaPageContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        let params = MediaPageParamsV1::from_bytes(parameters.as_ref())
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Err(ContractError::InvalidState);
        }
        verify_canonical_media_page_state(&params, state.as_ref())
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let params = MediaPageParamsV1::from_bytes(parameters.as_ref())
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;

        let current_bytes = state.as_ref();
        let has_current = !current_bytes.is_empty();
        if has_current {
            verify_canonical_media_page_state(&params, current_bytes)
                .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        }

        let mut chosen: Option<Vec<u8>> = None;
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
                if bytes.len() > MAX_STATE_BYTES {
                    return Err(ContractError::InvalidUpdateWithInfo {
                        reason: format!("incoming state exceeds {MAX_STATE_BYTES} bytes"),
                    });
                }
                if has_current {
                    if bytes == current_bytes {
                        continue;
                    }
                    return Err(ContractError::InvalidUpdateWithInfo {
                        reason: "Canonical media page is immutable once published".to_string(),
                    });
                }
                verify_canonical_media_page_state(&params, bytes)
                    .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
                if let Some(ref existing) = chosen {
                    if existing.as_slice() != bytes {
                        return Err(ContractError::InvalidUpdateWithInfo {
                            reason: "Conflicting canonical media page states".to_string(),
                        });
                    }
                } else {
                    chosen = Some(bytes.to_vec());
                }
            }
        }

        if has_current {
            return Ok(UpdateModification::valid(current_bytes.to_vec().into()));
        }
        match chosen {
            Some(valid) => Ok(UpdateModification::valid(valid.into())),
            None => Err(ContractError::InvalidUpdate),
        }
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
        let _ = MediaPageParamsV1::from_bytes(parameters.as_ref())
            .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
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
    use fora_media_page_core::build_canonical_media_page_state;

    #[test]
    fn contract_validates_enforces_immutability_and_deltas() {
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R', 1, 2, 3, 4]);
        let (params, state, _) = build_canonical_media_page_state(&png, false).unwrap();
        let p_bytes = params.to_bytes().to_vec();

        // Valid state passes
        assert_eq!(
            MediaPageContract::validate_state(
                Parameters::from(p_bytes.clone()),
                State::from(state.clone()),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );

        // Empty state rejected
        assert!(MediaPageContract::validate_state(
            Parameters::from(p_bytes.clone()),
            State::from(Vec::new()),
            RelatedContracts::default(),
        )
        .is_err());

        // Initial update from empty state succeeds
        let first = MediaPageContract::update_state(
            Parameters::from(p_bytes.clone()),
            State::from(Vec::new()),
            vec![UpdateData::State(state.clone().into())],
        )
        .unwrap();
        assert_eq!(first.new_state.unwrap().as_ref(), state.as_slice());

        // Idempotent replay succeeds
        let replay = MediaPageContract::update_state(
            Parameters::from(p_bytes.clone()),
            State::from(state.clone()),
            vec![UpdateData::State(state.clone().into())],
        )
        .unwrap();
        assert_eq!(replay.new_state.unwrap().as_ref(), state.as_slice());

        // Mutation attempt rejected
        let mut tampered = state.clone();
        *tampered.last_mut().unwrap() ^= 0xFF;
        assert!(MediaPageContract::update_state(
            Parameters::from(p_bytes.clone()),
            State::from(state.clone()),
            vec![UpdateData::State(tampered.into())],
        )
        .is_err());

        // Summary + delta convergence
        let summary = MediaPageContract::summarize_state(
            Parameters::from(p_bytes.clone()),
            State::from(state.clone()),
        )
        .unwrap();
        let empty_delta = MediaPageContract::get_state_delta(
            Parameters::from(p_bytes.clone()),
            State::from(state.clone()),
            summary,
        )
        .unwrap();
        assert!(empty_delta.as_ref().is_empty());

        let full_delta = MediaPageContract::get_state_delta(
            Parameters::from(p_bytes),
            State::from(state.clone()),
            StateSummary::from(Vec::new()),
        )
        .unwrap();
        assert_eq!(full_delta.as_ref(), state.as_slice());
    }
}
