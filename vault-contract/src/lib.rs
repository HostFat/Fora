//! Personal Encrypted Vault contract for Fora.
//!
//! Stores a single owner-signed, opaque ChaCha20-Poly1305 ciphertext snapshot
//! (padded to 4 KiB blocks, capped at 256 KiB), authenticated with
//! `HYBRID_DEFAULT` (`Ed25519 + ML-DSA-65`) and converged deterministically by
//! `(revision, updated_at_ms, blake3(ciphertext))`.

use ciborium::{de::from_reader, ser::into_writer};
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_vault_core::{
    VaultContractStateV1, VaultDeltaV1, VaultParametersV1, VaultSummaryV1, MAX_VAULT_STATE_BYTES,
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

#[allow(dead_code)]
struct VaultContract;

#[contract]
impl ContractInterface for VaultContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<VaultParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_VAULT_STATE_BYTES, "state")?;
        let vault = from_reader::<VaultContractStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        vault
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("vault state does not verify: {error}"),
            })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<VaultParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;

        let is_initial = state.as_ref().is_empty();
        let mut vault = if is_initial {
            VaultContractStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_VAULT_STATE_BYTES, "state")?;
            from_reader::<VaultContractStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };

        let apply_state =
            |vault: &mut VaultContractStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_VAULT_STATE_BYTES, "incoming state")?;
                let next = from_reader::<VaultContractStateV1, &[u8]>(bytes)
                    .map_err(|error| ContractError::Deser(error.to_string()))?;
                vault.merge_state(&params, &next).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("vault state does not verify: {error}"),
                    }
                })
            };
        let apply_delta =
            |vault: &mut VaultContractStateV1, bytes: &[u8]| -> Result<bool, ContractError> {
                if bytes.is_empty() {
                    return Ok(false);
                }
                check_size(bytes, MAX_VAULT_STATE_BYTES, "delta")?;
                let delta = from_reader::<VaultDeltaV1, &[u8]>(bytes)
                    .map_err(|error| ContractError::Deser(error.to_string()))?;
                vault.apply_delta(&params, &delta).map_err(|error| {
                    ContractError::InvalidUpdateWithInfo {
                        reason: format!("vault delta does not verify: {error}"),
                    }
                })
            };

        let mut replaced = false;
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    replaced |= apply_state(&mut vault, bytes.as_ref())?;
                }
                UpdateData::Delta(bytes) => {
                    replaced |= apply_delta(&mut vault, bytes.as_ref())?;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    replaced |= apply_state(&mut vault, state_bytes.as_ref())?;
                    replaced |= apply_delta(&mut vault, delta_bytes.as_ref())?;
                }
                _ => {}
            }
        }

        // `merge_state` / `apply_delta` already verified the newly installed
        // snapshot; only verify when the previous state remained in place.
        if !replaced && !is_initial {
            vault
                .verify(&params)
                .map_err(|error| ContractError::InvalidUpdateWithInfo {
                    reason: format!("vault state does not verify: {error}"),
                })?;
        }
        let mut encoded = Vec::new();
        into_writer(&vault, &mut encoded)
            .map_err(|error| ContractError::Other(error.to_string()))?;
        check_size(&encoded, MAX_VAULT_STATE_BYTES, "merged state")?;
        Ok(UpdateModification::valid(encoded.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<VaultParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;

        let summary = if state.as_ref().is_empty() {
            VaultSummaryV1::default()
        } else {
            check_size(state.as_ref(), MAX_VAULT_STATE_BYTES, "state")?;
            let vault = from_reader::<VaultContractStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?;
            vault.summary()
        };
        let mut encoded = Vec::new();
        into_writer(&summary, &mut encoded)
            .map_err(|error| ContractError::Other(error.to_string()))?;
        Ok(StateSummary::from(encoded))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<VaultParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;

        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_VAULT_STATE_BYTES, "state")?;
        let vault = from_reader::<VaultContractStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        let remote_summary = if summary.as_ref().is_empty() {
            VaultSummaryV1::default()
        } else {
            check_size(summary.as_ref(), MAX_VAULT_STATE_BYTES, "summary")?;
            from_reader::<VaultSummaryV1, &[u8]>(summary.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        let Some(delta) = vault.delta_against(&remote_summary) else {
            return Ok(StateDelta::from(Vec::new()));
        };
        let mut encoded = Vec::new();
        into_writer(&delta, &mut encoded)
            .map_err(|error| ContractError::Other(error.to_string()))?;
        Ok(StateDelta::from(encoded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_vault_core::{vault_signing_key_set, VaultStateV1};

    fn cbor<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        into_writer(v, &mut out).unwrap();
        out
    }

    #[test]
    fn contract_interface_validates_merges_and_produces_deltas() {
        let master = [0x33u8; 32];
        let sk = vault_signing_key_set(&master);
        let params = VaultParametersV1::from_master_seed(&master);
        let params_bytes = Parameters::from(cbor(&params));

        let snap1 =
            VaultStateV1::new_signed(&sk, 1, 10_000, [1u8; 12], vec![0xaa; 4096]).unwrap();
        let state1 = VaultContractStateV1 {
            snapshot: Some(snap1),
        };
        let state1_bytes = State::from(cbor(&state1));

        assert_eq!(
            VaultContract::validate_state(
                params_bytes.clone(),
                state1_bytes.clone(),
                RelatedContracts::default()
            )
            .unwrap(),
            ValidateResult::Valid
        );

        let snap2 =
            VaultStateV1::new_signed(&sk, 2, 20_000, [2u8; 12], vec![0xbb; 4096]).unwrap();
        let delta2 = VaultDeltaV1 {
            snapshot: snap2.clone(),
        };
        let delta2_bytes = StateDelta::from(cbor(&delta2));

        let updated = VaultContract::update_state(
            params_bytes.clone(),
            state1_bytes.clone(),
            vec![UpdateData::Delta(delta2_bytes)],
        )
        .unwrap();
        let merged_bytes = updated.new_state.expect("new state");
        let merged: VaultContractStateV1 = from_reader(merged_bytes.as_ref()).unwrap();
        assert_eq!(merged.snapshot.as_ref().unwrap().revision, 2);

        // Summary of state1 produces delta2 when compared against merged state
        let sum1 = VaultContract::summarize_state(params_bytes.clone(), state1_bytes).unwrap();
        let computed_delta =
            VaultContract::get_state_delta(params_bytes.clone(), merged_bytes.clone(), sum1)
                .unwrap();
        assert!(!computed_delta.as_ref().is_empty());

        // Same summary produces empty delta
        let sum2 =
            VaultContract::summarize_state(params_bytes.clone(), merged_bytes.clone()).unwrap();
        let empty_delta =
            VaultContract::get_state_delta(params_bytes.clone(), merged_bytes, sum2).unwrap();
        assert!(empty_delta.as_ref().is_empty());

        // Tampered existing state must be rejected by update_state before encoding.
        let mut tampered = state1;
        tampered.snapshot.as_mut().unwrap().ciphertext[0] ^= 0xff;
        assert!(VaultContract::update_state(
            params_bytes,
            State::from(cbor(&tampered)),
            Vec::new(),
        )
        .is_err());
    }
}
