//! Deterministic 32-shard per-board secret distribution contract.
//!
//! Stores private board ECIES blobs, restricted-category ECIES blobs, and
//! post-quantum ML-KEM-768 keys/sealed sets partitioned by
//! `SecretShardParametersV1 { owner, bucket }`, keeping the root `fora-contract`
//! compact (<= 1 MiB) even for large private communities with key rotations.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_core::board_state::secret_shards::{
    SecretShardDeltaV1, SecretShardParametersV1, SecretShardStateV1, SecretShardSummaryV1,
};
use fora_core::util::decode_cbor_exact;

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;
const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;

fn check_size(bytes: &[u8], max: usize, label: &str) -> Result<(), ContractError> {
    if bytes.len() > max {
        return Err(ContractError::Deser(format!(
            "{label} payload too large ({} bytes > {max} byte limit)",
            bytes.len()
        )));
    }
    Ok(())
}

macro_rules! decode_exact {
    ($ty:ty, $bytes:expr) => {
        decode_cbor_exact::<$ty>($bytes).map_err(ContractError::Deser)
    };
}

fn state_into_delta(next: SecretShardStateV1) -> SecretShardDeltaV1 {
    SecretShardDeltaV1 {
        owner_keys: next.owner_keys,
        ownership_transfers: next.ownership_transfers,
        board_versions: next.board_versions,
        board_secrets: next.board_secrets,
        category_secrets: next.category_secrets,
        pq_member_keys: next.pq_member_keys,
        pq_secrets: next.pq_secrets,
    }
}

#[allow(dead_code)]
struct SecretContract;

#[contract(update_validates)]
impl ContractInterface for SecretContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(SecretShardParametersV1, parameters.as_ref())?;
        params
            .verify()
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("secret shard parameters do not verify: {e}"),
            })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "secret shard state")?;
        let shard = decode_exact!(SecretShardStateV1, state.as_ref())?;
        shard
            .verify(&params)
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("secret shard state does not verify: {e}"),
            })?;
        let mut canonical = Vec::new();
        into_writer(&shard, &mut canonical).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&canonical, MAX_STATE_BYTES, "canonical secret shard state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(SecretShardParametersV1, parameters.as_ref())?;
        params
            .verify()
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("secret shard parameters do not verify: {e}"),
            })?;
        let has_existing = !state.as_ref().is_empty();
        let mut shard = if !has_existing {
            SecretShardStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "secret shard state")?;
            decode_exact!(SecretShardStateV1, state.as_ref())?
        };
        let mut applied = false;
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "incoming secret shard state")?;
                    let next = decode_exact!(SecretShardStateV1, bytes.as_ref())?;
                    shard
                        .apply_delta(&params, &state_into_delta(next))
                        .map_err(|e| ContractError::InvalidUpdateWithInfo {
                            reason: format!("secret shard state does not verify: {e}"),
                        })?;
                    applied = true;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "secret shard delta")?;
                    let delta = decode_exact!(SecretShardDeltaV1, bytes.as_ref())?;
                    shard.apply_delta(&params, &delta).map_err(|e| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("secret shard delta does not verify: {e}"),
                        }
                    })?;
                    applied = true;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        check_size(
                            state_bytes.as_ref(),
                            MAX_STATE_BYTES,
                            "incoming secret shard state",
                        )?;
                        let next = decode_exact!(SecretShardStateV1, state_bytes.as_ref())?;
                        shard
                            .apply_delta(&params, &state_into_delta(next))
                            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                                reason: format!("secret shard state does not verify: {e}"),
                            })?;
                        applied = true;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_STATE_BYTES, "secret shard delta")?;
                        let delta = decode_exact!(SecretShardDeltaV1, delta_bytes.as_ref())?;
                        shard.apply_delta(&params, &delta).map_err(|e| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("secret shard delta does not verify: {e}"),
                            }
                        })?;
                        applied = true;
                    }
                }
                _ => {}
            }
        }
        if !applied {
            if !has_existing {
                return Ok(UpdateModification::valid(Vec::new().into()));
            }
            shard
                .verify(&params)
                .map_err(|e| ContractError::InvalidUpdateWithInfo {
                    reason: format!("secret shard state does not verify: {e}"),
                })?;
        }
        let mut updated = Vec::new();
        into_writer(&shard, &mut updated).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&updated, MAX_STATE_BYTES, "updated secret shard state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(SecretShardParametersV1, parameters.as_ref())?;
        params
            .verify()
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("secret shard parameters do not verify: {e}"),
            })?;
        let shard = if state.as_ref().is_empty() {
            SecretShardStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "secret shard state")?;
            decode_exact!(SecretShardStateV1, state.as_ref())?
        };
        let mut bytes = Vec::new();
        into_writer(&shard.summarize(), &mut bytes)
            .map_err(|e| ContractError::Deser(e.to_string()))?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(SecretShardParametersV1, parameters.as_ref())?;
        params
            .verify()
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("secret shard parameters do not verify: {e}"),
            })?;
        check_size(state.as_ref(), MAX_STATE_BYTES, "secret shard state")?;
        check_size(summary.as_ref(), MAX_STATE_BYTES, "secret shard summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let shard = decode_exact!(SecretShardStateV1, state.as_ref())?;
        let summary = if summary.as_ref().is_empty() {
            SecretShardSummaryV1::default()
        } else {
            decode_exact!(SecretShardSummaryV1, summary.as_ref())?
        };
        match shard.delta(&summary) {
            Some(delta) => {
                let mut bytes = Vec::new();
                into_writer(&delta, &mut bytes)
                    .map_err(|e| ContractError::Deser(e.to_string()))?;
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

#[no_mangle]
pub extern "C" fn fora_secret_contract_revision() -> u32 {
    fora_core::CONTRACT_REVISION
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::board_state::privacy::BoardCipherSpec;
    use fora_core::board_state::secret::{
        AuthorizedEncryptedSecretForMember, AuthorizedSecretVersionRecord,
        EncryptedSecretForMemberV1, SecretVersionRecordV1,
    };
    use fora_core::board_state::secret_shards::secret_shard_bucket;
    use fora_core::crypto::ForaSigningKey;
    use std::time::SystemTime;

    fn encode<T: serde::Serialize>(v: &T) -> Vec<u8> {
        let mut out = Vec::new();
        into_writer(v, &mut out).unwrap();
        out
    }

    #[test]
    fn secret_contract_validates_updates_and_serves_incremental_delta() {
        let owner = ForaSigningKey::from_bytes(&[55u8; 32]);
        let owner_id = owner.member_id();
        let bucket = secret_shard_bucket(&owner_id);
        let params = SecretShardParametersV1 {
            owner: owner.key_set_id(),
            bucket,
        };
        let params_bytes = encode(&params);

        let v1 = AuthorizedSecretVersionRecord::new(
            SecretVersionRecordV1 {
                version: 1,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: SystemTime::UNIX_EPOCH,
                category_id: None,
            },
            &owner,
        );
        let b1 = AuthorizedEncryptedSecretForMember::new(
            EncryptedSecretForMemberV1 {
                member_id: owner_id,
                secret_version: 1,
                ciphertext: vec![1, 2, 3, 4],
                nonce: [7u8; 12],
                sender_ephemeral_public_key: [8u8; 32],
                provider: owner_id,
                category_id: None,
            },
            &owner,
        );
        let delta1 = SecretShardDeltaV1 {
            owner_keys: Some(owner.verifying_key()),
            board_versions: vec![v1],
            board_secrets: vec![b1],
            ..Default::default()
        };

        let updated = SecretContract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(Vec::new()),
            vec![UpdateData::Delta(StateDelta::from(encode(&delta1)))],
        )
        .expect("update");
        let state_bytes = updated.new_state.expect("new state");
        assert_eq!(
            SecretContract::validate_state(
                Parameters::from(params_bytes.clone()),
                State::from(state_bytes.as_ref().to_vec()),
                RelatedContracts::default(),
            )
            .expect("validate"),
            ValidateResult::Valid
        );

        let summary = SecretContract::summarize_state(
            Parameters::from(params_bytes.clone()),
            State::from(state_bytes.as_ref().to_vec()),
        )
        .expect("summary");
        let empty = SecretContract::get_state_delta(
            Parameters::from(params_bytes),
            State::from(state_bytes.as_ref().to_vec()),
            summary,
        )
        .expect("empty delta");
        assert!(empty.as_ref().is_empty());
    }
}
