//! Contract for one image payload.
//!
//! The state holds the bytes or the signed proof that they were retired. The
//! parameters fix the content hash and the keys allowed to retire it, so the
//! contract key identifies the content and its kill switch.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::*;
use fora_blob_core::{
    canonical_blob_hash, merge_states, BlobParametersV1, BlobStateV1, MAX_BLOB_STATE_BYTES,
};
use serde::{Deserialize, Serialize};

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;
const MAX_SUMMARY_BYTES: usize = 4 * 1024;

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
    let value: T =
        ciborium::de::from_reader(&mut cursor).map_err(|e| ContractError::Deser(e.to_string()))?;
    if !cursor.is_empty() {
        return Err(ContractError::Deser(format!(
            "trailing {} bytes after CBOR value",
            cursor.len()
        )));
    }
    Ok(value)
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
struct BlobSummary {
    sha256: [u8; 32],
    retired: bool,
    #[serde(default)]
    state_hash: [u8; 32],
}

#[allow(dead_code)]
struct Contract;

#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters: BlobParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_BLOB_STATE_BYTES, "state")?;
        let state: BlobStateV1 = decode_cbor_exact(state.as_ref())?;
        state
            .validate(&parameters)
            .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
        let mut canonical = Vec::new();
        into_writer(&state, &mut canonical).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&canonical, MAX_BLOB_STATE_BYTES, "state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters: BlobParametersV1 = decode_cbor_exact(parameters.as_ref())?;

        let mut current: Option<BlobStateV1> = if state.as_ref().is_empty() {
            None
        } else {
            check_size(state.as_ref(), MAX_BLOB_STATE_BYTES, "state")?;
            Some(decode_cbor_exact::<BlobStateV1>(state.as_ref())?)
        };
        let mut validated = false;

        for update in data {
            let mut apply_incoming = |bytes: &[u8], label: &str| -> Result<(), ContractError> {
                if bytes.is_empty() {
                    return Ok(());
                }
                check_size(bytes, MAX_BLOB_STATE_BYTES, label)?;
                let incoming: BlobStateV1 = decode_cbor_exact(bytes)?;
                current = Some(match current.take() {
                    None => {
                        validated = false;
                        incoming
                    }
                    Some(existing) => {
                        let merged = merge_states(&existing, &incoming, &parameters)
                            .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
                        validated = true;
                        merged
                    }
                });
                Ok(())
            };
            match update {
                UpdateData::State(new_state) => {
                    apply_incoming(new_state.as_ref(), "incoming state")?
                }
                UpdateData::Delta(delta) => apply_incoming(delta.as_ref(), "delta")?,
                UpdateData::StateAndDelta { state, delta } => {
                    apply_incoming(state.as_ref(), "incoming state")?;
                    apply_incoming(delta.as_ref(), "delta")?;
                }
                _ => {}
            }
        }

        let Some(state) = current else {
            return Ok(UpdateModification::valid(Vec::new().into()));
        };
        if !validated {
            state
                .validate(&parameters)
                .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
        }
        let mut bytes = Vec::new();
        into_writer(&state, &mut bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&bytes, MAX_BLOB_STATE_BYTES, "updated state")?;
        Ok(UpdateModification::valid(bytes.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters: BlobParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        if state.as_ref().is_empty() {
            return Ok(StateSummary::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_BLOB_STATE_BYTES, "state")?;
        let state: BlobStateV1 = decode_cbor_exact(state.as_ref())?;
        let summary = BlobSummary {
            sha256: parameters.sha256,
            retired: state.retired,
            state_hash: canonical_blob_hash(&state).map_err(ContractError::Deser)?,
        };
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&bytes, MAX_SUMMARY_BYTES, "summary")?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let parameters: BlobParametersV1 = decode_cbor_exact(parameters.as_ref())?;
        check_size(summary.as_ref(), MAX_SUMMARY_BYTES, "summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_BLOB_STATE_BYTES, "state")?;
        let state: BlobStateV1 = decode_cbor_exact(state.as_ref())?;
        let current = BlobSummary {
            sha256: parameters.sha256,
            retired: state.retired,
            state_hash: canonical_blob_hash(&state).map_err(ContractError::Deser)?,
        };
        let known = if summary.as_ref().is_empty() {
            None
        } else {
            Some(decode_cbor_exact::<BlobSummary>(summary.as_ref())?)
        };
        if known.as_ref().is_some_and(|k| {
            k.sha256 == current.sha256
                && ((k.retired && !state.retired)
                    || (k.retired == state.retired
                        && k.state_hash != [0u8; 32]
                        && k.state_hash <= current.state_hash))
        }) {
            return Ok(StateDelta::from(Vec::new()));
        }
        let mut bytes = Vec::new();
        into_writer(&state, &mut bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
        check_size(&bytes, MAX_BLOB_STATE_BYTES, "delta")?;
        Ok(StateDelta::from(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_blob_core::{
        board_owner_key_set_id, sha256, uploader_key_set_id, AlgId, SigningKeySet, VerifyingKeySet,
        HYBRID_DEFAULT,
    };

    const OWNER_ALGS: &[AlgId] = &[
        AlgId::ED25519,
        AlgId::ML_DSA_65,
        AlgId::SLH_DSA_SHA2_128S,
    ];

    fn encode<T: Serialize>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        into_writer(value, &mut bytes).expect("cbor serialize");
        bytes
    }

    fn fixture() -> (
        BlobParametersV1,
        Vec<u8>,
        BlobStateV1,
        VerifyingKeySet,
        SigningKeySet,
    ) {
        let uploader = SigningKeySet::from_seed(&[1u8; 32], HYBRID_DEFAULT).expect("uploader sk");
        let uploader_vks = uploader.verifying_keys();
        let founding_vks = SigningKeySet::from_seed(&[2u8; 32], OWNER_ALGS)
            .expect("founding sk")
            .verifying_keys();
        let current_vks = SigningKeySet::from_seed(&[3u8; 32], OWNER_ALGS)
            .expect("current sk")
            .verifying_keys();
        let payload = b"hello blob".to_vec();
        let params = BlobParametersV1::new(
            sha256(&payload),
            uploader_key_set_id(&uploader_vks),
            board_owner_key_set_id(&founding_vks),
            board_owner_key_set_id(&current_vks),
        );
        let state = BlobStateV1::live(&params, "image/png".to_string(), 16, 16, payload)
            .sign_live(&params, &uploader)
            .expect("sign_live");
        let params_bytes = encode(&params);
        (params, params_bytes, state, uploader_vks, uploader)
    }

    #[test]
    fn rejects_oversized_raw_payloads() {
        let (_params, params_bytes, state, _uploader_vks, _uploader) = fixture();
        let state_bytes = encode(&state);

        let huge_params = vec![0u8; MAX_PARAMETERS_BYTES + 1];
        assert!(Contract::validate_state(
            Parameters::from(huge_params.clone()),
            State::from(Vec::new()),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(Contract::summarize_state(
            Parameters::from(huge_params),
            State::from(Vec::new()),
        )
        .is_err());

        let huge_state = vec![0u8; MAX_BLOB_STATE_BYTES + 1];
        assert!(Contract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(huge_state.clone()),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(Contract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(Vec::new()),
            vec![UpdateData::Delta(StateDelta::from(huge_state))],
        )
        .is_err());

        let huge_summary = vec![0u8; MAX_SUMMARY_BYTES + 1];
        assert!(Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(state_bytes),
            StateSummary::from(huge_summary.clone()),
        )
        .is_err());
        // Oversized summary rejected even when local state is empty.
        assert!(Contract::get_state_delta(
            Parameters::from(params_bytes),
            State::from(Vec::new()),
            StateSummary::from(huge_summary),
        )
        .is_err());
    }

    #[test]
    fn retired_tampering_rejected_and_delta_empty_when_synced() {
        let (params, params_bytes, state, uploader_vks, uploader) = fixture();
        let live_bytes = encode(&state);
        assert_eq!(
            Contract::validate_state(
                Parameters::from(params_bytes.clone()),
                State::from(live_bytes.clone()),
                RelatedContracts::default(),
            )
            .expect("valid live"),
            ValidateResult::Valid
        );

        let retired = state
            .retire(&params, uploader_vks, &uploader)
            .expect("retire");
        let mut tampered_retired = retired.clone();
        tampered_retired.mime = "image/png".to_string();
        assert!(Contract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(encode(&tampered_retired)),
            RelatedContracts::default(),
        )
        .is_err());

        let retired_bytes = encode(&retired);
        let updated = Contract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(live_bytes.clone()),
            vec![UpdateData::State(State::from(retired_bytes.clone()))],
        )
        .expect("update to retired");
        let new_state = updated.new_state.expect("new state");

        let summary = Contract::summarize_state(
            Parameters::from(params_bytes.clone()),
            new_state.clone(),
        )
        .expect("summarize");
        let delta = Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            new_state,
            summary.clone(),
        )
        .expect("delta");
        assert!(delta.as_ref().is_empty());

        // A live node seeing a peer summary that is already retired must return
        // an empty delta rather than resending live blob bytes.
        let live_to_retired_delta = Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(live_bytes.clone()),
            summary,
        )
        .expect("delta from live to retired peer");
        assert!(live_to_retired_delta.as_ref().is_empty());

        // A legacy summary with zero state_hash must NOT suppress delta (#41).
        let zero_hash_summary = encode(&BlobSummary {
            sha256: params.sha256,
            retired: false,
            state_hash: [0u8; 32],
        });
        let delta_for_zero = Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(live_bytes.clone()),
            StateSummary::from(zero_hash_summary),
        )
        .expect("delta for zero state_hash");
        assert!(
            !delta_for_zero.as_ref().is_empty(),
            "zero state_hash summary must not suppress delta"
        );

        // A peer summary claiming retired=true for a DIFFERENT sha256 must NOT suppress delta (#41).
        let wrong_sha_retired = encode(&BlobSummary {
            sha256: [0xEE; 32],
            retired: true,
            state_hash: [1u8; 32],
        });
        let delta_for_wrong_sha = Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(live_bytes),
            StateSummary::from(wrong_sha_retired),
        )
        .expect("delta for wrong sha256");
        assert!(
            !delta_for_wrong_sha.as_ref().is_empty(),
            "retired summary with mismatched sha256 must not suppress delta"
        );

        // Trailing bytes after CBOR state must be rejected.
        let mut trailing = retired_bytes;
        trailing.push(0x00);
        assert!(Contract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(trailing),
            RelatedContracts::default(),
        )
        .is_err());

        // When two distinct valid retired states exist, the losing (higher state_hash)
        // peer must emit an empty delta toward the winning (lower state_hash) peer.
        let founding_sk = SigningKeySet::from_seed(&[2u8; 32], HYBRID_DEFAULT).expect("founding");
        let founding_vks = SigningKeySet::from_seed(&[2u8; 32], OWNER_ALGS)
            .expect("founding full")
            .verifying_keys();
        let retired_owner = state
            .retire(&params, founding_vks, &founding_sk)
            .expect("owner retire");
        let h_uploader = canonical_blob_hash(&retired).expect("hash");
        let h_owner = canonical_blob_hash(&retired_owner).expect("hash");
        assert_ne!(h_uploader, h_owner);
        let (winner, loser) = if h_uploader < h_owner {
            (retired, retired_owner)
        } else {
            (retired_owner, retired)
        };
        let winner_summary = Contract::summarize_state(
            Parameters::from(params_bytes.clone()),
            State::from(encode(&winner)),
        )
        .expect("winner summary");
        let loser_summary = Contract::summarize_state(
            Parameters::from(params_bytes.clone()),
            State::from(encode(&loser)),
        )
        .expect("loser summary");

        let loser_to_winner = Contract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            State::from(encode(&loser)),
            winner_summary,
        )
        .expect("loser to winner delta");
        assert!(
            loser_to_winner.as_ref().is_empty(),
            "losing peer with higher state_hash must emit empty delta"
        );
        let winner_to_loser = Contract::get_state_delta(
            Parameters::from(params_bytes),
            State::from(encode(&winner)),
            loser_summary,
        )
        .expect("winner to loser delta");
        assert!(
            !winner_to_loser.as_ref().is_empty(),
            "winning peer with lower state_hash must emit delta"
        );
    }

    #[test]
    fn full_one_mib_incompressible_blob_passes_validate_state() {
        let uploader = SigningKeySet::from_seed(&[11u8; 32], HYBRID_DEFAULT).expect("uploader sk");
        let uploader_vks = uploader.verifying_keys();
        let founding_vks = SigningKeySet::from_seed(&[12u8; 32], OWNER_ALGS)
            .expect("founding sk")
            .verifying_keys();
        let current_vks = SigningKeySet::from_seed(&[13u8; 32], OWNER_ALGS)
            .expect("current sk")
            .verifying_keys();

        let mut x: u64 = 0xD1B5_4A32_D192_ED03;
        let payload: Vec<u8> = (0..fora_blob_core::MAX_BLOB_BYTES)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xff) as u8
            })
            .collect();
        let params = BlobParametersV1::new(
            sha256(&payload),
            uploader_key_set_id(&uploader_vks),
            board_owner_key_set_id(&founding_vks),
            board_owner_key_set_id(&current_vks),
        );
        let state = BlobStateV1::live(&params, "image/png".to_string(), 1024, 1024, payload)
            .sign_live(&params, &uploader)
            .expect("sign_live");
        let params_bytes = encode(&params);
        let state_bytes = encode(&state);
        assert!(
            state_bytes.len() <= MAX_BLOB_STATE_BYTES,
            "encoded 1 MiB blob ({} bytes) must be <= MAX_BLOB_STATE_BYTES ({MAX_BLOB_STATE_BYTES})",
            state_bytes.len()
        );
        assert_eq!(
            Contract::validate_state(
                Parameters::from(params_bytes),
                State::from(state_bytes),
                RelatedContracts::default(),
            )
            .expect("1 MiB blob passes validate_state"),
            ValidateResult::Valid
        );
    }
}
