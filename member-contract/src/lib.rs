//! Deterministic member-directory shard contract.
//!
//! Each board splits its member list across `MEMBER_SHARD_COUNT` contracts
//! addressed by `MemberShardParametersV1 { owner, bucket }`. Every entry
//! carries its invite chain or invite token so the contract verifies incoming
//! deltas without fetching the parent board or the other shards.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_core::board_state::member_shards::{
    MemberShardDeltaV1, MemberShardParametersV1, MemberShardStateV1, MemberShardSummaryV1,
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

#[allow(dead_code)]
struct MemberShardContract;

#[contract(update_validates)]
impl ContractInterface for MemberShardContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(MemberShardParametersV1, parameters.as_ref())?;
        params.verify().map_err(|error| ContractError::InvalidUpdateWithInfo {
            reason: format!("member shard parameters do not verify: {error}"),
        })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "member shard state")?;
        let shard = decode_exact!(MemberShardStateV1, state.as_ref())?;
        shard
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("member shard state does not verify: {error}"),
            })?;
        let mut canonical = Vec::new();
        into_writer(&shard, &mut canonical)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&canonical, MAX_STATE_BYTES, "canonical member shard state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(MemberShardParametersV1, parameters.as_ref())?;
        params.verify().map_err(|error| ContractError::InvalidUpdateWithInfo {
            reason: format!("member shard parameters do not verify: {error}"),
        })?;
        let has_existing = !state.as_ref().is_empty();
        let mut shard = if !has_existing {
            MemberShardStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "member shard state")?;
            decode_exact!(MemberShardStateV1, state.as_ref())?
        };
        let mut applied = false;
        for item in data {
            match item {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "incoming member shard state")?;
                    let incoming = decode_exact!(MemberShardStateV1, bytes.as_ref())?;
                    let delta = MemberShardDeltaV1 {
                        owner_keys: incoming.owner_keys,
                        entries: incoming.entries,
                        ownership_transfers: incoming.ownership_transfers,
                        board_config: incoming.board_config,
                        grandfathered_ids: incoming.grandfathered_ids,
                    };
                    shard.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("member shard state merge failed: {error}"),
                        }
                    })?;
                    applied = true;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "member shard delta")?;
                    let delta = decode_exact!(MemberShardDeltaV1, bytes.as_ref())?;
                    shard.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("member shard delta does not verify: {error}"),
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
                            "incoming member shard state",
                        )?;
                        let incoming = decode_exact!(MemberShardStateV1, state_bytes.as_ref())?;
                        let delta = MemberShardDeltaV1 {
                            owner_keys: incoming.owner_keys,
                            entries: incoming.entries,
                            ownership_transfers: incoming.ownership_transfers,
                            board_config: incoming.board_config,
                            grandfathered_ids: incoming.grandfathered_ids,
                        };
                        shard.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("member shard state merge failed: {error}"),
                            }
                        })?;
                        applied = true;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_STATE_BYTES, "member shard delta")?;
                        let delta = decode_exact!(MemberShardDeltaV1, delta_bytes.as_ref())?;
                        shard.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("member shard delta does not verify: {error}"),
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
                .map_err(|error| ContractError::InvalidUpdateWithInfo {
                    reason: format!("member shard state does not verify: {error}"),
                })?;
        }
        let mut updated = Vec::new();
        into_writer(&shard, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_STATE_BYTES, "updated member shard state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(MemberShardParametersV1, parameters.as_ref())?;
        params.verify().map_err(|error| ContractError::InvalidUpdateWithInfo {
            reason: format!("member shard parameters do not verify: {error}"),
        })?;
        let shard = if state.as_ref().is_empty() {
            MemberShardStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "member shard state")?;
            decode_exact!(MemberShardStateV1, state.as_ref())?
        };
        let summary = shard.summarize();
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(MemberShardParametersV1, parameters.as_ref())?;
        params.verify().map_err(|error| ContractError::InvalidUpdateWithInfo {
            reason: format!("member shard parameters do not verify: {error}"),
        })?;
        check_size(state.as_ref(), MAX_STATE_BYTES, "member shard state")?;
        check_size(summary.as_ref(), MAX_STATE_BYTES, "member shard summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let shard = decode_exact!(MemberShardStateV1, state.as_ref())?;
        let old_summary = if summary.as_ref().is_empty() {
            MemberShardSummaryV1::default()
        } else {
            decode_exact!(MemberShardSummaryV1, summary.as_ref())?
        };
        match shard.delta(&old_summary) {
            Some(delta) => {
                let mut bytes = Vec::new();
                into_writer(&delta, &mut bytes)
                    .map_err(|error| ContractError::Deser(error.to_string()))?;
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

#[no_mangle]
pub extern "C" fn fora_member_contract_revision() -> u32 {
    fora_core::CONTRACT_REVISION
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::de::from_reader;
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::member_shards::{member_shard_bucket, MemberShardEntryV1};
    use fora_core::crypto::ForaSigningKey;

    macro_rules! cbor {
        ($value:expr) => {{
            let mut out = Vec::new();
            into_writer($value, &mut out).unwrap();
            out
        }};
    }

    fn key_for_bucket(target: u16, mut seed: u64) -> (ForaSigningKey, u64) {
        loop {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&seed.to_le_bytes());
            let key = ForaSigningKey::from_bytes(&bytes);
            if member_shard_bucket(&key.member_id()) == target {
                return (key, seed + 1);
            }
            seed += 1;
        }
    }

    fn owner_entry(owner: &ForaSigningKey, member_sk: &ForaSigningKey) -> MemberShardEntryV1 {
        let owner_id = owner.member_id();
        MemberShardEntryV1 {
            member: AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: member_sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                owner,
            ),
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
            grandfathered_proof: None,
        }
    }

    #[test]
    fn summarize_delta_and_state_and_delta_round_trip() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params_val = MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: 0,
            page: 0,
        };
        let params = Parameters::from(cbor!(&params_val));

        let (k1, next) = key_for_bucket(0, 1);
        let (k2, next) = key_for_bucket(0, next);
        let (k3, _) = key_for_bucket(0, next);
        let e1 = owner_entry(&owner, &k1);
        let e2 = owner_entry(&owner, &k2);
        let e3 = owner_entry(&owner, &k3);

        let peer_a = MemberShardContract::update_state(
            params.clone(),
            State::from(Vec::new()),
            vec![UpdateData::Delta(
                cbor!(&MemberShardDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![e1.clone()],
                    ..Default::default()
                })
                .into(),
            )],
        )
        .unwrap()
        .new_state
        .unwrap();
        assert_eq!(
            MemberShardContract::validate_state(params.clone(), peer_a.clone(), Default::default())
                .unwrap(),
            ValidateResult::Valid
        );

        let peer_b = MemberShardContract::update_state(
            params.clone(),
            peer_a.clone(),
            vec![UpdateData::StateAndDelta {
                state: cbor!(&MemberShardStateV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![e2],
                    ..Default::default()
                })
                .into(),
                delta: cbor!(&MemberShardDeltaV1 {
                    owner_keys: None,
                    entries: vec![e3],
                    ..Default::default()
                })
                .into(),
            }],
        )
        .unwrap()
        .new_state
        .unwrap();

        let summary_a =
            MemberShardContract::summarize_state(params.clone(), peer_a.clone()).unwrap();
        let delta_bytes =
            MemberShardContract::get_state_delta(params.clone(), peer_b.clone(), summary_a)
                .unwrap();
        let decoded_delta: MemberShardDeltaV1 = from_reader(delta_bytes.as_ref()).unwrap();
        assert_eq!(decoded_delta.entries.len(), 2);

        let synced_a = MemberShardContract::update_state(
            params.clone(),
            peer_a,
            vec![UpdateData::Delta(delta_bytes)],
        )
        .unwrap()
        .new_state
        .unwrap();
        assert_eq!(synced_a.as_ref(), peer_b.as_ref());

        let summary_synced = MemberShardContract::summarize_state(params.clone(), synced_a).unwrap();
        let empty_delta =
            MemberShardContract::get_state_delta(params, peer_b, summary_synced).unwrap();
        assert!(empty_delta.as_ref().is_empty());
    }

    #[test]
    fn oversized_payloads_are_rejected_before_cbor_decode() {
        let oversized_params = Parameters::from(vec![0u8; MAX_PARAMETERS_BYTES + 1]);
        assert!(MemberShardContract::validate_state(
            oversized_params,
            State::from(Vec::new()),
            RelatedContracts::default(),
        )
        .is_err());

        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = Parameters::from(cbor!(&MemberShardParametersV1 {
            owner: owner.key_set_id(),
            bucket: 0,
            page: 0,
        }));
        let oversized_state = State::from(vec![0u8; MAX_STATE_BYTES + 1]);
        assert!(MemberShardContract::validate_state(
            params.clone(),
            oversized_state.clone(),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(MemberShardContract::summarize_state(params.clone(), oversized_state).is_err());
        assert!(MemberShardContract::update_state(
            params.clone(),
            State::from(Vec::new()),
            vec![UpdateData::Delta(vec![0u8; MAX_STATE_BYTES + 1].into())],
        )
        .is_err());
        assert!(MemberShardContract::get_state_delta(
            params,
            State::from(Vec::new()),
            StateSummary::from(vec![0u8; MAX_STATE_BYTES + 1]),
        )
        .is_err());
    }
}
