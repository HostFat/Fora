//! Personal per-member DM inbox contract.
//!
//! Each member's public verifying key defines an independent inbox contract
//! completely outside the board state. Senders deposit ECIES-encrypted DM
//! invite envelopes; only the recipient can decrypt them and dismiss entries.

use ciborium::{de::from_reader, ser::into_writer};
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_core::dm_inbox::{
    DmInboxDeltaV1, DmInboxParametersV1, DmInboxStateV1, DmInboxSummaryV1,
    MAX_DM_INBOX_STATE_BYTES,
};

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;

fn check_size(bytes: &[u8], limit: usize, label: &str) -> Result<(), ContractError> {
    if bytes.len() > limit {
        return Err(ContractError::InvalidUpdateWithInfo {
            reason: format!("{label} exceeds {limit} bytes"),
        });
    }
    Ok(())
}

#[allow(dead_code)]
struct DmInboxContract;

#[contract]
impl ContractInterface for DmInboxContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
        let inbox = from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        inbox
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("dm inbox state does not verify: {error}"),
            })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let mut inbox = if state.as_ref().is_empty() {
            DmInboxStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
            from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_DM_INBOX_STATE_BYTES, "incoming state")?;
                    let next = from_reader::<DmInboxStateV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    inbox
                        .apply_delta(
                            &params,
                            &DmInboxDeltaV1 {
                                recipient_keys: next.recipient_keys,
                                entries: next.entries,
                                dismissed: next.dismissed,
                                policy: next.policy,
                            },
                        )
                        .map_err(|error| ContractError::InvalidUpdateWithInfo {
                            reason: format!("dm inbox state does not verify: {error}"),
                        })?;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_DM_INBOX_STATE_BYTES, "delta")?;
                    let delta = from_reader::<DmInboxDeltaV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    inbox.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("dm inbox delta does not verify: {error}"),
                        }
                    })?;
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        check_size(
                            state_bytes.as_ref(),
                            MAX_DM_INBOX_STATE_BYTES,
                            "incoming state",
                        )?;
                        let next = from_reader::<DmInboxStateV1, &[u8]>(state_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        inbox
                            .apply_delta(
                                &params,
                                &DmInboxDeltaV1 {
                                    recipient_keys: next.recipient_keys,
                                    entries: next.entries,
                                    dismissed: next.dismissed,
                                    policy: next.policy,
                                },
                            )
                            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                                reason: format!("dm inbox state does not verify: {error}"),
                            })?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_DM_INBOX_STATE_BYTES, "delta")?;
                        let delta = from_reader::<DmInboxDeltaV1, &[u8]>(delta_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        inbox.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("dm inbox delta does not verify: {error}"),
                            }
                        })?;
                    }
                }
                _ => {}
            }
        }
        inbox
            .verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("dm inbox state does not verify: {error}"),
            })?;
        let mut updated = Vec::new();
        into_writer(&inbox, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_DM_INBOX_STATE_BYTES, "updated state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        let inbox = if state.as_ref().is_empty() {
            DmInboxStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
            from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        let summary = inbox.summarize();
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&bytes, MAX_DM_INBOX_STATE_BYTES, "summary")?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<DmInboxParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        params
            .verify()
            .map_err(|error| ContractError::InvalidUpdateWithInfo { reason: error })?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        check_size(state.as_ref(), MAX_DM_INBOX_STATE_BYTES, "state")?;
        let inbox = from_reader::<DmInboxStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        let old_summary = if summary.as_ref().is_empty() {
            DmInboxSummaryV1::default()
        } else {
            check_size(summary.as_ref(), MAX_DM_INBOX_STATE_BYTES, "summary")?;
            from_reader::<DmInboxSummaryV1, &[u8]>(summary.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        match inbox.delta(&old_summary) {
            Some(delta) => {
                let mut bytes = Vec::new();
                into_writer(&delta, &mut bytes)
                    .map_err(|error| ContractError::Deser(error.to_string()))?;
                check_size(&bytes, MAX_DM_INBOX_STATE_BYTES, "delta")?;
                Ok(StateDelta::from(bytes))
            }
            None => Ok(StateDelta::from(Vec::new())),
        }
    }
}

#[no_mangle]
pub extern "C" fn dm_inbox_contract_revision() -> u32 {
    3
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::crypto::ForaSigningKey;
    use fora_core::dm_inbox::{
        derive_board_commitment_tag, DmInboxEntryV1, DmInboxPolicyV1,
    };

    fn encode<T: serde::Serialize>(val: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        into_writer(val, &mut bytes).expect("cbor");
        bytes
    }

    #[test]
    fn contract_enforces_size_limits_and_fixpoint() {
        assert_eq!(dm_inbox_contract_revision(), 3);
        let recipient_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let sender_a = ForaSigningKey::from_bytes(&[2u8; 32]);
        let sender_b = ForaSigningKey::from_bytes(&[3u8; 32]);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());
        let params_bytes = encode(&params);

        // Oversized raw parameters / state / summary / delta rejected before CBOR decode.
        assert!(DmInboxContract::validate_state(
            Parameters::from(vec![0u8; MAX_PARAMETERS_BYTES + 1]),
            State::from(Vec::new()),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(DmInboxContract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(vec![0u8; MAX_DM_INBOX_STATE_BYTES + 1]),
            RelatedContracts::default(),
        )
        .is_err());
        assert!(DmInboxContract::summarize_state(
            Parameters::from(vec![0u8; MAX_PARAMETERS_BYTES + 1]),
            State::from(Vec::new()),
        )
        .is_err());

        let e1 = DmInboxEntryV1::new(
            &params.recipient_id,
            [0u8; 32],
            &sender_a,
            1_000,
            [1u8; 32],
            [1u8; 12],
            vec![1, 2, 3],
        );
        let e2 = DmInboxEntryV1::new(
            &params.recipient_id,
            [0u8; 32],
            &sender_b,
            2_000,
            [2u8; 32],
            [2u8; 12],
            vec![4, 5, 6],
        );

        let delta = DmInboxDeltaV1 {
            recipient_keys: None,
            entries: vec![e1.clone(), e2.clone()],
            dismissed: Vec::new(),
            policy: None,
        };
        let mod_res = DmInboxContract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(Vec::new()),
            vec![UpdateData::Delta(StateDelta::from(encode(&delta)))],
        )
        .expect("update_state succeeds");
        let new_state = mod_res.new_state.expect("new_state");

        assert_eq!(
            DmInboxContract::validate_state(
                Parameters::from(params_bytes.clone()),
                new_state.clone(),
                RelatedContracts::default(),
            )
            .expect("canonical validates"),
            ValidateResult::Valid
        );

        // Non-canonical order rejected by validate_state.
        let non_canonical = DmInboxStateV1 {
            recipient_keys: None,
            entries: vec![e1, e2], // ascending instead of descending!
            dismissed: Vec::new(),
            policy: None,
        };
        assert!(DmInboxContract::validate_state(
            Parameters::from(params_bytes.clone()),
            State::from(encode(&non_canonical)),
            RelatedContracts::default(),
        )
        .is_err());

        // Synced summary produces empty delta.
        let summary = DmInboxContract::summarize_state(
            Parameters::from(params_bytes.clone()),
            new_state.clone(),
        )
        .expect("summarize");
        let empty_delta = DmInboxContract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            new_state.clone(),
            summary,
        )
        .expect("delta");
        assert!(empty_delta.as_ref().is_empty());

        // Oversized summary rejected.
        assert!(DmInboxContract::get_state_delta(
            Parameters::from(params_bytes),
            new_state,
            StateSummary::from(vec![0u8; MAX_DM_INBOX_STATE_BYTES + 1]),
        )
        .is_err());
    }

    #[test]
    fn contract_enforces_blind_board_commitment_policy_and_converges() {
        let recipient_sk = ForaSigningKey::from_bytes(&[11u8; 32]);
        let sender_member = ForaSigningKey::from_bytes(&[12u8; 32]);
        let sender_outsider = ForaSigningKey::from_bytes(&[13u8; 32]);
        let attacker_sk = ForaSigningKey::from_bytes(&[14u8; 32]);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());
        let params_bytes = encode(&params);

        let board_secret = [0x55u8; 32];
        let wrong_secret = [0x66u8; 32];
        let tag = derive_board_commitment_tag(&board_secret, &params.recipient_id);
        let policy = DmInboxPolicyV1::new(&recipient_sk, 1, true, vec![tag]);

        let valid_entry = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            [0u8; 32],
            &sender_member,
            2_000,
            [1u8; 32],
            [1u8; 12],
            vec![10, 20, 30],
            Some(&board_secret),
        );
        let unproved_entry = DmInboxEntryV1::new(
            &params.recipient_id,
            [0u8; 32],
            &sender_outsider,
            1_000,
            [2u8; 32],
            [2u8; 12],
            vec![40, 50, 60],
        );
        let wrong_board_entry = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            [0u8; 32],
            &sender_outsider,
            3_000,
            [3u8; 32],
            [3u8; 12],
            vec![70, 80, 90],
            Some(&wrong_secret),
        );

        // Start from an open inbox state containing an unproved entry.
        let open_state_res = DmInboxContract::update_state(
            Parameters::from(params_bytes.clone()),
            State::from(Vec::new()),
            vec![UpdateData::Delta(StateDelta::from(encode(
                &DmInboxDeltaV1 {
                    recipient_keys: None,
                    entries: vec![unproved_entry.clone()],
                    dismissed: Vec::new(),
                    policy: None,
                },
            )))],
        )
        .expect("open state update succeeds");
        let open_state = open_state_res.new_state.expect("open state");

        // Apply private-only policy + valid & wrong-board entries.
        let locked_res = DmInboxContract::update_state(
            Parameters::from(params_bytes.clone()),
            open_state.clone(),
            vec![UpdateData::Delta(StateDelta::from(encode(
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: vec![valid_entry.clone(), wrong_board_entry.clone()],
                    dismissed: Vec::new(),
                    policy: Some(policy.clone()),
                },
            )))],
        )
        .expect("locked policy update succeeds");
        let locked_state = locked_res.new_state.expect("locked state");

        assert_eq!(
            DmInboxContract::validate_state(
                Parameters::from(params_bytes.clone()),
                locked_state.clone(),
                RelatedContracts::default(),
            )
            .expect("locked state validates"),
            ValidateResult::Valid
        );
        let decoded: DmInboxStateV1 =
            from_reader(locked_state.as_ref()).expect("decode locked state");
        assert_eq!(decoded.policy, Some(policy.clone()));
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.entries[0].id, valid_entry.id);

        // Merging the old open state (as UpdateData::State) into locked_state succeeds
        // and keeps only the valid proved entry (total merge + fixpoint).
        let merged_res = DmInboxContract::update_state(
            Parameters::from(params_bytes.clone()),
            locked_state.clone(),
            vec![UpdateData::State(open_state.clone())],
        )
        .expect("total merge with old open state succeeds");
        let merged_state = merged_res.new_state.expect("merged state");
        let decoded_merged: DmInboxStateV1 =
            from_reader(merged_state.as_ref()).expect("decode merged state");
        assert_eq!(decoded_merged, decoded);

        // Merging locked_state (as UpdateData::State) into open_state converges identically!
        let reverse_res = DmInboxContract::update_state(
            Parameters::from(params_bytes.clone()),
            open_state.clone(),
            vec![UpdateData::State(locked_state.clone())],
        )
        .expect("reverse merge succeeds");
        let reverse_state = reverse_res.new_state.expect("reverse state");
        let decoded_reverse: DmInboxStateV1 =
            from_reader(reverse_state.as_ref()).expect("decode reverse state");
        assert_eq!(decoded_reverse, decoded);

        // Delta from locked_state to open_state summary delivers the signed policy.
        let open_summary = DmInboxContract::summarize_state(
            Parameters::from(params_bytes.clone()),
            open_state,
        )
        .expect("open summary");
        let delta_bytes = DmInboxContract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            locked_state.clone(),
            open_summary,
        )
        .expect("delta");
        let delta: DmInboxDeltaV1 =
            from_reader(delta_bytes.as_ref()).expect("decode policy delta");
        assert_eq!(delta.policy, Some(policy.clone()));
        assert_eq!(delta.recipient_keys, Some(recipient_sk.verifying_key()));

        // Synced summary yields empty delta.
        let locked_summary = DmInboxContract::summarize_state(
            Parameters::from(params_bytes.clone()),
            locked_state.clone(),
        )
        .expect("locked summary");
        let empty_delta = DmInboxContract::get_state_delta(
            Parameters::from(params_bytes.clone()),
            locked_state.clone(),
            locked_summary,
        )
        .expect("empty delta");
        assert!(empty_delta.as_ref().is_empty());

        // Forged policy signed by attacker is rejected.
        let forged_policy = DmInboxPolicyV1::new(&attacker_sk, 2, false, Vec::new());
        assert!(DmInboxContract::update_state(
            Parameters::from(params_bytes.clone()),
            locked_state.clone(),
            vec![UpdateData::Delta(StateDelta::from(encode(
                &DmInboxDeltaV1 {
                    recipient_keys: None,
                    entries: Vec::new(),
                    dismissed: Vec::new(),
                    policy: Some(forged_policy),
                },
            )))],
        )
        .is_err());

        // Fixpoint: state with private-only policy + unproved entry rejected by validate_state.
        let invalid_state = DmInboxStateV1 {
            recipient_keys: Some(recipient_sk.verifying_key()),
            entries: vec![unproved_entry],
            dismissed: Vec::new(),
            policy: Some(policy),
        };
        assert!(DmInboxContract::validate_state(
            Parameters::from(params_bytes),
            State::from(encode(&invalid_state)),
            RelatedContracts::default(),
        )
        .is_err());
    }
}
