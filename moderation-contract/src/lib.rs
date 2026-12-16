//! A small per-board moderation feed.
//!
//! Reports used to rewrite the section page that holds the topic and were
//! broadcast to every reader of that page. This contract keeps reports and
//! their resolutions instead. The client verifies the reporter signature and
//! the resolver authority against the board before showing an entry.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_core::board_state::report_feed::{
    ModerationParametersV1, ReportFeedDeltaV1, ReportFeedStateV1, ReportFeedSummaryV1,
};
use fora_core::util::decode_cbor_exact;

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;
const MAX_STATE_BYTES: usize = 2 * 1024 * 1024;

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
struct ModerationContract;

#[contract(update_validates)]
impl ContractInterface for ModerationContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(ModerationParametersV1, parameters.as_ref())?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
        let feed = decode_exact!(ReportFeedStateV1, state.as_ref())?;
        feed.verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("moderation state does not verify: {error}"),
            })?;
        let mut canonical = Vec::new();
        into_writer(&feed, &mut canonical)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&canonical, MAX_STATE_BYTES, "canonical moderation state")?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = decode_exact!(ModerationParametersV1, parameters.as_ref())?;
        let has_existing = !state.as_ref().is_empty();
        let mut feed = if !has_existing {
            ReportFeedStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
            decode_exact!(ReportFeedStateV1, state.as_ref())?
        };
        let mut applied = false;
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "incoming moderation state")?;
                    // Additive, so creating or repairing the contract never
                    // drops entries written by another client.
                    let next = decode_exact!(ReportFeedStateV1, bytes.as_ref())?;
                    feed.apply_delta(
                        &params,
                        &ReportFeedDeltaV1 {
                            owner_keys: next.owner_keys,
                            reports: next.reports,
                            resolutions: next.resolutions,
                            ownership_transfers: next.ownership_transfers,
                            image_retirements: next.image_retirements,
                            warnings: next.warnings,
                            suspensions: next.suspensions,
                        },
                    )
                    .map_err(|error| ContractError::InvalidUpdateWithInfo {
                        reason: format!("moderation state does not verify: {error}"),
                    })?;
                    applied = true;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "moderation delta")?;
                    let delta = decode_exact!(ReportFeedDeltaV1, bytes.as_ref())?;
                    feed.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("moderation delta does not verify: {error}"),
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
                            "incoming moderation state",
                        )?;
                        let next = decode_exact!(ReportFeedStateV1, state_bytes.as_ref())?;
                        feed.apply_delta(
                            &params,
                            &ReportFeedDeltaV1 {
                                owner_keys: next.owner_keys,
                                reports: next.reports,
                                resolutions: next.resolutions,
                                ownership_transfers: next.ownership_transfers,
                                image_retirements: next.image_retirements,
                                warnings: next.warnings,
                                suspensions: next.suspensions,
                            },
                        )
                        .map_err(|error| ContractError::InvalidUpdateWithInfo {
                            reason: format!("moderation state does not verify: {error}"),
                        })?;
                        applied = true;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_STATE_BYTES, "moderation delta")?;
                        let delta = decode_exact!(ReportFeedDeltaV1, delta_bytes.as_ref())?;
                        feed.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("moderation delta does not verify: {error}"),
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
            feed.verify(&params)
                .map_err(|error| ContractError::InvalidUpdateWithInfo {
                    reason: format!("moderation state does not verify: {error}"),
                })?;
        }
        let mut updated = Vec::new();
        into_writer(&feed, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_STATE_BYTES, "updated moderation state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let _params = decode_exact!(ModerationParametersV1, parameters.as_ref())?;
        let feed = if state.as_ref().is_empty() {
            ReportFeedStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
            decode_exact!(ReportFeedStateV1, state.as_ref())?
        };
        let summary = feed.summarize();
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
        let _params = decode_exact!(ModerationParametersV1, parameters.as_ref())?;
        check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
        check_size(summary.as_ref(), MAX_STATE_BYTES, "moderation summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let feed = decode_exact!(ReportFeedStateV1, state.as_ref())?;
        let old_summary = if summary.as_ref().is_empty() {
            ReportFeedSummaryV1::default()
        } else {
            decode_exact!(ReportFeedSummaryV1, summary.as_ref())?
        };
        match feed.delta(&old_summary) {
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
pub extern "C" fn fora_moderation_contract_revision() -> u32 {
    fora_core::CONTRACT_REVISION
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::de::from_reader;
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::member_shards::{MemberProofV1, MemberShardEntryV1};
    use fora_core::board_state::message::MessageId;
    use fora_core::board_state::privacy::SealedBytes;
    use fora_core::board_state::reports::ReportReason;
    use fora_core::board_state::topics::{
        AuthorizedTopicReportResolutionV1, AuthorizedTopicReportV1, TopicReportResolutionV1,
        TopicReportV1,
    };
    use fora_core::crypto::ForaSigningKey;
    use fora_core::util::sign_struct;

    macro_rules! cbor {
        ($value:expr) => {{
            let mut out = Vec::new();
            into_writer($value, &mut out).unwrap();
            out
        }};
    }

    fn make_report(
        owner: &ForaSigningKey,
        topic: u8,
        reporter: &ForaSigningKey,
        generation: u64,
    ) -> AuthorizedTopicReportV1 {
        let owner_id = owner.member_id();
        let value = TopicReportV1 {
            topic_id: MessageId::from_bytes([topic; 32]),
            post_id: None,
            reporter: reporter.member_id(),
            reason: ReportReason::Spam,
            body: SealedBytes::public(b"Spam".to_vec()),
            created_at: 1_000 + generation as i64,
            generation,
        };
        let proof = if reporter.key_set_id() == owner.key_set_id() {
            None
        } else {
            Some(Box::new(MemberProofV1 {
                ownership_transfers: Vec::new(),
                membership: Some(Box::new(MemberShardEntryV1 {
                    member: AuthorizedMember::new(
                        Member {
                            owner_member_id: owner_id,
                            invited_by: owner_id,
                            member_vk: reporter.verifying_key(),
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
                })),
            }))
        };
        AuthorizedTopicReportV1 {
            signature: sign_struct(&value, reporter),
            report: value,
            signer_key: Some(reporter.verifying_key()),
            proof,
        }
    }

    fn make_resolution(
        topic: u8,
        reporter: &ForaSigningKey,
        resolver: &ForaSigningKey,
        generation: u64,
    ) -> AuthorizedTopicReportResolutionV1 {
        let value = TopicReportResolutionV1 {
            topic_id: MessageId::from_bytes([topic; 32]),
            post_id: None,
            reporter: reporter.member_id(),
            resolved_by: resolver.member_id(),
            created_at: 2_000 + generation as i64,
            generation,
        };
        AuthorizedTopicReportResolutionV1 {
            signature: sign_struct(&value, resolver),
            resolution: value,
            signer_key: Some(resolver.verifying_key()),
            authority: None,
            ownership_transfers: Vec::new(),
        }
    }

    #[test]
    fn summarize_and_get_state_delta_round_trip() {
        let reporter = ForaSigningKey::from_bytes(&[1u8; 32]);
        let resolver = ForaSigningKey::from_bytes(&[2u8; 32]);
        let params = Parameters::from(cbor!(&ModerationParametersV1 {
            owner: resolver.key_set_id(),
            section: Some(MessageId::from_bytes([9u8; 32])),
        }));

        let peer_a = ModerationContract::update_state(
            params.clone(),
            State::from(Vec::new()),
            vec![UpdateData::Delta(
                cbor!(&ReportFeedDeltaV1 {
                    owner_keys: Some(resolver.verifying_key()),
                    reports: vec![make_report(&resolver, 1, &reporter, 1)],
                    resolutions: Vec::new(),
                    ..Default::default()
                })
                .into(),
            )],
        )
        .unwrap()
        .new_state
        .unwrap();

        let peer_b = ModerationContract::update_state(
            params.clone(),
            peer_a.clone(),
            vec![UpdateData::Delta(
                cbor!(&ReportFeedDeltaV1 {
                    reports: vec![make_report(&resolver, 2, &reporter, 1)],
                    resolutions: vec![make_resolution(1, &reporter, &resolver, 1)],
                ..Default::default()
            })
                .into(),
            )],
        )
        .unwrap()
        .new_state
        .unwrap();

        let summary_a =
            ModerationContract::summarize_state(params.clone(), peer_a.clone()).unwrap();
        let delta_bytes =
            ModerationContract::get_state_delta(params.clone(), peer_b.clone(), summary_a).unwrap();
        let decoded_delta: ReportFeedDeltaV1 = from_reader(delta_bytes.as_ref()).unwrap();
        assert_eq!(decoded_delta.reports.len(), 1);
        assert_eq!(decoded_delta.resolutions.len(), 1);

        let synced_a = ModerationContract::update_state(
            params.clone(),
            peer_a,
            vec![UpdateData::Delta(delta_bytes)],
        )
        .unwrap()
        .new_state
        .unwrap();
        assert_eq!(synced_a.as_ref(), peer_b.as_ref());

        let summary_synced =
            ModerationContract::summarize_state(params.clone(), synced_a).unwrap();
        let empty_delta =
            ModerationContract::get_state_delta(params, peer_b, summary_synced).unwrap();
        assert!(empty_delta.as_ref().is_empty());
    }
}
