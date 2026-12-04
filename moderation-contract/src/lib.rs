//! A small per-board moderation feed.
//!
//! Reports used to rewrite the section page that holds the topic and were
//! broadcast to every reader of that page. This contract keeps reports and
//! their resolutions instead. The client verifies the reporter signature and
//! the resolver authority against the board before showing an entry.

use ciborium::{de::from_reader, ser::into_writer};
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_core::board_state::report_feed::{
    ModerationParametersV1, ReportFeedDeltaV1, ReportFeedStateV1, ReportFeedSummaryV1,
};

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

#[allow(dead_code)]
struct ModerationContract;

#[contract]
impl ContractInterface for ModerationContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<ModerationParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        if state.as_ref().is_empty() {
            return Ok(ValidateResult::Valid);
        }
        check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
        let feed = from_reader::<ReportFeedStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        feed.verify(&params)
            .map_err(|error| ContractError::InvalidUpdateWithInfo {
                reason: format!("moderation state does not verify: {error}"),
            })?;
        Ok(ValidateResult::Valid)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let params = from_reader::<ModerationParametersV1, &[u8]>(parameters.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        let mut feed = if state.as_ref().is_empty() {
            ReportFeedStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
            from_reader::<ReportFeedStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        for update in data {
            match update {
                UpdateData::State(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "incoming moderation state")?;
                    // Additive, so creating or repairing the contract never
                    // drops entries written by another client.
                    let next = from_reader::<ReportFeedStateV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    feed.apply_delta(
                        &params,
                        &ReportFeedDeltaV1 {
                            owner_keys: next.owner_keys,
                            reports: next.reports,
                            resolutions: next.resolutions,
                            ownership_transfers: next.ownership_transfers,
                            transfer_admins: next.transfer_admins,
                            image_retirements: next.image_retirements,
                            warnings: next.warnings,
                            suspensions: next.suspensions,
                        },
                    )
                    .map_err(|error| ContractError::InvalidUpdateWithInfo {
                        reason: format!("moderation state does not verify: {error}"),
                    })?;
                }
                UpdateData::Delta(bytes) => {
                    if bytes.as_ref().is_empty() {
                        continue;
                    }
                    check_size(bytes.as_ref(), MAX_STATE_BYTES, "moderation delta")?;
                    let delta = from_reader::<ReportFeedDeltaV1, &[u8]>(bytes.as_ref())
                        .map_err(|error| ContractError::Deser(error.to_string()))?;
                    feed.apply_delta(&params, &delta).map_err(|error| {
                        ContractError::InvalidUpdateWithInfo {
                            reason: format!("moderation delta does not verify: {error}"),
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
                            MAX_STATE_BYTES,
                            "incoming moderation state",
                        )?;
                        let next = from_reader::<ReportFeedStateV1, &[u8]>(state_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        feed.apply_delta(
                            &params,
                            &ReportFeedDeltaV1 {
                                owner_keys: next.owner_keys,
                                reports: next.reports,
                                resolutions: next.resolutions,
                                ownership_transfers: next.ownership_transfers,
                                transfer_admins: next.transfer_admins,
                                image_retirements: next.image_retirements,
                                warnings: next.warnings,
                                suspensions: next.suspensions,
                            },
                        )
                        .map_err(|error| ContractError::InvalidUpdateWithInfo {
                            reason: format!("moderation state does not verify: {error}"),
                        })?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        check_size(delta_bytes.as_ref(), MAX_STATE_BYTES, "moderation delta")?;
                        let delta = from_reader::<ReportFeedDeltaV1, &[u8]>(delta_bytes.as_ref())
                            .map_err(|error| ContractError::Deser(error.to_string()))?;
                        feed.apply_delta(&params, &delta).map_err(|error| {
                            ContractError::InvalidUpdateWithInfo {
                                reason: format!("moderation delta does not verify: {error}"),
                            }
                        })?;
                    }
                }
                _ => {}
            }
        }
        let mut updated = Vec::new();
        into_writer(&feed, &mut updated)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        check_size(&updated, MAX_STATE_BYTES, "updated moderation state")?;
        Ok(UpdateModification::valid(updated.into()))
    }

    fn summarize_state(
        _parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        let feed = if state.as_ref().is_empty() {
            ReportFeedStateV1::default()
        } else {
            check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
            from_reader::<ReportFeedStateV1, &[u8]>(state.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
        };
        let summary = feed.summarize();
        let mut bytes = Vec::new();
        into_writer(&summary, &mut bytes)
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        Ok(StateSummary::from(bytes))
    }

    fn get_state_delta(
        _parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(state.as_ref(), MAX_STATE_BYTES, "moderation state")?;
        check_size(summary.as_ref(), MAX_STATE_BYTES, "moderation summary")?;
        if state.as_ref().is_empty() {
            return Ok(StateDelta::from(Vec::new()));
        }
        let feed = from_reader::<ReportFeedStateV1, &[u8]>(state.as_ref())
            .map_err(|error| ContractError::Deser(error.to_string()))?;
        let old_summary = if summary.as_ref().is_empty() {
            ReportFeedSummaryV1::default()
        } else {
            from_reader::<ReportFeedSummaryV1, &[u8]>(summary.as_ref())
                .map_err(|error| ContractError::Deser(error.to_string()))?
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
                transfer_admins: Vec::new(),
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
                    transfer_admins: Vec::new(),
                    board_config: None,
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
            transfer_admins: Vec::new(),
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
