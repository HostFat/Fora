//! Unified compact contract for section topic pages (`page == 0` and `page > 0`).
//!
//! Every page of a section uses [`SectionPageStateV1`] (capped at 2 MiB):
//! - `page == 0` (the section manifest page): holds the owner/admin-signed page
//!   header, page 0's topic entries, the signed extra page list (`topic_pages`),
//!   and section-wide topic flags (`flags`, covering topics on any page).
//! - `page > 0` (extra topic page): holds only its signed header, topic entries,
//!   optional seal, and (while unsealed) deduplicated author certificates.
//! - Once full, any page (`page >= 0`) can be sealed with
//!   [`AuthorizedSectionPageSealV1`], dropping duplicated author/invite/role
//!   records and verifying entries with 1 Ed25519 signature + 1 BLAKE3 digest.
//!   On page 0, `topic_pages` and `flags` remain updatable after sealing.

use ciborium::ser::into_writer;
use freenet_stdlib::prelude::{
    contract, ContractError, ContractInterface, Parameters, RelatedContracts, State, StateDelta,
    StateSummary, UpdateData, UpdateModification, ValidateResult,
};
use fora_core::board_state::section_pages::{
    SectionPageDeltaV1, SectionPageStateV1, SectionPageSummaryV1,
};
use fora_core::board_state::sections::SectionParametersV1;
use fora_core::util::decode_cbor_exact;

const MAX_PARAMETERS_BYTES: usize = 64 * 1024;
const MAX_COMPACT_PAGE_BYTES: usize = 2 * 1024 * 1024;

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

fn validate_compact_page(
    section_params: &SectionParametersV1,
    bytes: &[u8],
) -> Result<ValidateResult, ContractError> {
    check_size(bytes, MAX_COMPACT_PAGE_BYTES, "compact page state")?;
    let page_state = decode_exact!(SectionPageStateV1, bytes)?;
    page_state
        .verify(section_params)
        .map_err(|e| ContractError::InvalidUpdateWithInfo {
            reason: format!("Section page verification failed: {e}"),
        })?;
    let mut normalized = page_state.clone();
    normalized.sort();
    if normalized != page_state {
        return Err(ContractError::InvalidUpdateWithInfo {
            reason: "Section page state is not canonically sorted".to_string(),
        });
    }
    let mut canonical = Vec::new();
    into_writer(&page_state, &mut canonical).map_err(|e| ContractError::Deser(e.to_string()))?;
    check_size(&canonical, MAX_COMPACT_PAGE_BYTES, "canonical compact page state")?;
    Ok(ValidateResult::Valid)
}

fn update_compact_page(
    section_params: &SectionParametersV1,
    state: State<'static>,
    data: Vec<UpdateData<'static>>,
) -> Result<UpdateModification<'static>, ContractError> {
    let has_existing = !state.as_ref().is_empty();
    let mut page_state = if !has_existing {
        SectionPageStateV1::default()
    } else {
        check_size(state.as_ref(), MAX_COMPACT_PAGE_BYTES, "compact page state")?;
        decode_exact!(SectionPageStateV1, state.as_ref())?
    };

    let mut applied = false;
    for update in data {
        match update {
            UpdateData::State(new_state) => {
                if new_state.as_ref().is_empty() {
                    continue;
                }
                check_size(
                    new_state.as_ref(),
                    MAX_COMPACT_PAGE_BYTES,
                    "incoming compact page state",
                )?;
                let incoming = decode_exact!(SectionPageStateV1, new_state.as_ref())?;
                page_state
                    .merge(section_params, &incoming)
                    .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
                applied = true;
            }
            UpdateData::Delta(d) => {
                if d.as_ref().is_empty() {
                    continue;
                }
                check_size(d.as_ref(), MAX_COMPACT_PAGE_BYTES, "compact page delta")?;
                let delta = decode_exact!(SectionPageDeltaV1, d.as_ref())?;
                page_state
                    .apply_delta(section_params, &delta)
                    .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
                applied = true;
            }
            UpdateData::StateAndDelta { state, delta } => {
                if !state.as_ref().is_empty() {
                    check_size(
                        state.as_ref(),
                        MAX_COMPACT_PAGE_BYTES,
                        "incoming compact page state",
                    )?;
                    let incoming = decode_exact!(SectionPageStateV1, state.as_ref())?;
                    page_state
                        .merge(section_params, &incoming)
                        .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
                    applied = true;
                }
                if !delta.as_ref().is_empty() {
                    check_size(delta.as_ref(), MAX_COMPACT_PAGE_BYTES, "compact page delta")?;
                    let delta = decode_exact!(SectionPageDeltaV1, delta.as_ref())?;
                    page_state
                        .apply_delta(section_params, &delta)
                        .map_err(|e| ContractError::InvalidUpdateWithInfo { reason: e })?;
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
        page_state
            .verify(section_params)
            .map_err(|e| ContractError::InvalidUpdateWithInfo {
                reason: format!("Section page verification failed: {e}"),
            })?;
    }

    page_state.sort();
    let mut updated_state = vec![];
    into_writer(&page_state, &mut updated_state)
        .map_err(|e| ContractError::Deser(e.to_string()))?;
    check_size(&updated_state, MAX_COMPACT_PAGE_BYTES, "updated compact page state")?;
    Ok(UpdateModification::valid(updated_state.into()))
}

fn summarize_compact_page(state: &[u8]) -> Result<StateSummary<'static>, ContractError> {
    if state.is_empty() {
        return Ok(StateSummary::from(vec![]));
    }
    check_size(state, MAX_COMPACT_PAGE_BYTES, "compact page state")?;
    let page_state = decode_exact!(SectionPageStateV1, state)?;
    let summary = page_state.summarize();
    let mut bytes = vec![];
    into_writer(&summary, &mut bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
    Ok(StateSummary::from(bytes))
}

fn delta_compact_page(
    state: &[u8],
    summary: &[u8],
) -> Result<StateDelta<'static>, ContractError> {
    check_size(state, MAX_COMPACT_PAGE_BYTES, "compact page state")?;
    check_size(summary, MAX_COMPACT_PAGE_BYTES, "compact page summary")?;
    if state.is_empty() {
        return Ok(StateDelta::from(vec![]));
    }
    let page_state = decode_exact!(SectionPageStateV1, state)?;
    let peer_summary = if summary.is_empty() {
        SectionPageSummaryV1::default()
    } else {
        decode_exact!(SectionPageSummaryV1, summary)?
    };
    match page_state.delta(&peer_summary) {
        Some(delta) => {
            let mut bytes = vec![];
            into_writer(&delta, &mut bytes).map_err(|e| ContractError::Deser(e.to_string()))?;
            Ok(StateDelta::from(bytes))
        }
        None => Ok(StateDelta::from(vec![])),
    }
}

#[allow(dead_code)]
struct SectionContract;

#[contract(update_validates)]
impl ContractInterface for SectionContract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let section_params = decode_exact!(SectionParametersV1, parameters.as_ref())?;
        let bytes = state.as_ref();
        if bytes.is_empty() {
            return Ok(ValidateResult::Valid);
        }
        validate_compact_page(&section_params, bytes)
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let section_params = decode_exact!(SectionParametersV1, parameters.as_ref())?;
        update_compact_page(&section_params, state, data)
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let _section_params = decode_exact!(SectionParametersV1, parameters.as_ref())?;
        let state = state.as_ref();
        if state.is_empty() {
            return Ok(StateSummary::from(vec![]));
        }
        summarize_compact_page(state)
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        check_size(parameters.as_ref(), MAX_PARAMETERS_BYTES, "parameters")?;
        let _section_params = decode_exact!(SectionParametersV1, parameters.as_ref())?;
        delta_compact_page(state.as_ref(), summary.as_ref())
    }
}

#[no_mangle]
pub extern "C" fn fora_section_contract_revision() -> u32 {
    fora_core::CONTRACT_REVISION
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::de::from_reader;
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::message::MessageId;
    use fora_core::board_state::pages::{AuthorizedTopicPageListV1, TopicPageListV1};
    use fora_core::board_state::privacy::SealedBytes;
    use fora_core::board_state::section_pages::{
        AuthorizedSectionPageHeaderV1, AuthorizedSectionPageSealV1, SectionPageHeaderV1,
    };
    use fora_core::board_state::topics::{
        AuthorizedTopicEntryV1, AuthorizedTopicFlagV1, TopicEntryV1, TopicFlagKind, TopicFlagV1,
    };
    use fora_core::crypto::ForaSigningKey;
    use fora_core::util::sign_struct;

    fn cbor<T: serde::Serialize>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        into_writer(value, &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn compact_page_contract_round_trip_and_seal() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let alice = ForaSigningKey::from_bytes(&[2u8; 32]);
        let owner_id = owner.member_id();
        let section = MessageId::from_bytes([0x44u8; 32]);
        let params = SectionParametersV1 {
            owner: owner.key_set_id(),
            section,
            page: 1,
        };
        let params_bytes = Parameters::from(cbor(&params));

        let init = SectionPageStateV1 {
            owner_keys: Some(owner.verifying_key()),
            header: Some(AuthorizedSectionPageHeaderV1::new(
                SectionPageHeaderV1 {
                    board: owner.key_set_id(),
                    section,
                    section_chain: vec![section],
                    page: 1,
                    page_size: 2,
                    allowed_roles: Vec::new(),
                    created_at: 1_000,
                },
                &owner,
            )),
            ..Default::default()
        };
        let init_bytes = State::from(cbor(&init));
        assert_eq!(
            SectionContract::validate_state(
                params_bytes.clone(),
                init_bytes.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );

        let alice_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: alice.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        );
        let topic1 = AuthorizedTopicEntryV1::new(
            TopicEntryV1 {
                topic_id: MessageId::from_bytes([0x10u8; 32]),
                part: 0,
                protocol_version: 1,
                author: alice.member_id(),
                section: Some(section),
                section_chain: vec![section],
                title: SealedBytes::public(b"Hello".to_vec()),
                preview: SealedBytes::public(b"World".to_vec()),
                header_hash: [0x11u8; 32],
                created_at: 2_000,
                generation: 1,
            },
            &alice,
        );
        let delta = SectionPageDeltaV1 {
            authors: vec![alice_member],
            entries: vec![topic1.clone()],
            ..Default::default()
        };
        let mod1 = SectionContract::update_state(
            params_bytes.clone(),
            init_bytes.clone(),
            vec![UpdateData::Delta(cbor(&delta).into())],
        )
        .unwrap();
        let after1 = mod1.new_state.expect("new state after topic 1");
        assert_eq!(
            SectionContract::validate_state(
                params_bytes.clone(),
                after1.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );

        // Seal the page via delta and verify authors are compacted away.
        let seal =
            AuthorizedSectionPageSealV1::new(&params, &[topic1], &owner, 3_000).unwrap();
        let mod2 = SectionContract::update_state(
            params_bytes.clone(),
            after1.clone(),
            vec![UpdateData::Delta(
                cbor(&SectionPageDeltaV1 {
                    seal: Some(seal),
                    ..Default::default()
                })
                .into(),
            )],
        )
        .unwrap();
        let sealed_bytes = mod2.new_state.expect("sealed state");
        assert_eq!(
            SectionContract::validate_state(
                params_bytes.clone(),
                sealed_bytes.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );
        let decoded: SectionPageStateV1 = from_reader(sealed_bytes.as_ref()).unwrap();
        assert!(decoded.is_sealed());
        assert!(decoded.authors.is_empty());

        // Incremental sync: peer on `init` catches up to `sealed_bytes` in one delta.
        let peer_summary =
            SectionContract::summarize_state(params_bytes.clone(), init_bytes.clone()).unwrap();
        let sync_delta = SectionContract::get_state_delta(
            params_bytes.clone(),
            sealed_bytes.clone(),
            peer_summary,
        )
        .unwrap();
        assert!(!sync_delta.as_ref().is_empty());
        let mod3 = SectionContract::update_state(
            params_bytes.clone(),
            init_bytes,
            vec![UpdateData::Delta(sync_delta)],
        )
        .unwrap();
        let synced_bytes = mod3.new_state.expect("synced state");
        let synced_summary =
            SectionContract::summarize_state(params_bytes.clone(), synced_bytes).unwrap();
        let empty_delta = SectionContract::get_state_delta(
            params_bytes,
            sealed_bytes,
            synced_summary,
        )
        .unwrap();
        assert!(empty_delta.as_ref().is_empty());
    }

    #[test]
    fn page_zero_manifest_round_trip_with_topic_pages_and_flags() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let alice = ForaSigningKey::from_bytes(&[2u8; 32]);
        let owner_id = owner.member_id();
        let section = MessageId::from_bytes([0x44u8; 32]);
        let params = SectionParametersV1 {
            owner: owner.key_set_id(),
            section,
            page: 0,
        };
        let params_bytes = Parameters::from(cbor(&params));

        let init = SectionPageStateV1 {
            owner_keys: Some(owner.verifying_key()),
            header: Some(AuthorizedSectionPageHeaderV1::new(
                SectionPageHeaderV1 {
                    board: owner.key_set_id(),
                    section,
                    section_chain: vec![section],
                    page: 0,
                    page_size: 150,
                    allowed_roles: Vec::new(),
                    created_at: 1_000,
                },
                &owner,
            )),
            topic_pages: TopicPageListV1(Some(AuthorizedTopicPageListV1::new(
                section,
                Vec::new(),
                150,
                &owner,
                1_000,
            ))),
            ..Default::default()
        };
        let init_bytes = State::from(cbor(&init));
        assert_eq!(
            SectionContract::validate_state(
                params_bytes.clone(),
                init_bytes.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );

        let alice_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: alice.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        );
        let topic_id = MessageId::from_bytes([0x10u8; 32]);
        let topic1 = AuthorizedTopicEntryV1::new(
            TopicEntryV1 {
                topic_id,
                part: 0,
                protocol_version: 1,
                author: alice.member_id(),
                section: Some(section),
                section_chain: vec![section],
                title: SealedBytes::public(b"First topic".to_vec()),
                preview: SealedBytes::public(b"Preview".to_vec()),
                header_hash: [0x11u8; 32],
                created_at: 2_000,
                generation: 1,
            },
            &alice,
        );
        let flag_val = TopicFlagV1 {
            topic_id,
            kind: TopicFlagKind::Pinned,
            value: true,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain: vec![section],
            generation: 1,
            created_at: 2_500,
        };
        let pin = AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag_val, &owner),
            flag: flag_val,
            signer: Some(owner_id),
            signer_key: Some(owner.verifying_key()),
            authority: None,
            proof: None,
        };
        let pages_v2 = AuthorizedTopicPageListV1::new(section, vec![1], 150, &owner, 3_000);
        let delta = SectionPageDeltaV1 {
            authors: vec![alice_member],
            entries: vec![topic1],
            topic_pages: Some(pages_v2),
            flags: vec![pin],
            ..Default::default()
        };
        let mod1 = SectionContract::update_state(
            params_bytes.clone(),
            init_bytes.clone(),
            vec![UpdateData::Delta(cbor(&delta).into())],
        )
        .unwrap();
        let after1 = mod1.new_state.expect("updated page 0");
        assert_eq!(
            SectionContract::validate_state(
                params_bytes.clone(),
                after1.clone(),
                RelatedContracts::default(),
            )
            .unwrap(),
            ValidateResult::Valid
        );
        let decoded: SectionPageStateV1 = from_reader(after1.as_ref()).unwrap();
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.flags.len(), 1);
        assert_eq!(decoded.topic_pages.pages(), vec![0, 1]);

        // Summary + delta round-trip on page 0.
        let summary0 =
            SectionContract::summarize_state(params_bytes.clone(), init_bytes.clone()).unwrap();
        let sync_delta =
            SectionContract::get_state_delta(params_bytes.clone(), after1.clone(), summary0)
                .unwrap();
        let mod2 = SectionContract::update_state(
            params_bytes.clone(),
            init_bytes,
            vec![UpdateData::Delta(sync_delta)],
        )
        .unwrap();
        let synced = mod2.new_state.expect("synced page 0");
        let summary1 = SectionContract::summarize_state(params_bytes.clone(), synced).unwrap();
        let empty = SectionContract::get_state_delta(params_bytes, after1, summary1).unwrap();
        assert!(empty.as_ref().is_empty());
    }
}
