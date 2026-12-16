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

#[contract(update_validates)]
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

        let has_existing = !state.as_ref().is_empty();
        let mut current: Option<ImageboardStateV1> = if !has_existing {
            None
        } else {
            check_size(state.as_ref(), MAX_IB_STATE_BYTES, "state")?;
            let st: ImageboardStateV1 = decode_cbor_exact(state.as_ref())?;
            Some(st)
        };

        let mut applied = false;
        let mut apply_incoming = |bytes: &[u8]| -> Result<(), ContractError> {
            if bytes.is_empty() {
                return Ok(());
            }
            check_size(bytes, MAX_IB_STATE_BYTES, "incoming state")?;
            let next: ImageboardStateV1 = decode_cbor_exact(bytes)?;
            match &mut current {
                None => {
                    next.validate(&params)
                        .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
                    current = Some(next);
                }
                Some(cur) => cur
                    .merge_incremental(&params, &next)
                    .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?,
            }
            applied = true;
            Ok(())
        };

        for item in data {
            match &item {
                UpdateData::State(s) => apply_incoming(s.as_ref())?,
                UpdateData::Delta(d) => apply_incoming(d.as_ref())?,
                UpdateData::StateAndDelta { state: s, delta: d } => {
                    apply_incoming(s.as_ref())?;
                    apply_incoming(d.as_ref())?;
                }
                _ => {}
            }
        }

        let Some(final_state) = current else {
            return Ok(UpdateModification::valid(Vec::<u8>::new().into()));
        };
        if !applied && has_existing {
            final_state
                .validate(&params)
                .map_err(|reason| ContractError::InvalidUpdateWithInfo { reason })?;
        }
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
        board_scope_id, compute_retract_hash, identity_key_set_id, AnonymityMode, BoardConfigV1,
        ContentRatingV2, IbBoardStateV1, IbPostV1, IbReportRetractionV2, IbReportV1,
        IbThreadSummaryV1, SigningKeySet, HYBRID_DEFAULT,
    };

    fn base_cfg() -> BoardConfigV1 {
        BoardConfigV1 {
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
            rules: String::new(),
            content_rating: ContentRatingV2::Unset,
            allow_tripcodes: None,
            per_thread_ids: None,
            pinned_threads: Vec::new(),
            pow_epoch: 0,
            pow_epoch_nonce: None,
            grandfathered_post_prefixes: std::collections::BTreeSet::new(),
        }
    }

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
        let cfg = base_cfg();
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

    #[test]
    fn imageboard_contract_v2_merge_laws_commutativity_associativity_idempotence() {
        let owner_sk = SigningKeySet::from_seed(&[0x71; 32], HYBRID_DEFAULT).unwrap();
        let owner_vk = owner_sk.verifying_keys();
        let owner = identity_key_set_id(&owner_vk);
        let anon_sk = SigningKeySet::from_seed(&[0x72; 32], HYBRID_DEFAULT).unwrap();
        let salt = [9u8; 16];
        let scope = board_scope_id(&owner, &salt, None);
        let params = ImageboardParamsV1::Board {
            protocol_version: fora_imageboard_core::PROTOCOL_VERSION,
            owner_founding: owner,
            salt,
            fork_of: None,
        };
        let mut p_bytes = Vec::new();
        into_writer(&params, &mut p_bytes).unwrap();

        let mut cfg = base_cfg();
        cfg.pow_bits_reply = 4;
        cfg.pow_bits_thread = 4;
        cfg.pow_bits_media = 4;
        let base = IbBoardStateV1::sign_new(owner, salt, None, cfg, 1000, owner_vk.clone(), &owner_sk)
            .unwrap();

        // Peer A: creates a thread and submits a retractable report.
        let mut state_a = base.clone();
        let tid = [0x11; 32];
        let op = IbPostV1::sign_and_mine(
            scope, tid, true, None, "Hello".into(), "world".into(), None, 1, false, 1500, 4, &anon_sk,
        )
        .unwrap();
        state_a.threads.insert(
            tid,
            IbThreadSummaryV1 {
                thread_id: tid,
                op: op.clone(),
                last_replies: Vec::new(),
                reply_count: 0,
                media_count: 0,
                last_bump_ms: 1500,
                locked: false,
            },
        );
        let secret = [0x42; 32];
        let report = IbReportV1::create_and_mine_with_retract(
            scope,
            tid,
            op.post_id,
            None,
            "oops".into(),
            1600,
            Some(compute_retract_hash(&secret)),
        )
        .unwrap();
        state_a.reports.insert(report.report_id, report.clone());

        // Peer B: raises PoW + sets rules + pins thread + grandfathers existing op.
        let mut state_b = state_a.clone();
        let mut cfg_b = state_b.config.clone();
        cfg_b.rules = "1. Be civil.".into();
        cfg_b.content_rating = ContentRatingV2::Spicy;
        cfg_b.allow_tripcodes = Some(true);
        cfg_b.per_thread_ids = Some(false);
        cfg_b.pinned_threads = vec![tid];
        cfg_b.pow_bits_thread = 6;
        cfg_b.pow_epoch = 1;
        cfg_b.pow_epoch_nonce = Some([0xAA; 16]);
        cfg_b.grandfathered_post_prefixes = state_b.collect_current_post_prefixes();
        state_b
            .sign_config_update(owner, salt, None, cfg_b, owner_vk, &owner_sk)
            .unwrap();

        // Peer C: retracts the report anonymously.
        let mut state_c = state_a.clone();
        let ret = IbReportRetractionV2::create_and_mine(report.report_id, secret, 1700);
        state_c.retracted_reports.insert(report.report_id, ret);
        state_c.enforce_caps_with_scope(scope, None);

        let enc = |b: &IbBoardStateV1| -> Vec<u8> {
            let mut buf = Vec::new();
            into_writer(&ImageboardStateV1::Board(b.clone()), &mut buf).unwrap();
            buf
        };
        let merge_bytes = |a: &[u8], b: &[u8]| -> Vec<u8> {
            let res = ImageboardContract::update_state(
                Parameters::from(p_bytes.clone()),
                State::from(a.to_vec()),
                vec![UpdateData::State(State::from(b.to_vec()))],
            )
            .unwrap();
            res.new_state.unwrap().as_ref().to_vec()
        };

        let ba = enc(&state_a);
        let bb = enc(&state_b);
        let bc = enc(&state_c);

        // Commutativity: merge(A, B) == merge(B, A)
        let ab = merge_bytes(&ba, &bb);
        let ba_m = merge_bytes(&bb, &ba);
        assert_eq!(ab, ba_m, "merge must be commutative");

        // Idempotence: merge(AB, AB) == AB
        let ab_idem = merge_bytes(&ab, &ab);
        assert_eq!(ab, ab_idem, "merge must be idempotent");

        // Associativity: merge(merge(A, B), C) == merge(A, merge(B, C))
        let ab_c = merge_bytes(&ab, &bc);
        let bc_m = merge_bytes(&bb, &bc);
        let a_bc = merge_bytes(&ba, &bc_m);
        assert_eq!(ab_c, a_bc, "merge must be associative");

        // Final merged state validates cleanly!
        let val = ImageboardContract::validate_state(
            Parameters::from(p_bytes.clone()),
            State::from(ab_c),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(val, ValidateResult::Valid);

        // v3: author quick edit + owner pinned OP edit + durable epoch_media_ids
        let mut s1 = state_b.clone();
        let quick = fora_imageboard_core::IbPostEditV1::sign_author_edit(
            scope,
            &op,
            1,
            Some("Hello!".into()),
            "world (typo fixed)".into(),
            1600,
            &anon_sk,
        )
        .unwrap();
        s1.post_edits.insert(op.post_id, quick);
        s1.record_epoch_media([0xEE; 32], s1.presidio.epoch);

        let mut s2 = state_b.clone();
        let owner_upd = fora_imageboard_core::IbPostEditV1::sign_owner_pinned_op_edit(
            scope,
            &op,
            1,
            Some("Pinned Announcement".into()),
            "Updated by owner".into(),
            500_000,
            &owner_sk,
        )
        .unwrap();
        s2.post_edits.insert(op.post_id, owner_upd);
        s2.record_epoch_media([0xDD; 32], s2.presidio.epoch);

        let b1 = enc(&s1);
        let b2 = enc(&s2);
        let m12 = merge_bytes(&b1, &b2);
        let m21 = merge_bytes(&b2, &b1);
        assert_eq!(m12, m21, "v3 edit + epoch_media merge must be commutative");
        assert_eq!(m12, merge_bytes(&m12, &m12), "v3 merge must be idempotent");
        let val_v3 = ImageboardContract::validate_state(
            Parameters::from(p_bytes.clone()),
            State::from(m12),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(val_v3, ValidateResult::Valid);

        // v4: author self-delete commutativity + idempotence (FileOnly vs ThreadIfEmpty)
        let mut d1 = state_b.clone();
        let del_file = fora_imageboard_core::IbAuthorDeleteV1::sign(
            scope,
            &op,
            fora_imageboard_core::IbAuthorDeleteKindV1::FileOnly,
            2_000,
            &anon_sk,
        )
        .unwrap();
        d1.author_deletes.insert(op.post_id, del_file);

        let mut d2 = state_b.clone();
        let del_post = fora_imageboard_core::IbAuthorDeleteV1::sign(
            scope,
            &op,
            fora_imageboard_core::IbAuthorDeleteKindV1::Post,
            2_500,
            &anon_sk,
        )
        .unwrap();
        d2.author_deletes.insert(op.post_id, del_post);

        let bd1 = enc(&d1);
        let bd2 = enc(&d2);
        let dm12 = merge_bytes(&bd1, &bd2);
        let dm21 = merge_bytes(&bd2, &bd1);
        assert_eq!(dm12, dm21, "v4 author_deletes merge must be commutative");
        assert_eq!(dm12, merge_bytes(&dm12, &dm12), "v4 author_deletes merge must be idempotent");
        let val_v4 = ImageboardContract::validate_state(
            Parameters::from(p_bytes),
            State::from(dm12),
            RelatedContracts::default(),
        )
        .unwrap();
        assert_eq!(val_v4, ValidateResult::Valid);
    }
}
