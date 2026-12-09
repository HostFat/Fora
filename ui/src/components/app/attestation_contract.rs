//! Client sync & cryptographic helpers for voluntary cross-identity
//! attestations (`fora-attestation-contract` + portable `[fora-attest:...]` tokens).

#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::BOARDS;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_attestation_core::{
    decode_and_verify_portable_token, encode_portable_token, AttestationDeltaV1,
    AttestationParametersV1, AttestationPayloadV1, AttestationRecordV1, AttestationStateV1,
    AttestedRoleV1, MutualIdentityLinkV1, RoleReputationAttestationV1, SigningKeySet,
    HYBRID_DEFAULT, MAX_ATTESTATION_STATE_BYTES,
};
use fora_core::board_state::member::MemberId;
use fora_core::crypto::{ForaSigningKey, KeySetId};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, Parameters, UpdateData};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

pub const ATTEST_TOKEN_PREFIX: &str = "[fora-attest:";

pub static ATTESTATION_STATES: GlobalSignal<HashMap<KeySetId, AttestationStateV1>> =
    Global::new(HashMap::new);

static INSTANCE_TO_OWNER: LazyLock<Mutex<HashMap<ContractInstanceId, KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PROBED_BOARDS: LazyLock<Mutex<HashSet<KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static PUBLISHED_BOARDS: LazyLock<Mutex<HashSet<KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut p) = PROBED_BOARDS.lock() {
        p.clear();
    }
    if let Ok(mut pubd) = PUBLISHED_BOARDS.lock() {
        pubd.clear();
    }
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn hybrid_sk(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive attestation key: {e:?}"))
}

pub fn attestation_params_for(board_vk: KeySetId) -> AttestationParametersV1 {
    AttestationParametersV1::new(board_vk.to_bytes())
}

pub fn attestation_key_for(board_vk: KeySetId) -> ContractKey {
    let params = attestation_params_for(board_vk);
    let key = contract_key_for(
        WasmAsset::AttestationContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut map) = INSTANCE_TO_OWNER.lock() {
        map.insert(*key.id(), board_vk);
    }
    key
}

fn owner_for_instance(id: &ContractInstanceId) -> Option<KeySetId> {
    INSTANCE_TO_OWNER.lock().ok().and_then(|m| m.get(id).copied())
}

pub fn is_attestation_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    owner_for_instance(&id).is_some()
}

pub fn ensure_attestations_loaded(board_vk: KeySetId) {
    let key = attestation_key_for(board_vk);
    #[cfg(feature = "no-sync")]
    {
        let _ = key;
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if let Ok(mut probed) = PROBED_BOARDS.lock() {
            if !probed.insert(board_vk) {
                return;
            }
        }
        crate::util::safe_spawn_local(async move {
            let req = ClientRequest::ContractOp(ContractRequest::Get {
                key: *key.id(),
                return_contract_code: false,
                subscribe: true,
                blocking_subscribe: false,
            });
            if send_client_request(req).await.is_err() {
                if let Ok(mut probed) = PROBED_BOARDS.lock() {
                    probed.remove(&board_vk);
                }
            }
        });
    }
}

fn merge_state_bytes(board_vk: KeySetId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_ATTESTATION_STATE_BYTES {
        return;
    }
    let Ok(incoming) = fora_core::cbor_de::decode_slice::<AttestationStateV1>(raw) else {
        return;
    };
    let params = attestation_params_for(board_vk);
    if incoming.verify(&params).is_err() {
        return;
    }
    if let Ok(mut pubd) = PUBLISHED_BOARDS.lock() {
        pubd.insert(board_vk);
    }
    ATTESTATION_STATES.with_mut(|map| {
        let entry = map.entry(board_vk).or_default();
        let _ = entry.merge_state(&params, &incoming);
    });
}

fn merge_delta_bytes(board_vk: KeySetId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_ATTESTATION_STATE_BYTES {
        return;
    }
    let Ok(delta) = fora_core::cbor_de::decode_slice::<AttestationDeltaV1>(raw) else {
        return;
    };
    let params = attestation_params_for(board_vk);
    ATTESTATION_STATES.with_mut(|map| {
        let entry = map.entry(board_vk).or_default();
        let _ = entry.apply_delta(&params, &delta);
    });
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                merge_state_bytes(owner, state.as_ref());
            }
        }
        ContractResponse::UpdateNotification { key, update } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                match update {
                    UpdateData::State(b) => merge_state_bytes(owner, b.as_ref()),
                    UpdateData::Delta(b) => merge_delta_bytes(owner, b.as_ref()),
                    UpdateData::StateAndDelta { state, delta } => {
                        merge_state_bytes(owner, state.as_ref());
                        merge_delta_bytes(owner, delta.as_ref());
                    }
                    _ => {}
                }
            }
        }
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                if let Ok(mut pubd) = PUBLISHED_BOARDS.lock() {
                    pubd.insert(owner);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Active verified attestations pinned by `member_id` on `board_vk` (reactive).
pub fn active_attestations_for(
    board_vk: KeySetId,
    member_id: MemberId,
) -> Vec<AttestationRecordV1> {
    ATTESTATION_STATES
        .read()
        .get(&board_vk)
        .map(|st| {
            st.active_for_member(*member_id.as_bytes())
                .into_iter()
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Generate a dual-signed mutual identity link between the user's identities on `board_a` and `board_b`.
pub fn build_mutual_link_attestation(
    board_a: KeySetId,
    board_b: KeySetId,
) -> Result<(AttestationPayloadV1, String), String> {
    let boards = BOARDS.peek();
    let ba = boards
        .map
        .get(&board_a)
        .ok_or_else(|| "Forum A not found.".to_string())?;
    let bb = boards
        .map
        .get(&board_b)
        .ok_or_else(|| "Forum B not found.".to_string())?;
    if ba.spectator || bb.spectator {
        return Err("Cannot create identity links for read-only spectator forums.".to_string());
    }
    let sk_a = hybrid_sk(&ba.self_sk)?;
    let vk_a = ba.self_sk.verifying_key();
    let sk_b = hybrid_sk(&bb.self_sk)?;
    let vk_b = bb.self_sk.verifying_key();
    let id_a = MemberId::from(&vk_a);
    let id_b = MemberId::from(&vk_b);
    let label_a = ba
        .display_nickname(id_a)
        .unwrap_or_else(|| id_a.to_string().chars().take(12).collect());
    let label_b = bb
        .display_nickname(id_b)
        .unwrap_or_else(|| id_b.to_string().chars().take(12).collect());
    let link = MutualIdentityLinkV1::sign(
        board_a.to_bytes(),
        ba.display_name(),
        vk_a,
        &sk_a,
        label_a,
        board_b.to_bytes(),
        bb.display_name(),
        vk_b,
        &sk_b,
        label_b,
        now_ms(),
    )?;
    let payload = AttestationPayloadV1::MutualLink(Box::new(link));
    let token = encode_portable_token(&payload)?;
    Ok((payload, token))
}

/// Generate a signed role & reputation attestation for the user's identity on `source_board`.
pub fn build_role_reputation_attestation(
    source_board: KeySetId,
) -> Result<(AttestationPayloadV1, String), String> {
    let boards = BOARDS.peek();
    let bd = boards
        .map
        .get(&source_board)
        .ok_or_else(|| "Source forum not found.".to_string())?;
    if bd.spectator {
        return Err("Join the forum first to create a role attestation.".to_string());
    }
    let self_vk = bd.self_sk.verifying_key();
    let self_id = MemberId::from(&self_vk);
    let role = if bd.is_active_owner() {
        AttestedRoleV1::Owner
    } else if bd.is_active_admin() {
        AttestedRoleV1::Admin
    } else {
        AttestedRoleV1::Member
    };
    let (topics, replies) =
        crate::components::app::profile_contract::stats_for(source_board, self_id);
    let label = bd
        .display_nickname(self_id)
        .unwrap_or_else(|| self_id.to_string().chars().take(12).collect());
    // If the user holds the founding owner key, sign with it so verifiers get cryptographic owner proof!
    let (issuer_vk, issuer_sk) = if bd.owner_key().key_set_id() == source_board {
        (bd.owner_key().verifying_key(), hybrid_sk(bd.owner_key())?)
    } else {
        (self_vk, hybrid_sk(&bd.self_sk)?)
    };
    let rep = RoleReputationAttestationV1::sign(
        source_board.to_bytes(),
        bd.display_name(),
        *self_id.as_bytes(),
        label,
        role,
        topics,
        replies,
        now_ms(),
        issuer_vk,
        &issuer_sk,
    )?;
    let payload = AttestationPayloadV1::RoleReputation(Box::new(rep));
    let token = encode_portable_token(&payload)?;
    Ok((payload, token))
}

async fn publish_record(
    target_board: KeySetId,
    attestation_id: [u8; 32],
    payload: Option<AttestationPayloadV1>,
) -> Result<(), String> {
    let self_sk = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&target_board)
            .ok_or_else(|| "Target forum not loaded.".to_string())?;
        if bd.spectator {
            return Err("Join the target forum first.".to_string());
        }
        bd.self_sk.clone()
    };
    let self_vk = self_sk.verifying_key();
    let self_id = *MemberId::from(&self_vk).as_bytes();
    let hsk = hybrid_sk(&self_sk)?;
    let params = attestation_params_for(target_board);

    let next_rev = ATTESTATION_STATES
        .peek()
        .get(&target_board)
        .and_then(|s| {
            s.records
                .iter()
                .find(|r| r.subject_member_id == self_id && r.attestation_id == attestation_id)
                .map(|r| r.revision.saturating_add(1))
        })
        .unwrap_or(1);

    let rec = AttestationRecordV1::sign(
        &params,
        attestation_id,
        payload,
        self_vk,
        &hsk,
        next_rev,
        now_ms(),
    )?;
    let delta = AttestationDeltaV1 { records: vec![rec] };
    let merged = ATTESTATION_STATES.with_mut(|map| {
        let entry = map.entry(target_board).or_default();
        entry.apply_delta(&params, &delta)?;
        Ok::<AttestationStateV1, String>(entry.clone())
    })?;

    let key = attestation_key_for(target_board);
    #[cfg(not(feature = "no-sync"))]
    {
        let already = PUBLISHED_BOARDS
            .lock()
            .ok()
            .is_some_and(|s| s.contains(&target_board));
        if already {
            let req = ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(to_cbor_vec(&delta).into()),
            });
            send_client_request(req).await.map_err(|e| e.to_string())?;
        } else {
            let code = load_contract_code(WasmAsset::AttestationContract).await?;
            let container = ContractContainer::from(ContractWasmAPIVersion::V1(
                WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
            ));
            let req = ClientRequest::ContractOp(ContractRequest::Put {
                contract: container,
                state: WrappedState::new(to_cbor_vec(&merged)),
                related_contracts: Default::default(),
                subscribe: true,
                blocking_subscribe: false,
            });
            send_client_request(req).await.map_err(|e| e.to_string())?;
        }
    }
    #[cfg(feature = "no-sync")]
    {
        let _ = (key, merged);
    }
    Ok(())
}

/// Pin a verified attestation onto the user's profile on `target_board` (Option B).
pub async fn pin_attestation_to_board(
    target_board: KeySetId,
    payload: AttestationPayloadV1,
) -> Result<(), String> {
    let att_id = payload.deterministic_id();
    publish_record(target_board, att_id, Some(payload)).await
}

/// Revoke a pinned attestation on `target_board` (signed tombstone).
pub async fn revoke_attestation_on_board(
    target_board: KeySetId,
    attestation_id: [u8; 32],
) -> Result<(), String> {
    publish_record(target_board, attestation_id, None).await
}

/// Extract & cryptographically verify `[fora-attest:...]` portable tokens from post text (Option A).
pub fn extract_verified_attestation_tokens(text: &str) -> (String, Vec<AttestationPayloadV1>) {
    let mut cleaned = String::with_capacity(text.len());
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(ATTEST_TOKEN_PREFIX) {
        cleaned.push_str(&rest[..pos]);
        let after = &rest[pos + ATTEST_TOKEN_PREFIX.len()..];
        if let Some(end) = after.find(']') {
            let full = &rest[pos..pos + ATTEST_TOKEN_PREFIX.len() + end + 1];
            if let Ok(payload) = decode_and_verify_portable_token(full) {
                if out.len() < 8 {
                    out.push(payload);
                }
                rest = &after[end + 1..];
                continue;
            }
        }
        cleaned.push_str(ATTEST_TOKEN_PREFIX);
        rest = after;
    }
    cleaned.push_str(rest);
    (cleaned, out)
}
