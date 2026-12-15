//! Client synchronization and actions for contract-enforced ephemeral forums,
//! sections, and topics (`fora-ephemeral-contract`).

#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::BOARDS;
use crate::board_data::BoardData;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_ephemeral_core::{
    EphemeralBoardStateV1, EphemeralCleanupTickV1, EphemeralModeV1, EphemeralParametersV1,
    EphemeralPolicyRecordV1, EphemeralReplyV1, EphemeralStateV1,
    EphemeralTextV1, EphemeralTopicOpV1, EphemeralTopicRegEntryV1, EphemeralTopicStateV1,
    SigningKeySet, HYBRID_DEFAULT, MAX_STATE_BYTES, MAX_TTL_MS, MIN_TTL_MS,
};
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

pub static EPHEMERAL_BOARDS: GlobalSignal<HashMap<KeySetId, EphemeralBoardStateV1>> =
    Global::new(HashMap::new);
pub static EPHEMERAL_TOPICS: GlobalSignal<HashMap<(KeySetId, MessageId), EphemeralTopicStateV1>> =
    Global::new(HashMap::new);

#[derive(Clone, Debug)]
enum InstanceTarget {
    Board(KeySetId),
    Topic(KeySetId, MessageId, EphemeralParametersV1),
}

static INSTANCE_TARGETS: LazyLock<Mutex<HashMap<ContractInstanceId, InstanceTarget>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PROBED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static PUBLISHED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut p) = PROBED_INSTANCES.lock() {
        p.clear();
    }
    if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
        pubd.clear();
    }
}

/// Collect and clear all known ephemeral board/topic contract instances for `owner`.
pub fn collect_and_clear_board_contracts(owner: KeySetId) -> Vec<ContractInstanceId> {
    let mut ids = vec![*board_ephemeral_key(owner).id()];
    if let Ok(mut map) = INSTANCE_TARGETS.lock() {
        map.retain(|id, target| {
            let belongs = match target {
                InstanceTarget::Board(o) | InstanceTarget::Topic(o, _, _) => *o == owner,
            };
            if belongs {
                ids.push(*id);
            }
            !belongs
        });
    }
    if let Ok(mut p) = PROBED_INSTANCES.lock() {
        for id in &ids {
            p.remove(id);
        }
    }
    EPHEMERAL_BOARDS.with_mut(|m| {
        m.remove(&owner);
    });
    EPHEMERAL_TOPICS.with_mut(|m| {
        m.retain(|(o, _), _| *o != owner);
    });
    ids
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn hybrid_sk(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive ephemeral signing key: {e:?}"))
}

pub fn board_ephemeral_params(owner: KeySetId) -> EphemeralParametersV1 {
    EphemeralParametersV1::board(owner.to_bytes())
}

pub fn board_ephemeral_key(owner: KeySetId) -> ContractKey {
    let params = board_ephemeral_params(owner);
    let key = contract_key_for(
        WasmAsset::EphemeralContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TARGETS.lock() {
        m.insert(*key.id(), InstanceTarget::Board(owner));
    }
    key
}

pub fn topic_ephemeral_params(
    owner: KeySetId,
    topic_id: MessageId,
    ttl_ms: i64,
    mode: EphemeralModeV1,
    keep_op_forever: bool,
) -> EphemeralParametersV1 {
    EphemeralParametersV1::topic(
        owner.to_bytes(),
        *topic_id.as_bytes(),
        ttl_ms,
        mode,
        keep_op_forever,
    )
}

pub fn topic_ephemeral_key(
    owner: KeySetId,
    topic_id: MessageId,
    ttl_ms: i64,
    mode: EphemeralModeV1,
    keep_op_forever: bool,
) -> ContractKey {
    let params = topic_ephemeral_params(owner, topic_id, ttl_ms, mode, keep_op_forever);
    let key = contract_key_for(
        WasmAsset::EphemeralContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TARGETS.lock() {
        m.insert(*key.id(), InstanceTarget::Topic(owner, topic_id, params));
    }
    key
}

pub fn is_ephemeral_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    INSTANCE_TARGETS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&id))
}

fn ensure_instance_loaded(key: ContractKey) {
    let cid = *key.id();
    #[cfg(feature = "no-sync")]
    {
        let _ = cid;
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if let Ok(mut p) = PROBED_INSTANCES.lock() {
            if !p.insert(cid) {
                return;
            }
        }
        crate::util::safe_spawn_local(async move {
            let req = ClientRequest::ContractOp(ContractRequest::Get {
                key: cid,
                return_contract_code: false,
                subscribe: true,
                blocking_subscribe: false,
            });
            if send_client_request(req).await.is_err() {
                if let Ok(mut p) = PROBED_INSTANCES.lock() {
                    p.remove(&cid);
                }
            }
        });
    }
}

pub fn ensure_board_ephemeral_loaded(owner: KeySetId) {
    ensure_instance_loaded(board_ephemeral_key(owner));
}

pub fn ensure_topic_ephemeral_loaded(owner: KeySetId, entry: &EphemeralTopicRegEntryV1) {
    let tid = MessageId::from_bytes(entry.topic_id);
    let key = topic_ephemeral_key(owner, tid, entry.ttl_ms, entry.mode, entry.keep_op_forever);
    ensure_instance_loaded(key);
}

fn merge_incoming_bytes(cid: ContractInstanceId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_STATE_BYTES {
        return;
    }
    let Some(target) = INSTANCE_TARGETS.lock().ok().and_then(|m| m.get(&cid).cloned()) else {
        return;
    };
    let Ok(incoming) = fora_core::cbor_de::decode_slice::<EphemeralStateV1>(raw) else {
        return;
    };
    if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
        pubd.insert(cid);
    }
    match (target, incoming) {
        (InstanceTarget::Board(owner), EphemeralStateV1::Board(b)) => {
            if b.verify(owner.to_bytes()).is_ok() {
                EPHEMERAL_BOARDS.with_mut(|map| {
                    let entry = map.entry(owner).or_default();
                    let _ = entry.merge(owner.to_bytes(), &b);
                });
            }
        }
        (InstanceTarget::Topic(owner, tid, params), EphemeralStateV1::Topic(t)) => {
            if t.verify(&params).is_ok() {
                EPHEMERAL_TOPICS.with_mut(|map| {
                    let entry = map.entry((owner, tid)).or_default();
                    let _ = entry.merge(&params, &t);
                });
            }
        }
        _ => {}
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            merge_incoming_bytes(*key.id(), state.as_ref());
        }
        ContractResponse::UpdateNotification { key, update } => {
            let cid = *key.id();
            match update {
                UpdateData::State(b) => merge_incoming_bytes(cid, b.as_ref()),
                UpdateData::Delta(b) => merge_incoming_bytes(cid, b.as_ref()),
                UpdateData::StateAndDelta { state, delta } => {
                    merge_incoming_bytes(cid, state.as_ref());
                    merge_incoming_bytes(cid, delta.as_ref());
                }
                _ => {}
            }
        }
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                pubd.insert(*key.id());
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(not(feature = "no-sync"))]
async fn push_ephemeral_state(
    key: ContractKey,
    params: &EphemeralParametersV1,
    state: &EphemeralStateV1,
) -> Result<(), String> {
    let cid = *key.id();
    let already = PUBLISHED_INSTANCES
        .lock()
        .ok()
        .is_some_and(|s| s.contains(&cid));
    let raw = to_cbor_vec(state);
    if already {
        let req = ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::State(raw.into()),
        });
        send_client_request(req).await.map_err(|e| e.to_string())
    } else {
        let code = load_contract_code(WasmAsset::EphemeralContract).await?;
        let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code,
            Parameters::from(to_cbor_vec(params)),
        )));
        let req = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::new(raw),
            related_contracts: Default::default(),
            subscribe: true,
            blocking_subscribe: false,
        });
        send_client_request(req).await.map_err(|e| e.to_string())
    }
}

#[cfg(feature = "no-sync")]
async fn push_ephemeral_state(
    _key: ContractKey,
    _params: &EphemeralParametersV1,
    _state: &EphemeralStateV1,
) -> Result<(), String> {
    Ok(())
}

pub fn encode_ephemeral_text(board: &BoardData, text: &str) -> Result<EphemeralTextV1, String> {
    if board.board_state.configuration.configuration.privacy_mode == PrivacyMode::Public {
        Ok(EphemeralTextV1::Public(text.to_string()))
    } else {
        let (secret, ver) = board
            .get_secret()
            .ok_or_else(|| "Missing private forum encryption key.".to_string())?;
        let (ciphertext, nonce) = encrypt_with_symmetric_key(secret, text.as_bytes(), ver);
        Ok(EphemeralTextV1::Sealed {
            ciphertext,
            nonce,
            secret_version: ver,
        })
    }
}

pub fn decode_ephemeral_text(board: &BoardData, text: &EphemeralTextV1) -> Option<String> {
    match text {
        EphemeralTextV1::Public(s) => Some(s.clone()),
        EphemeralTextV1::Sealed {
            ciphertext,
            nonce,
            secret_version,
        } => {
            let secret = board.secrets.get(secret_version)?;
            let plain = decrypt_with_symmetric_key(secret, ciphertext, nonce, *secret_version).ok()?;
            String::from_utf8(plain).ok()
        }
    }
}

fn is_authorized_policy_signer(board: &BoardData, signer_id: MemberId) -> bool {
    signer_id == board.owner_id()
        || board.board_state.public_owner_display_member() == Some(signer_id)
        || board
            .board_state
            .admin
            .admins
            .iter()
            .any(|a| a.admin.id() == signer_id)
}

/// Resolve the effective ephemeral policy for `(board, section_id)` (section override
/// falls back to board-wide policy), strictly filtered to owner/active admin signers.
pub fn effective_policy(
    board: &BoardData,
    section_id: Option<MessageId>,
) -> Option<EphemeralPolicyRecordV1> {
    let states = EPHEMERAL_BOARDS.read();
    let st = states.get(&board.owner_vk)?;
    let find_for = |target: Option<[u8; 32]>| {
        st.policies
            .iter()
            .filter(|p| p.section_id == target)
            .filter(|p| is_authorized_policy_signer(board, MemberId::from_bytes(p.signer_id())))
            .max_by_key(|p| (p.updated_at_ms, p.revision, p.signer_id()))
            .cloned()
    };
    if let Some(sid) = section_id {
        if let Some(sec_pol) = find_for(Some(*sid.as_bytes())) {
            return Some(sec_pol);
        }
    }
    find_for(None)
}

/// Active (non-expired) ephemeral topics registered on `owner`, optionally filtered by section.
pub fn active_ephemeral_topics(
    owner: KeySetId,
    section_filter: Option<MessageId>,
) -> Vec<EphemeralTopicRegEntryV1> {
    let now = now_ms();
    let states = EPHEMERAL_BOARDS.read();
    let Some(st) = states.get(&owner) else {
        return Vec::new();
    };
    let mut list: Vec<_> = st
        .topics
        .iter()
        .filter(|t| !t.is_expired_at(now.max(st.clock_ms)))
        .filter(|t| match section_filter {
            None => true,
            Some(sid) => t.section_id == Some(*sid.as_bytes()),
        })
        .cloned()
        .collect();
    list.sort_by(|a, b| b.last_activity_ms.cmp(&a.last_activity_ms));
    list
}

/// Look up a single registered ephemeral topic entry by `topic_id`.
pub fn ephemeral_reg_entry(
    owner: KeySetId,
    topic_id: MessageId,
) -> Option<EphemeralTopicRegEntryV1> {
    let tid = *topic_id.as_bytes();
    EPHEMERAL_BOARDS
        .read()
        .get(&owner)
        .and_then(|st| st.topics.iter().find(|t| t.topic_id == tid).cloned())
}

/// Owner/Admin action: publish or update forum-wide (`section_id = None`) or
/// section-specific ephemeral policy.
#[allow(clippy::too_many_arguments)]
pub async fn set_ephemeral_policy(
    owner: KeySetId,
    section_id: Option<MessageId>,
    enabled: bool,
    default_ttl_ms: Option<i64>,
    max_ttl_ms: Option<i64>,
    mode: EphemeralModeV1,
    keep_op_forever: bool,
    allow_author_opt_in: bool,
) -> Result<(), String> {
    let signer_sk = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if bd.spectator || !(bd.is_active_owner() || bd.is_active_admin()) {
            return Err("Only forum owners or admins can change ephemeral policies.".to_string());
        }
        if bd.is_active_owner() {
            bd.owner_key().clone()
        } else {
            bd.self_sk.clone()
        }
    };
    let signer_vk = signer_sk.verifying_key();
    let signer_id = *MemberId::from(&signer_vk).as_bytes();
    let sec_bytes = section_id.map(|s| *s.as_bytes());
    let next_rev = EPHEMERAL_BOARDS
        .peek()
        .get(&owner)
        .and_then(|st| {
            st.policies
                .iter()
                .find(|p| p.section_id == sec_bytes && p.signer_id() == signer_id)
                .map(|p| p.revision.saturating_add(1))
        })
        .unwrap_or(1);

    let hsk = hybrid_sk(&signer_sk)?;
    let rec = EphemeralPolicyRecordV1::sign(
        owner.to_bytes(),
        sec_bytes,
        enabled,
        default_ttl_ms,
        max_ttl_ms,
        mode,
        keep_op_forever,
        allow_author_opt_in,
        next_rev,
        now_ms(),
        signer_vk,
        &hsk,
    )?;

    let incoming = EphemeralBoardStateV1 {
        policies: vec![rec],
        ..Default::default()
    };
    let merged = EPHEMERAL_BOARDS.with_mut(|map| {
        let entry = map.entry(owner).or_default();
        entry.merge(owner.to_bytes(), &incoming)?;
        Ok::<EphemeralBoardStateV1, String>(entry.clone())
    })?;

    let params = board_ephemeral_params(owner);
    let key = board_ephemeral_key(owner);
    push_ephemeral_state(key, &params, &EphemeralStateV1::Board(merged)).await
}

/// Create a new contract-enforced ephemeral topic (registers in the board's
/// ephemeral index AND publishes the immutable-TTL topic contract).
#[allow(clippy::too_many_arguments)]
pub async fn create_ephemeral_topic(
    owner: KeySetId,
    section_id: Option<MessageId>,
    title: String,
    body: String,
    ttl_ms: i64,
    mode: EphemeralModeV1,
    keep_op_forever: bool,
) -> Result<MessageId, String> {
    let clamped_ttl = ttl_ms.clamp(MIN_TTL_MS, MAX_TTL_MS);
    let (self_sk, encoded_title, encoded_body, effective_ttl, effective_keep_op) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if bd.spectator || !bd.may_write_content() {
            return Err("You cannot create topics on this forum.".to_string());
        }
        // Respect any section/board max_ttl_ms cap set by the owner.
        let mut cap_ttl = clamped_ttl;
        let mut keep_op = keep_op_forever;
        if let Some(pol) = effective_policy(bd, section_id) {
            if let Some(max_ttl) = pol.max_ttl_ms {
                cap_ttl = cap_ttl.min(max_ttl);
            }
            if mode != EphemeralModeV1::PerMessage {
                keep_op = false;
            }
        } else if mode != EphemeralModeV1::PerMessage {
            keep_op = false;
        }
        let et = encode_ephemeral_text(bd, &title)?;
        let eb = encode_ephemeral_text(bd, &body)?;
        (bd.self_sk.clone(), et, eb, cap_ttl, keep_op)
    };

    let created = now_ms();
    let self_vk = self_sk.verifying_key();
    let hsk = hybrid_sk(&self_sk)?;
    let mut rand_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rand_bytes);
    let topic_id = MessageId::from_bytes(rand_bytes);

    let t_params = topic_ephemeral_params(owner, topic_id, effective_ttl, mode, effective_keep_op);
    let t_key = topic_ephemeral_key(owner, topic_id, effective_ttl, mode, effective_keep_op);
    let op = EphemeralTopicOpV1::sign(
        &t_params,
        encoded_title.clone(),
        encoded_body,
        created,
        self_vk.clone(),
        &hsk,
    )?;
    let mut topic_state = EphemeralTopicStateV1 {
        op: Some(op),
        op_author_id: Some(*MemberId::from(&self_vk).as_bytes()),
        op_created_at_ms: created,
        last_activity_ms: created,
        clock_ms: created,
        expired: false,
        replies: Vec::new(),
        latest_tick: None,
    };
    topic_state.enforce_expiry(&t_params);

    EPHEMERAL_TOPICS.with_mut(|m| {
        m.insert((owner, topic_id), topic_state.clone());
    });
    push_ephemeral_state(t_key, &t_params, &EphemeralStateV1::Topic(topic_state)).await?;

    let reg = EphemeralTopicRegEntryV1::sign(
        owner.to_bytes(),
        *topic_id.as_bytes(),
        section_id.map(|s| *s.as_bytes()),
        effective_ttl,
        mode,
        effective_keep_op,
        encoded_title,
        created,
        created,
        0,
        self_vk,
        &hsk,
    )?;
    let incoming_board = EphemeralBoardStateV1 {
        topics: vec![reg],
        clock_ms: created,
        ..Default::default()
    };
    let merged_board = EPHEMERAL_BOARDS.with_mut(|map| {
        let entry = map.entry(owner).or_default();
        entry.merge(owner.to_bytes(), &incoming_board)?;
        Ok::<EphemeralBoardStateV1, String>(entry.clone())
    })?;
    let b_params = board_ephemeral_params(owner);
    let b_key = board_ephemeral_key(owner);
    push_ephemeral_state(b_key, &b_params, &EphemeralStateV1::Board(merged_board)).await?;

    Ok(topic_id)
}

/// Post a reply to an active contract-enforced ephemeral topic.
pub async fn send_ephemeral_reply(
    owner: KeySetId,
    reg: EphemeralTopicRegEntryV1,
    body: String,
) -> Result<(), String> {
    let tid = MessageId::from_bytes(reg.topic_id);
    let (self_sk, encoded_body) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if bd.spectator || !bd.may_write_content() {
            return Err("You cannot reply on this forum.".to_string());
        }
        (bd.self_sk.clone(), encode_ephemeral_text(bd, &body)?)
    };
    let self_vk = self_sk.verifying_key();
    let hsk = hybrid_sk(&self_sk)?;
    let created = now_ms();
    let mut reply_id = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut reply_id);

    let t_params = topic_ephemeral_params(owner, tid, reg.ttl_ms, reg.mode, reg.keep_op_forever);
    let t_key = topic_ephemeral_key(owner, tid, reg.ttl_ms, reg.mode, reg.keep_op_forever);
    let reply = EphemeralReplyV1::sign(&t_params, reply_id, encoded_body, created, self_vk, &hsk)?;

    let incoming = EphemeralTopicStateV1 {
        replies: vec![reply],
        clock_ms: created,
        last_activity_ms: created,
        ..Default::default()
    };
    let merged = EPHEMERAL_TOPICS.with_mut(|map| {
        let entry = map.entry((owner, tid)).or_default();
        entry.merge(&t_params, &incoming)?;
        Ok::<EphemeralTopicStateV1, String>(entry.clone())
    })?;
    push_ephemeral_state(t_key, &t_params, &EphemeralStateV1::Topic(merged)).await
}

/// Authorized owner or topic author action: send a signed cleanup tick at `now_ms()`
/// so the contract deterministically purges any expired replies/OP on the network!
pub async fn send_ephemeral_cleanup_tick(
    owner: KeySetId,
    reg: EphemeralTopicRegEntryV1,
) -> Result<(), String> {
    let tid = MessageId::from_bytes(reg.topic_id);
    let signer_sk = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        let self_id = *MemberId::from(&bd.self_sk.verifying_key()).as_bytes();
        if bd.owner_key().key_set_id() == owner {
            bd.owner_key().clone()
        } else if self_id == reg.author_id {
            bd.self_sk.clone()
        } else {
            return Err("Only the topic author or forum owner can broadcast a cleanup tick.".to_string());
        }
    };
    let signer_vk = signer_sk.verifying_key();
    let hsk = hybrid_sk(&signer_sk)?;
    let now = now_ms();
    let t_params = topic_ephemeral_params(owner, tid, reg.ttl_ms, reg.mode, reg.keep_op_forever);
    let t_key = topic_ephemeral_key(owner, tid, reg.ttl_ms, reg.mode, reg.keep_op_forever);
    let tick = EphemeralCleanupTickV1::sign(owner.to_bytes(), Some(reg.topic_id), now, signer_vk, &hsk)?;
    let incoming = EphemeralTopicStateV1 {
        clock_ms: now,
        latest_tick: Some(tick),
        ..Default::default()
    };
    let merged = EPHEMERAL_TOPICS.with_mut(|map| {
        let entry = map.entry((owner, tid)).or_default();
        entry.merge(&t_params, &incoming)?;
        Ok::<EphemeralTopicStateV1, String>(entry.clone())
    })?;
    push_ephemeral_state(t_key, &t_params, &EphemeralStateV1::Topic(merged)).await
}

/// Format remaining TTL nicely (e.g. "6d 12h", "5h", "Expired").
pub fn format_remaining_ttl(expires_at_ms: i64, now: i64) -> String {
    let diff = expires_at_ms - now;
    if diff <= 0 {
        return "Expired".to_string();
    }
    let hours = diff / 3_600_000;
    if hours >= 24 {
        let days = hours / 24;
        let rem_h = hours % 24;
        if rem_h > 0 {
            format!("{days}d {rem_h}h")
        } else {
            format!("{days}d")
        }
    } else if hours >= 1 {
        format!("{hours}h")
    } else {
        let mins = (diff / 60_000).max(1);
        format!("{mins}m")
    }
}
