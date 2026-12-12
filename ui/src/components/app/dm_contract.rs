//! Client for the `plaza-dm` contract.
//!
//! Creates a conversation contract from the active DM identity/device, keeps a
//! local map of conversation states, sends deltas and routes contract
//! responses. The Messages UI is built on top of this module.

use fora_core::sort::CompactSort;
use crate::components::app::dm_delegate;
use crate::constants::{load_contract_code, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract, WrappedState,
};
use fora_dm_core::delegate::{DmDelegateRequestMsg, DmDelegateResponseMsg};
use fora_dm_core::{
    decode_delta, decode_state, encode, DmParamsV1, DmStateDeltaV1, DmStateV1,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const DM_REACTION_PREFIX: &str = "\x01fora-dm-react:v1:";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmReactionPayload {
    pub emoji: String,
    pub active: bool,
}

/// Parse an E2EE reaction control message payload if `text` starts with `DM_REACTION_PREFIX`.
pub fn parse_reaction_plaintext(text: &str) -> Option<DmReactionPayload> {
    let json = text.strip_prefix(DM_REACTION_PREFIX)?;
    let payload: DmReactionPayload = freenet_stdlib::prelude::serde_json::from_str(json).ok()?;
    if payload.emoji.trim().is_empty() {
        return None;
    }
    Some(payload)
}

/// True when `msg` is a DM reaction control event (reactive read on `DM_PLAINTEXT_CACHE`).
pub fn is_reaction_control_message(msg: &fora_dm_core::AuthorizedDmMessage) -> bool {
    if msg.message.content_type != fora_dm_core::CONTENT_TYPE_SYSTEM {
        return false;
    }
    if let Some(text) = DM_PLAINTEXT_CACHE.read().get(&msg.message.id) {
        text.starts_with(DM_REACTION_PREFIX)
    } else {
        // Hide system messages targeting another message while awaiting decryption
        // so reaction events never flash as "Decrypting…" bubbles or inflate unreads.
        msg.message.reply_to.is_some()
    }
}

/// Non-reactive variant of `is_reaction_control_message` for async tasks.
pub fn is_reaction_control_message_peek(msg: &fora_dm_core::AuthorizedDmMessage) -> bool {
    if msg.message.content_type != fora_dm_core::CONTENT_TYPE_SYSTEM {
        return false;
    }
    if let Some(text) = DM_PLAINTEXT_CACHE.peek().get(&msg.message.id) {
        text.starts_with(DM_REACTION_PREFIX)
    } else {
        msg.message.reply_to.is_some()
    }
}

#[derive(Clone)]
pub struct DmPartState {
    pub key: ContractKey,
    pub params: DmParamsV1,
    pub state: DmStateV1,
    pub synced: bool,
}

#[derive(Clone)]
pub struct DmConversation {
    pub key: ContractKey,
    pub params: DmParamsV1,
    pub state: DmStateV1,
    pub synced: bool,
    /// Continuation message parts (`part > 0`) loaded for this conversation.
    pub parts: std::collections::BTreeMap<u32, DmPartState>,
}

impl DmConversation {
    /// Highest active part index recorded in `part == 0`'s generation pointer.
    pub fn active_part(&self) -> u32 {
        self.state.active_part()
    }

    /// Total number of messages currently loaded across root (`part 0`) and continuation parts.
    pub fn total_message_count(&self) -> usize {
        if self.parts.is_empty() {
            return self.state.messages.messages.len();
        }
        self.state.messages.messages.len()
            + self
                .parts
                .values()
                .map(|p| p.state.messages.messages.len())
                .sum::<usize>()
    }

    /// Merged, deduplicated, canonically ordered messages across `part 0` and all loaded `part > 0`.
    pub fn all_messages(&self) -> Vec<fora_dm_core::AuthorizedDmMessage> {
        if self.parts.is_empty() {
            return self.state.messages.messages.clone();
        }
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(self.total_message_count());
        for msg in &self.state.messages.messages {
            if seen.insert(msg.message.id) {
                out.push(msg.clone());
            }
        }
        for part in self.parts.values() {
            for msg in &part.state.messages.messages {
                if seen.insert(msg.message.id) {
                    out.push(msg.clone());
                }
            }
        }
        out.compact_sort_by_key(|m| (m.message.created_at, m.message.id));
        out
    }

    /// Highest unloaded continuation part (`1..=active_part`), if any.
    pub fn next_older_part_to_load(&self) -> Option<u32> {
        let active = self.active_part();
        if active == 0 {
            return None;
        }
        (1..=active).rev().find(|p| !self.parts.contains_key(p))
    }

    pub fn has_unloaded_older_parts(&self) -> bool {
        self.next_older_part_to_load().is_some()
    }
}

pub static DM_CONVERSATIONS: GlobalSignal<HashMap<ContractInstanceId, DmConversation>> =
    Global::new(HashMap::new);

/// Reverse index from a continuation part contract ID (`part > 0`) back to
/// `(root_contract_id, part_number)` for routing Freenet responses.
static DM_PART_INDEX: GlobalSignal<HashMap<ContractInstanceId, (ContractInstanceId, u32)>> =
    Global::new(HashMap::new);

/// In-memory (RAM-only, never persisted in plaintext) cache of decrypted DM
/// message texts, shared between `ChatPane` (including reply quote previews)
/// and full-content search in `MessagesView`.
pub static DM_PLAINTEXT_CACHE: GlobalSignal<HashMap<fora_dm_core::DmMessageId, String>> =
    Global::new(HashMap::new);

/// Messages currently being decrypted by the DM delegate so concurrent effects
/// never dispatch duplicate `DecryptMessage` RPCs for the same message.
static DM_DECRYPT_IN_FLIGHT: GlobalSignal<HashSet<fora_dm_core::DmMessageId>> =
    Global::new(HashSet::new);

/// Messages that failed decryption so the UI shows an error fallback instead of
/// staying stuck on `"Decrypting…"` and background tasks do not retry endlessly.
pub static DM_DECRYPT_FAILED: GlobalSignal<HashSet<fora_dm_core::DmMessageId>> =
    Global::new(HashSet::new);

pub fn is_decrypt_failed(msg_id: &fora_dm_core::DmMessageId) -> bool {
    DM_DECRYPT_FAILED.read().contains(msg_id)
}

pub fn contract_key_for(params: &DmParamsV1) -> ContractKey {
    let parameters = Parameters::from(to_cbor_vec(params));
    crate::constants::contract_key_for(WasmAsset::DmContract, parameters)
}

/// Reset cached sync/subscription flags on all DM conversations and continuation
/// parts (`part > 0`) after a WebSocket disconnect so the next load/view
/// re-subscribes without discarding cached UI state.
pub fn reset_sync_state_on_disconnect() {
    DM_CONVERSATIONS.with_mut(|conversations| {
        for conv in conversations.values_mut() {
            conv.synced = false;
            for part in conv.parts.values_mut() {
                part.synced = false;
            }
        }
    });
}

/// Wait until `DM_CONVERSATIONS[contract_id].synced` becomes true (Put/Update
/// confirmed by the Freenet node), up to `timeout_ms`.
async fn wait_for_synced(contract_id: ContractInstanceId, timeout_ms: u64) -> bool {
    let steps = (timeout_ms / 50).max(1);
    for _ in 0..steps {
        let is_synced = DM_CONVERSATIONS
            .peek()
            .get(&contract_id)
            .map(|c| c.synced)
            .unwrap_or(false);
        if is_synced {
            return true;
        }
        crate::util::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// Wait until `DM_CONVERSATIONS[root_id].parts[part].synced` becomes true
/// (`PutResponse` confirmed by the Freenet node), up to `timeout_ms`.
async fn wait_for_part_synced(
    root_id: ContractInstanceId,
    part: u32,
    timeout_ms: u64,
) -> bool {
    let steps = (timeout_ms / 50).max(1);
    for _ in 0..steps {
        let is_synced = DM_CONVERSATIONS
            .peek()
            .get(&root_id)
            .and_then(|c| c.parts.get(&part))
            .map(|p| p.synced)
            .unwrap_or(false);
        if is_synced {
            return true;
        }
        crate::util::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

/// True when the active local DM identity is present in `conversation.state.members` (non-reactive).
pub fn is_local_member_in_conversation_peek(contract_id: ContractInstanceId) -> bool {
    let Some(identity) = dm_delegate::active_identity_for_ops() else {
        return false;
    };
    DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(|conv| {
            conv.state
                .members
                .members
                .iter()
                .any(|m| m.member.identity == identity && m.member.left_at.is_none())
        })
        .unwrap_or(false)
}

async fn sign_conversation_meta(
    identity: fora_dm_core::DmIdentityId,
    state: &DmStateV1,
) -> Result<fora_dm_core::SignatureSet, String> {
    match dm_delegate::send_request(DmDelegateRequestMsg::SignIdentity {
        identity,
        domain: fora_dm_core::DM_META_SIGN_DOMAIN.to_vec(),
        bytes: state.meta_sign_bytes(),
    })
    .await?
    {
        DmDelegateResponseMsg::Signature { signature } => Ok(signature),
        DmDelegateResponseMsg::Error { message } => Err(message),
        other => Err(format!("unexpected SignIdentity response for DM meta: {other:?}")),
    }
}

/// Create a 1:1 conversation contract AND embed a single-use invite token into
/// the initial `ContractRequest::Put` state, then wait for `PutResponse`.
///
/// This eliminates the race where a recipient fetches the contract before the
/// invite delta has propagated (which previously caused `accept_invite` to fail
/// and left the recipient unable to reply with `member not found`), and ensures
/// subsequent `send_message` updates never race ahead of the initial `Put`.
pub async fn create_conversation_with_invite(
    peer: [u8; 32],
    title: Option<String>,
) -> Result<(ContractInstanceId, [u8; 32], u32, [u8; 32]), String> {
    dm_delegate::ensure_identity_and_device().await?;
    let identity = dm_delegate::active_identity_for_ops()
        .ok_or_else(|| "no active profile for the DM identity".to_string())?;
    let devices = dm_delegate::list_devices(identity).await?;
    let device = devices
        .into_iter()
        .find(|device| device.revoked_at.is_none())
        .ok_or_else(|| "the DM identity has no active device".to_string())?;

    let mut conversation_id = [0u8; 32];
    let mut contract_secret = [0u8; 32];
    let mut conversation_key = [0u8; 32];
    OsRng.fill_bytes(&mut conversation_id);
    OsRng.fill_bytes(&mut contract_secret);
    OsRng.fill_bytes(&mut conversation_key);
    let created_at = chrono::Utc::now().timestamp_millis();

    let mut state = match dm_delegate::send_request(DmDelegateRequestMsg::CreateConversation {
        identity,
        device_id: device.device_id,
        conversation_id,
        created_at,
    })
    .await?
    {
        DmDelegateResponseMsg::StateCreated { state } => state,
        DmDelegateResponseMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected CreateConversation response: {other:?}")),
    };
    state.meta_signature = Some(sign_conversation_meta(identity, &state).await?);

    // Embed the single-use invite directly into the initial Put state!
    let mut token = [0u8; 32];
    let mut invite_id = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    OsRng.fill_bytes(&mut invite_id);
    let invite = match dm_delegate::send_request(DmDelegateRequestMsg::CreateInvite {
        identity,
        invite_id,
        conversation_id: state.meta.conversation_id,
        token,
        created_at,
        expires_at: created_at + 7 * 24 * 60 * 60 * 1000,
        bound_identity: None,
    })
    .await?
    {
        DmDelegateResponseMsg::InviteCreated { invite } => invite,
        DmDelegateResponseMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected CreateInvite response: {other:?}")),
    };

    let params = DmParamsV1::root(contract_secret);
    state
        .apply_delta(
            &params,
            &DmStateDeltaV1 {
                invites: Some(vec![invite]),
                ..Default::default()
            },
        )
        .map_err(|error| format!("embed initial DM invite: {error}"))?;
    if let Err(error) = state.verify(&params) {
        return Err(format!("creator state does not verify: {error}"));
    }

    let contract_key = contract_key_for(&params);
    let contract_id = *contract_key.id();
    let key_bytes: [u8; 32] = contract_id
        .as_bytes()
        .try_into()
        .map_err(|_| "contract instance id is not 32 bytes".to_string())?;

    match dm_delegate::send_request(DmDelegateRequestMsg::StoreConversationKey {
        identity,
        contract_key: key_bytes,
        conversation_id,
        key_version: 0,
        key: conversation_key,
        peer,
        title,
        generation: 0,
        created_at,
    })
    .await?
    {
        DmDelegateResponseMsg::Ok => {}
        DmDelegateResponseMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected StoreConversationKey response: {other:?}")),
    }

    let code = load_contract_code(WasmAsset::DmContract).await?;

    DM_CONVERSATIONS.with_mut(|conversations| {
        conversations.insert(
            contract_id,
            DmConversation {
                key: contract_key,
                params: params.clone(),
                state: state.clone(),
                synced: false,
                parts: std::collections::BTreeMap::new(),
            },
        );
    });

    let parameters = Parameters::from(to_cbor_vec(&params));
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        parameters,
    )));
    let request = ContractRequest::Put {
        contract,
        state: WrappedState::new(to_cbor_vec(&state)),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    };
    if let Err(error) = send_contract_request(request).await {
        DM_CONVERSATIONS.with_mut(|conversations| conversations.remove(&contract_id));
        if let Ok(contract_bytes) = <[u8; 32]>::try_from(contract_id.as_bytes()) {
            let _ = dm_delegate::send_request(DmDelegateRequestMsg::RemoveConversation {
                identity,
                contract_key: contract_bytes,
            })
            .await;
        }
        return Err(error);
    }

    // Wait for PutResponse so the contract is live on Freenet before we send
    // any follow-up message delta or notify the recipient's inbox.
    let _ = wait_for_synced(contract_id, 6_000).await;
    info!("Created DM conversation {contract_id} with embedded invite");
    Ok((contract_id, token, 0, conversation_key))
}

/// Fetch the latest state for a conversation already present in the map and
/// keep the node subscribed for real-time message updates.
pub async fn fetch_conversation(contract_id: ContractInstanceId) -> Result<(), String> {
    let key = DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(|conversation| conversation.key)
        .ok_or_else(|| "unknown DM conversation".to_string())?;
    send_contract_request(ContractRequest::Get {
        key: *key.id(),
        return_contract_code: false,
        subscribe: true,
        blocking_subscribe: false,
    })
    .await
}

pub async fn subscribe_conversation(contract_id: ContractInstanceId) -> Result<(), String> {
    let key = DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(|conversation| conversation.key)
        .ok_or_else(|| "unknown DM conversation".to_string())?;
    send_contract_request(ContractRequest::Subscribe {
        key: *key.id(),
        summary: None,
    })
    .await
}

/// Apply a delta locally and publish it to the conversation contract.
pub async fn publish_delta(
    contract_id: ContractInstanceId,
    delta: DmStateDeltaV1,
) -> Result<(), String> {
    let (key, params, next_state, bytes) = {
        let conversations = DM_CONVERSATIONS.peek();
        let conversation = conversations
            .get(&contract_id)
            .ok_or_else(|| "unknown DM conversation".to_string())?;
        let mut next_state = conversation.state.clone();
        next_state
            .apply_delta(&conversation.params, &delta)
            .map_err(|error| format!("apply DM delta: {error}"))?;
        let bytes = encode(&delta).map_err(|error| format!("encode DM delta: {error}"))?;
        (
            conversation.key,
            conversation.params.clone(),
            next_state,
            bytes,
        )
    };

    DM_CONVERSATIONS.with_mut(|conversations| {
        if let Some(conversation) = conversations.get_mut(&contract_id) {
            conversation.state = next_state.clone();
            conversation.synced = false;
        }
    });

    let _ = &params;
    send_contract_request(ContractRequest::Update {
        key,
        data: UpdateData::Delta(bytes.into()),
    })
    .await
}

fn is_dm_instance_id(id: &ContractInstanceId) -> bool {
    DM_CONVERSATIONS.peek().contains_key(id) || DM_PART_INDEX.peek().contains_key(id)
}

fn is_dm_key(key: &ContractKey) -> bool {
    is_dm_instance_id(key.id())
}

fn is_dm_key_synced(id: &ContractInstanceId) -> bool {
    let part_target = DM_PART_INDEX.peek().get(id).copied();
    let conversations = DM_CONVERSATIONS.peek();
    if let Some((root_id, part_num)) = part_target {
        conversations
            .get(&root_id)
            .and_then(|conv| conv.parts.get(&part_num))
            .is_some_and(|part| part.synced)
    } else {
        conversations.get(id).is_some_and(|conv| conv.synced)
    }
}

/// Ensure continuation `part > 0` for `root_id` is registered and fetched/subscribed.
pub async fn ensure_part_loaded(
    root_id: ContractInstanceId,
    part: u32,
) -> Result<(), String> {
    if part == 0 || part > fora_dm_core::MAX_DM_PARTS {
        return Ok(());
    }
    let (conversation_id, creator_id) = DM_CONVERSATIONS
        .peek()
        .get(&root_id)
        .and_then(|c| {
            let id = c.state.meta.conversation_id;
            if id == [0u8; 32] {
                return None;
            }
            let creator = c.state.creator_identity()?;
            Some((id, creator))
        })
        .ok_or_else(|| "DM conversation metadata not synced yet".to_string())?;
    let part_params = DmParamsV1::for_part(conversation_id, creator_id, part);
    let part_key = contract_key_for(&part_params);
    let part_id = *part_key.id();

    let already_synced = DM_CONVERSATIONS
        .peek()
        .get(&root_id)
        .and_then(|c| c.parts.get(&part))
        .map(|p| p.synced)
        .unwrap_or(false);
    if already_synced {
        return Ok(());
    }

    DM_PART_INDEX.with_mut(|idx| {
        idx.insert(part_id, (root_id, part));
    });
    DM_CONVERSATIONS.with_mut(|conversations| {
        if let Some(conv) = conversations.get_mut(&root_id) {
            conv.parts.entry(part).or_insert_with(|| DmPartState {
                key: part_key,
                params: part_params.clone(),
                state: DmStateV1::default(),
                synced: false,
            });
        }
    });

    send_contract_request(ContractRequest::Get {
        key: part_id,
        return_contract_code: false,
        subscribe: true,
        blocking_subscribe: false,
    })
    .await
}

/// Load the next older unloaded continuation part for `root_id`, if any.
pub async fn load_older_part(root_id: ContractInstanceId) -> Result<(), String> {
    let next_part = DM_CONVERSATIONS
        .peek()
        .get(&root_id)
        .and_then(|c| c.next_older_part_to_load());
    if let Some(part) = next_part {
        ensure_part_loaded(root_id, part).await?;
    }
    Ok(())
}

async fn fetch_part_by_key(part_id: ContractInstanceId) -> Result<(), String> {
    send_contract_request(ContractRequest::Get {
        key: part_id,
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    })
    .await
}

async fn fetch_dm_state_only(contract_id: ContractInstanceId) -> Result<(), String> {
    send_contract_request(ContractRequest::Get {
        key: contract_id,
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    })
    .await
}

fn apply_state_to_dm(
    params: &DmParamsV1,
    target_state: &mut DmStateV1,
    target_synced: &mut bool,
    incoming: DmStateV1,
) -> bool {
    if let Err(error) = incoming.verify(params) {
        dioxus::logger::tracing::warn!("Ignoring invalid DM state: {error}");
        return false;
    }
    if target_state.meta.conversation_id == incoming.meta.conversation_id
        && !target_state.members.members.is_empty()
    {
        if let Err(error) = target_state.merge(params, &incoming) {
            dioxus::logger::tracing::warn!(
                "DM state merge failed ({error}); keeping merged/remote state"
            );
            if incoming.messages.messages.len() >= target_state.messages.messages.len()
                && incoming.members.members.len() >= target_state.members.members.len()
            {
                *target_state = incoming;
            }
        }
    } else {
        *target_state = incoming;
    }
    *target_synced = true;
    true
}

pub fn params_bytes_for_instance_id(id: &ContractInstanceId) -> Option<Vec<u8>> {
    if let Some((root_id, part_num)) = DM_PART_INDEX.peek().get(id).copied() {
        return DM_CONVERSATIONS
            .peek()
            .get(&root_id)
            .and_then(|conv| conv.parts.get(&part_num))
            .map(|part| to_cbor_vec(&part.params));
    }
    DM_CONVERSATIONS
        .peek()
        .get(id)
        .map(|conv| to_cbor_vec(&conv.params))
}

pub fn find_instance_by_id_str(id_str: &str) -> Option<(ContractInstanceId, Vec<u8>)> {
    if let Some((&part_id, &(root_id, part_num))) = DM_PART_INDEX
        .peek()
        .iter()
        .find(|(id, _)| id.to_string() == id_str)
    {
        return DM_CONVERSATIONS
            .peek()
            .get(&root_id)
            .and_then(|conv| conv.parts.get(&part_num))
            .map(|part| (part_id, to_cbor_vec(&part.params)));
    }
    DM_CONVERSATIONS
        .peek()
        .iter()
        .find(|(id, _)| id.to_string() == id_str)
        .map(|(&id, conv)| (id, to_cbor_vec(&conv.params)))
}

pub fn is_dm_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => is_dm_key(key),
        ContractResponse::NotFound { instance_id } => is_dm_instance_id(instance_id),
        _ => false,
    }
}

/// Route a contract response that belongs to a DM conversation (root `part 0` or continuation `part > 0`).
pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            if !is_dm_key(&key) {
                return Ok(());
            }
            if state.as_ref().is_empty() {
                return Ok(());
            }
            let decoded = decode_state(state.as_ref())
                .map_err(|error| format!("decode DM state: {error}"))?;
            let part_target = DM_PART_INDEX.peek().get(key.id()).copied();
            let mut auto_load_active: Option<(ContractInstanceId, u32)> = None;
            DM_CONVERSATIONS.with_mut(|conversations| {
                if let Some((root_id, part_num)) = part_target {
                    if let Some(conv) = conversations.get_mut(&root_id) {
                        if let Some(part_state) = conv.parts.get_mut(&part_num) {
                            apply_state_to_dm(
                                &part_state.params,
                                &mut part_state.state,
                                &mut part_state.synced,
                                decoded,
                            );
                        }
                    }
                } else if let Some(conversation) = conversations.get_mut(key.id()) {
                    apply_state_to_dm(
                        &conversation.params,
                        &mut conversation.state,
                        &mut conversation.synced,
                        decoded,
                    );
                    let active = conversation.active_part();
                    if active > 0
                        && !conversation
                            .parts
                            .get(&active)
                            .map(|part| part.synced)
                            .unwrap_or(false)
                    {
                        auto_load_active = Some((*key.id(), active));
                    }
                }
            });
            if let Some((root_id, active_part)) = auto_load_active {
                let _ = ensure_part_loaded(root_id, active_part).await;
            }
            let notify_id = part_target.map(|(root_id, _)| root_id).unwrap_or(*key.id());
            crate::components::app::dm_inbox_contract::on_conversation_state_updated(notify_id);
        }
        ContractResponse::PutResponse { key } => {
            mark_synced(&key);
            if let Err(err) = send_contract_request(ContractRequest::Subscribe {
                key: *key.id(),
                summary: None,
            })
            .await
            {
                dioxus::logger::tracing::warn!(
                    "Failed to subscribe to DM contract {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            mark_synced(&key);
        }
        ContractResponse::UpdateNotification { key, update } => {
            if !is_dm_key(&key) {
                return Ok(());
            }
            let part_target = DM_PART_INDEX.peek().get(key.id()).copied();
            let mut applied = false;
            let mut auto_load_active: Option<(ContractInstanceId, u32)> = None;
            DM_CONVERSATIONS.with_mut(|conversations| {
                let (params, state_ref, synced_ref): (&DmParamsV1, &mut DmStateV1, &mut bool) =
                    if let Some((root_id, part_num)) = part_target {
                        let Some(conv) = conversations.get_mut(&root_id) else {
                            return;
                        };
                        let Some(part_state) = conv.parts.get_mut(&part_num) else {
                            return;
                        };
                        (&part_state.params, &mut part_state.state, &mut part_state.synced)
                    } else {
                        let Some(conv) = conversations.get_mut(key.id()) else {
                            return;
                        };
                        (&conv.params, &mut conv.state, &mut conv.synced)
                    };
                match &update {
                    UpdateData::State(bytes) if !bytes.as_ref().is_empty() => {
                        if let Ok(incoming) = decode_state(bytes.as_ref()) {
                            if apply_state_to_dm(params, state_ref, synced_ref, incoming) {
                                applied = true;
                            }
                        }
                    }
                    UpdateData::Delta(bytes) if !bytes.as_ref().is_empty() => {
                        if let Ok(delta) = decode_delta(bytes.as_ref()) {
                            if state_ref.apply_delta(params, &delta).is_ok() {
                                *synced_ref = true;
                                applied = true;
                            }
                        }
                    }
                    UpdateData::StateAndDelta { state, delta } => {
                        let mut ok = false;
                        if !state.as_ref().is_empty() {
                            if let Ok(incoming) = decode_state(state.as_ref()) {
                                if apply_state_to_dm(params, state_ref, synced_ref, incoming) {
                                    ok = true;
                                }
                            }
                        }
                        if !delta.as_ref().is_empty() {
                            if let Ok(d) = decode_delta(delta.as_ref()) {
                                if state_ref.apply_delta(params, &d).is_ok() {
                                    ok = true;
                                }
                            }
                        }
                        if ok {
                            *synced_ref = true;
                            applied = true;
                        }
                    }
                    _ => {}
                }
                if part_target.is_none() {
                    if let Some(conv) = conversations.get(key.id()) {
                        let active = conv.active_part();
                        if active > 0
                            && !conv
                                .parts
                                .get(&active)
                                .map(|part| part.synced)
                                .unwrap_or(false)
                        {
                            auto_load_active = Some((*key.id(), active));
                        }
                    }
                }
            });
            if !applied {
                if part_target.is_some() {
                    fetch_part_by_key(*key.id()).await?;
                } else {
                    fetch_dm_state_only(*key.id()).await?;
                }
            }
            if let Some((root_id, active_part)) = auto_load_active {
                let _ = ensure_part_loaded(root_id, active_part).await;
            }
            let notify_id = part_target.map(|(root_id, _)| root_id).unwrap_or(*key.id());
            crate::components::app::dm_inbox_contract::on_conversation_state_updated(notify_id);
        }
        ContractResponse::SubscribeResponse { key, subscribed } => {
            if subscribed && is_dm_key(&key) && !is_dm_key_synced(key.id()) {
                fetch_dm_state_only(*key.id()).await?;
            }
        }
        ContractResponse::NotFound { instance_id } => {
            if let Some(params_bytes) = params_bytes_for_instance_id(&instance_id) {
                let _ = crate::components::app::contract_migration::maybe_start_standalone_probe(
                    crate::components::app::contract_migration::ContractKind::Dm,
                    instance_id,
                    params_bytes,
                )
                .await;
            }
        }
        _ => {}
    }
    Ok(())
}

fn mark_synced(key: &ContractKey) {
    let part_target = DM_PART_INDEX.peek().get(key.id()).copied();
    DM_CONVERSATIONS.with_mut(|conversations| {
        if let Some((root_id, part_num)) = part_target {
            if let Some(conv) = conversations.get_mut(&root_id) {
                if let Some(part_state) = conv.parts.get_mut(&part_num) {
                    part_state.synced = true;
                }
            }
        } else if let Some(conversation) = conversations.get_mut(key.id()) {
            conversation.synced = true;
        }
    });
}

async fn send_contract_request(request: ContractRequest<'static>) -> Result<(), String> {
    let client_request = ClientRequest::ContractOp(request);
    crate::components::app::send_client_request(client_request)
        .await
        .map_err(|error| format!("send DM contract request: {error}"))
}

pub fn conversations() -> Vec<(ContractInstanceId, DmConversation)> {
    let mut values: Vec<_> = DM_CONVERSATIONS
        .read()
        .iter()
        .map(|(id, conversation)| (*id, conversation.clone()))
        .collect();
    values.compact_sort_by_key(|(_, conversation)| {
        std::cmp::Reverse(
            crate::components::app::dm_inbox_contract::latest_activity_for_conversation(
                conversation,
            ),
        )
    });
    values
}

pub struct DmJoinLink {
    pub contract_id: ContractInstanceId,
    pub token: [u8; 32],
    pub key_version: u32,
    pub key: [u8; 32],
}

pub fn parse_join_link(input: &str) -> Result<DmJoinLink, String> {
    let trimmed = input.trim();
    // Accept `https://freenet.org/open/#<site-id>/?route=/dm/join/...`,
    // `https://freenet.org/open#<site-id>/#/dm/join/...`, and direct `<base>#/dm/join/...` URLs.
    let fragment = trimmed
        .split_once("/dm/join/")
        .map(|(_, rest)| {
            let rest = rest.split(['&', '#']).next().unwrap_or(rest);
            format!("dm/join/{rest}")
        })
        .unwrap_or_else(|| trimmed.split('#').next_back().unwrap_or(trimmed).to_string());
    let parts: Vec<&str> = fragment
        .trim_start_matches('#')
        .trim_start_matches('/')
        .split('/')
        .collect();
    let parts = if parts.first() == Some(&"dm") {
        parts
    } else {
        return Err("This is not a Fora DM link.".to_string());
    };
    if parts.len() != 6 || parts[1] != "join" {
        return Err("The DM invite link is incomplete.".to_string());
    }
    let contract_id = parts[2]
        .parse::<ContractInstanceId>()
        .map_err(|_| "The DM contract id is not valid.".to_string())?;
    let token_bytes = bs58::decode(parts[3])
        .into_vec()
        .map_err(|_| "The invite token is not valid.".to_string())?;
    let token: [u8; 32] = token_bytes
        .try_into()
        .map_err(|_| "The invite token is not valid.".to_string())?;
    let key_version = parts[4]
        .parse::<u32>()
        .map_err(|_| "The conversation key version is not valid.".to_string())?;
    let key_bytes = bs58::decode(parts[5])
        .into_vec()
        .map_err(|_| "The conversation key is not valid.".to_string())?;
    let key: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| "The conversation key is not valid.".to_string())?;
    Ok(DmJoinLink {
        contract_id,
        token,
        key_version,
        key,
    })
}

fn conversation_identity(
    contract_id: ContractInstanceId,
) -> Result<(ContractKey, fora_dm_core::DmIdentityId), String> {
    let key = DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(|conversation| conversation.key)
        .ok_or_else(|| "unknown DM conversation".to_string())?;
    let identity = dm_delegate::active_identity_for_ops()
        .ok_or_else(|| "no active profile for the DM identity".to_string())?;
    Ok((key, identity))
}

pub async fn join_conversation_with_meta(
    contract_id: ContractInstanceId,
    identity: fora_dm_core::DmIdentityId,
    key_version: u32,
    key: [u8; 32],
    peer: [u8; 32],
    title: Option<String>,
) -> Result<(), String> {
    let code_hash = WasmAsset::DmContract.code_hash();
    let contract_key = ContractKey::from_id_and_code(contract_id, code_hash);
    let params = DmParamsV1::root([0u8; 32]);
    DM_CONVERSATIONS.with_mut(|conversations| {
        conversations.entry(contract_id).or_insert_with(|| DmConversation {
            key: contract_key,
            params: params.clone(),
            state: DmStateV1::default(),
            synced: false,
            parts: std::collections::BTreeMap::new(),
        });
    });

    let key_bytes: [u8; 32] = contract_id
        .as_bytes()
        .try_into()
        .map_err(|_| "contract instance id is not 32 bytes".to_string())?;
    match dm_delegate::send_request(DmDelegateRequestMsg::StoreConversationKey {
        identity,
        contract_key: key_bytes,
        conversation_id: [0u8; 32],
        key_version,
        key,
        peer,
        title,
        generation: 0,
        created_at: chrono::Utc::now().timestamp_millis(),
    })
    .await?
    {
        DmDelegateResponseMsg::Ok => {}
        DmDelegateResponseMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected StoreConversationKey response: {other:?}")),
    }
    // A newly stored key may allow previously failed messages in this chat to decrypt.
    let existing_msg_ids: Vec<fora_dm_core::DmMessageId> = DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(|c| c.state.messages.messages.iter().map(|m| m.message.id).collect())
        .unwrap_or_default();
    if !existing_msg_ids.is_empty() {
        DM_DECRYPT_FAILED.with_mut(|failed| {
            for id in existing_msg_ids {
                failed.remove(&id);
            }
        });
    }
    fetch_conversation(contract_id).await
}

/// Verify the invite token in the fetched state and add the local member.
pub async fn accept_invite(
    contract_id: ContractInstanceId,
    identity: fora_dm_core::DmIdentityId,
    token: [u8; 32],
) -> Result<(), String> {
    let state = DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(|conversation| conversation.state.clone())
        .ok_or_else(|| "unknown DM conversation".to_string())?;
    let expected = fora_dm_core::invite_verifying_key(&token);
    if !state
        .invites
        .invites
        .iter()
        .any(|invite| invite.invite_verifying_key == expected && invite.used_at.is_none())
    {
        return Err("invite token is missing, expired or already used".to_string());
    }
    if state
        .members
        .members
        .iter()
        .any(|member| member.member.identity == identity)
    {
        dioxus::logger::tracing::info!(
            "DM join: identity {} is already a member",
            bs58::encode(identity).into_string()
        );
        return Ok(());
    }
    dioxus::logger::tracing::info!(
        "DM join: adding identity {}",
        bs58::encode(identity).into_string()
    );
    let devices = dm_delegate::list_devices(identity).await?;
    dioxus::logger::tracing::info!("DM join: {} local device(s)", devices.len());
    let device = devices
        .into_iter()
        .find(|device| device.revoked_at.is_none())
        .ok_or_else(|| "the DM identity has no active device".to_string())?;
    dioxus::logger::tracing::info!("DM join: creating the join member");
    let member = match dm_delegate::send_request(DmDelegateRequestMsg::CreateJoinMember {
        identity,
        device_id: device.device_id,
        conversation_id: state.meta.conversation_id,
        join_token: Some(token),
        created_at: chrono::Utc::now().timestamp_millis(),
    })
    .await?
    {
        DmDelegateResponseMsg::JoinMemberCreated { member } => member,
        DmDelegateResponseMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected CreateJoinMember response: {other:?}")),
    };
    dioxus::logger::tracing::info!("DM join: publishing the member delta");
    publish_delta(
        contract_id,
        DmStateDeltaV1 {
            members: Some(vec![member]),
            ..Default::default()
        },
    )
    .await
}

/// Join from a link: register the key, fetch the state, verify the token and
/// add the local member.
pub async fn join_from_link(
    contract_id: ContractInstanceId,
    token: [u8; 32],
    key_version: u32,
    key: [u8; 32],
) -> Result<(), String> {
    join_from_link_with_meta(contract_id, token, key_version, key, [0u8; 32], None).await
}

pub async fn join_from_link_with_meta(
    contract_id: ContractInstanceId,
    token: [u8; 32],
    key_version: u32,
    key: [u8; 32],
    peer: [u8; 32],
    title: Option<String>,
) -> Result<(), String> {
    dioxus::logger::tracing::info!("DM join: resolving active DM identity");
    // Ensure the DM identity matches the active board profile (same identity
    // that `send_message` uses via `active_identity_for_ops()`), falling back
    // to `wait_for_active_identity()` only when no board is open yet.
    let _ = dm_delegate::ensure_identity_and_device().await;
    let identity = match dm_delegate::identity_id_for_active_profile() {
        Some(id) => id,
        None => dm_delegate::wait_for_active_identity()
            .await
            .ok_or_else(|| "no active DM identity on this device".to_string())?,
    };
    *crate::components::app::dm_delegate::ACTIVE_IDENTITY_OVERRIDE.write() = Some(identity);
    dm_delegate::ensure_device_for_identity(identity).await?;
    join_from_link_for_identity(contract_id, identity, token, key_version, key, peer, title).await
}

/// Join a DM conversation for an explicit board/profile signing seed (e.g. an
/// incoming DM inbox invite belonging to a non-active board) without clobbering
/// `ACTIVE_IDENTITY_OVERRIDE` or leaving another identity's conversation in the
/// active profile's in-memory `DM_CONVERSATIONS`.
pub async fn join_from_link_with_meta_for_seed(
    contract_id: ContractInstanceId,
    token: [u8; 32],
    key_version: u32,
    key: [u8; 32],
    peer: [u8; 32],
    title: Option<String>,
    profile_seed: [u8; 32],
) -> Result<fora_dm_core::DmIdentityId, String> {
    dioxus::logger::tracing::info!("DM join: resolving explicit DM identity for inbox invite");
    let identity = dm_delegate::ensure_identity_and_device_for_seed(profile_seed).await?;
    let was_active_identity = dm_delegate::active_identity_for_ops() == Some(identity);
    let already_in_memory = DM_CONVERSATIONS.peek().contains_key(&contract_id);
    let result = join_from_link_for_identity(
        contract_id,
        identity,
        token,
        key_version,
        key,
        peer,
        title,
    )
    .await;
    // If this invite belongs to a non-active identity and the user is still not
    // viewing that identity, drop the temporary entry from `DM_CONVERSATIONS` so
    // the active profile's UI/decrypt loop does not attempt to decrypt it with
    // the wrong identity. Switching to that board loads it from `dm-delegate`.
    let still_foreign = dm_delegate::active_identity_for_ops() != Some(identity);
    if !was_active_identity && !already_in_memory && still_foreign {
        DM_CONVERSATIONS.with_mut(|conversations| {
            conversations.remove(&contract_id);
        });
        DM_PART_INDEX.with_mut(|idx| {
            idx.retain(|_, (root, _)| *root != contract_id);
        });
    }
    result.map(|()| identity)
}

async fn join_from_link_for_identity(
    contract_id: ContractInstanceId,
    identity: fora_dm_core::DmIdentityId,
    token: [u8; 32],
    key_version: u32,
    key: [u8; 32],
    peer: [u8; 32],
    title: Option<String>,
) -> Result<(), String> {
    dioxus::logger::tracing::info!("DM join: registering the conversation");
    join_conversation_with_meta(contract_id, identity, key_version, key, peer, title).await?;
    let expected_vk = fora_dm_core::invite_verifying_key(&token);
    for attempt in 0..80u32 {
        let ready = DM_CONVERSATIONS
            .peek()
            .get(&contract_id)
            .map(|conversation| {
                conversation
                    .state
                    .members
                    .members
                    .iter()
                    .any(|m| m.member.identity == identity)
                    || conversation
                        .state
                        .invites
                        .invites
                        .iter()
                        .any(|i| i.invite_verifying_key == expected_vk && i.used_at.is_none())
            })
            .unwrap_or(false);
        if ready {
            break;
        }
        // Re-fetch every ~1.5s while waiting in case the Put/Update was still propagating.
        if attempt > 0 && attempt % 6 == 0 {
            let _ = fetch_conversation(contract_id).await;
        }
        crate::util::sleep(std::time::Duration::from_millis(250)).await;
    }
    dioxus::logger::tracing::info!("DM join: accepting the invite");
    let result = accept_invite(contract_id, identity, token).await;
    match &result {
        Ok(()) => {
            let _ = wait_for_synced(contract_id, 4_000).await;
            dioxus::logger::tracing::info!("DM join: accepted");
        }
        Err(error) => dioxus::logger::tracing::error!("DM join failed: {error}"),
    }
    result
}

pub async fn send_message_with_reply(
    contract_id: ContractInstanceId,
    text: String,
    reply_to: Option<fora_dm_core::DmMessageId>,
) -> Result<(), String> {
    encrypt_and_send_dm(
        contract_id,
        text,
        fora_dm_core::CONTENT_TYPE_TEXT,
        reply_to,
    )
    .await
}

/// Send an E2EE reaction toggle event targeting `target_id` as a
/// `CONTENT_TYPE_SYSTEM` message with `reply_to = Some(target_id)`.
pub async fn send_reaction(
    contract_id: ContractInstanceId,
    target_id: fora_dm_core::DmMessageId,
    emoji: String,
    active: bool,
) -> Result<(), String> {
    if crate::components::app::dm_inbox_contract::is_conversation_peer_blocked(contract_id) {
        return Err("You blocked this user. Unblock them to react.".to_string());
    }
    let payload = DmReactionPayload { emoji, active };
    let json = freenet_stdlib::prelude::serde_json::to_string(&payload)
        .map_err(|e| format!("encode DM reaction: {e}"))?;
    let plaintext = format!("{DM_REACTION_PREFIX}{json}");
    encrypt_and_send_dm(
        contract_id,
        plaintext,
        fora_dm_core::CONTENT_TYPE_SYSTEM,
        Some(target_id),
    )
    .await
}

async fn encrypt_and_send_dm(
    contract_id: ContractInstanceId,
    plaintext: String,
    content_type: u16,
    reply_to: Option<fora_dm_core::DmMessageId>,
) -> Result<(), String> {
    let (contract_key, identity) = conversation_identity(contract_id)?;
    let key_bytes: [u8; 32] = contract_key
        .id()
        .as_bytes()
        .try_into()
        .map_err(|_| "contract instance id is not 32 bytes".to_string())?;
    let key_version = match dm_delegate::send_request(
        DmDelegateRequestMsg::GetLatestConversationKey {
            identity,
            contract_key: key_bytes,
        },
    )
    .await?
    {
        DmDelegateResponseMsg::ConversationKey {
            key_version: Some(version),
            ..
        } => version,
        DmDelegateResponseMsg::Error { message } => return Err(message),
        _ => return Err("conversation key is not available".to_string()),
    };
    let devices = dm_delegate::list_devices(identity).await?;
    let device = devices
        .into_iter()
        .find(|device| device.revoked_at.is_none())
        .ok_or_else(|| "the DM identity has no active device".to_string())?;
    let mut attempt = 0u8;
    let (target_part, message) = loop {
        let (conversation_id, target_part) = {
            let convs = DM_CONVERSATIONS.peek();
            let conv = convs
                .get(&contract_id)
                .ok_or_else(|| "unknown DM conversation".to_string())?;
            let active = conv.active_part();
            let target_state = if active == 0 {
                &conv.state
            } else if let Some(part) = conv.parts.get(&active) {
                &part.state
            } else {
                &conv.state
            };
            let needs_rotation =
                target_state.needs_next_part() && active < fora_dm_core::MAX_DM_PARTS;
            let part = if needs_rotation { active + 1 } else { active };
            (conv.state.meta.conversation_id, part)
        };
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let message = match dm_delegate::send_request(DmDelegateRequestMsg::EncryptMessage {
            identity,
            device_id: device.device_id,
            contract_key: key_bytes,
            conversation_id,
            part: target_part,
            key_version,
            plaintext: plaintext.as_bytes().to_vec(),
            content_type,
            reply_to,
            created_at: chrono::Utc::now().timestamp_millis(),
            nonce,
        })
        .await?
        {
            DmDelegateResponseMsg::MessageCreated { message } => message,
            DmDelegateResponseMsg::Error { message } => return Err(message),
            other => return Err(format!("unexpected EncryptMessage response: {other:?}")),
        };
        let current_active = DM_CONVERSATIONS
            .peek()
            .get(&contract_id)
            .map(|conv| conv.active_part())
            .unwrap_or(target_part);
        if current_active > target_part {
            if attempt == 0 {
                attempt += 1;
                continue;
            }
            return Err("DM conversation rotated while sending; please retry".to_string());
        }
        break (target_part, message);
    };
    let msg_id = message.message.id;
    DM_PLAINTEXT_CACHE.with_mut(|cache| {
        cache.insert(msg_id, plaintext);
    });
    publish_message_with_rotation(
        contract_id,
        identity,
        device.device_id,
        target_part,
        message,
    )
    .await
}

async fn sign_generation_with_device(
    identity: fora_dm_core::DmIdentityId,
    device_id: fora_dm_core::DmDeviceId,
    gen: &fora_dm_core::DmGenerationV1,
) -> Result<fora_dm_core::SignatureSet, String> {
    match dm_delegate::send_request(DmDelegateRequestMsg::SignDevice {
        identity,
        device_id,
        domain: fora_dm_core::DM_SIGN_DOMAIN.to_vec(),
        bytes: fora_dm_core::generation_sign_bytes(gen),
    })
    .await?
    {
        DmDelegateResponseMsg::Signature { signature } => Ok(signature),
        DmDelegateResponseMsg::Error { message } => Err(message),
        other => Err(format!("unexpected SignDevice response for DM generation: {other:?}")),
    }
}

/// Publish a DM message to the active conversation part, automatically opening
/// `part + 1` and updating `part 0`'s signed generation pointer once the active
/// part reaches `MAX_MESSAGES` or 85% of `MAX_STATE_BYTES`.
async fn publish_message_with_rotation(
    root_id: ContractInstanceId,
    identity: fora_dm_core::DmIdentityId,
    device_id: fora_dm_core::DmDeviceId,
    target_part: u32,
    message: fora_dm_core::AuthorizedDmMessage,
) -> Result<(), String> {
    let (active_part, needs_rotation, root_state, prev_contract_bytes) = {
        let convs = DM_CONVERSATIONS.peek();
        let conv = convs
            .get(&root_id)
            .ok_or_else(|| "unknown DM conversation".to_string())?;
        let active = conv.active_part();
        let prev_key = if active == 0 {
            conv.key
        } else if let Some(part) = conv.parts.get(&active) {
            part.key
        } else {
            conv.key
        };
        let prev_bytes: [u8; 32] = prev_key
            .id()
            .as_bytes()
            .try_into()
            .unwrap_or([0u8; 32]);
        (
            active,
            target_part > active && target_part <= fora_dm_core::MAX_DM_PARTS,
            conv.state.clone(),
            prev_bytes,
        )
    };

    if active_part > target_part {
        return Err("DM conversation rotated while sending; please retry".to_string());
    }

    if needs_rotation {
        let next_part = target_part;
        let creator_id = root_state
            .creator_identity()
            .ok_or_else(|| "DM conversation creator not synced yet".to_string())?;
        let part_params =
            DmParamsV1::for_part(root_state.meta.conversation_id, creator_id, next_part);
        let part_key = contract_key_for(&part_params);
        let part_id = *part_key.id();
        let mut part_state = root_state.new_continuation_part();
        part_state
            .apply_delta(
                &part_params,
                &DmStateDeltaV1 {
                    messages: Some(vec![message]),
                    ..Default::default()
                },
            )
            .map_err(|e| format!("prepare DM part {next_part}: {e}"))?;

        let code = load_contract_code(WasmAsset::DmContract).await?;
        DM_PART_INDEX.with_mut(|idx| {
            idx.insert(part_id, (root_id, next_part));
        });
        DM_CONVERSATIONS.with_mut(|conversations| {
            if let Some(conv) = conversations.get_mut(&root_id) {
                conv.parts.insert(
                    next_part,
                    DmPartState {
                        key: part_key,
                        params: part_params.clone(),
                        state: part_state.clone(),
                        synced: false,
                    },
                );
            }
        });

        let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code,
            Parameters::from(to_cbor_vec(&part_params)),
        )));
        if let Err(err) = send_contract_request(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&part_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        })
        .await
        {
            DM_PART_INDEX.with_mut(|idx| {
                idx.remove(&part_id);
            });
            DM_CONVERSATIONS.with_mut(|conversations| {
                if let Some(conv) = conversations.get_mut(&root_id) {
                    conv.parts.remove(&next_part);
                }
            });
            return Err(err);
        }

        // Wait for PutResponse on the new continuation part before advertising
        // the generation pointer on `part 0` so peers never follow a dangling part.
        if !wait_for_part_synced(root_id, next_part, 6_000).await {
            DM_PART_INDEX.with_mut(|idx| {
                idx.remove(&part_id);
            });
            DM_CONVERSATIONS.with_mut(|conversations| {
                if let Some(conv) = conversations.get_mut(&root_id) {
                    if conv.parts.get(&next_part).is_some_and(|p| !p.synced) {
                        conv.parts.remove(&next_part);
                    }
                }
            });
            return Err(format!(
                "timed out waiting for DM continuation part {next_part} confirmation"
            ));
        }

        let next_bytes: [u8; 32] = part_id.as_bytes().try_into().unwrap_or([0u8; 32]);
        let mut gen = fora_dm_core::DmGenerationV1 {
            conversation_id: root_state.meta.conversation_id,
            generation: next_part,
            previous_contract: Some(prev_contract_bytes),
            next_contract: Some(next_bytes),
            closed_at: Some(chrono::Utc::now().timestamp_millis()),
            signer: device_id,
            signature: None,
        };
        gen.signature = Some(sign_generation_with_device(identity, device_id, &gen).await?);
        publish_delta(
            root_id,
            DmStateDeltaV1 {
                generation: Some(gen),
                ..Default::default()
            },
        )
        .await?;
        return Ok(());
    }

    if active_part == 0 {
        return publish_delta(
            root_id,
            DmStateDeltaV1 {
                messages: Some(vec![message]),
                ..Default::default()
            },
        )
        .await;
    }

    // Active part > 0: publish directly to the continuation part contract, syncing
    // any newer member/device records from `part 0` alongside the message.
    let creator_id = root_state
        .creator_identity()
        .ok_or_else(|| "DM conversation creator not synced yet".to_string())?;
    let part_params =
        DmParamsV1::for_part(root_state.meta.conversation_id, creator_id, active_part);
    let part_key = contract_key_for(&part_params);
    let part_id = *part_key.id();
    let (next_state, delta_bytes) = {
        let convs = DM_CONVERSATIONS.peek();
        let conv = convs
            .get(&root_id)
            .ok_or_else(|| "unknown DM conversation".to_string())?;
        let mut current_part_state = conv
            .parts
            .get(&active_part)
            .map(|p| p.state.clone())
            .filter(|s| !s.members.members.is_empty())
            .unwrap_or_else(|| root_state.new_continuation_part());
        let needs_member_sync = current_part_state.members != root_state.members;
        let delta = DmStateDeltaV1 {
            members: needs_member_sync.then(|| root_state.members.members.clone()),
            messages: Some(vec![message]),
            ..Default::default()
        };
        current_part_state
            .apply_delta(&part_params, &delta)
            .map_err(|e| format!("apply DM part {active_part} delta: {e}"))?;
        let bytes = encode(&delta).map_err(|e| format!("encode DM part delta: {e}"))?;
        (current_part_state, bytes)
    };

    DM_PART_INDEX.with_mut(|idx| {
        idx.insert(part_id, (root_id, active_part));
    });
    DM_CONVERSATIONS.with_mut(|conversations| {
        if let Some(conv) = conversations.get_mut(&root_id) {
            conv.parts.insert(
                active_part,
                DmPartState {
                    key: part_key,
                    params: part_params,
                    state: next_state,
                    synced: false,
                },
            );
        }
    });

    send_contract_request(ContractRequest::Update {
        key: part_key,
        data: UpdateData::Delta(delta_bytes.into()),
    })
    .await
}

fn is_transient_decrypt_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("disconnected")
        || lower.contains("cancelled")
        || lower.contains("canceled")
        || lower.contains("not open")
        || lower.contains("send dm")
        || lower.contains("channel")
        || lower.contains("already in progress")
        || lower.contains("not synced")
        || lower.contains("unknown dm conversation")
        || lower.contains("no active profile")
        || lower.contains("sender device verifying keys not found")
}

pub async fn decrypt_message(
    contract_id: ContractInstanceId,
    message: fora_dm_core::AuthorizedDmMessage,
) -> Result<String, String> {
    if let Some(cached) = DM_PLAINTEXT_CACHE.peek().get(&message.message.id).cloned() {
        return Ok(cached);
    }
    let msg_id = message.message.id;
    if DM_DECRYPT_IN_FLIGHT.peek().contains(&msg_id) {
        return Err("decryption already in progress".to_string());
    }
    DM_DECRYPT_IN_FLIGHT.with_mut(|set| {
        set.insert(msg_id);
    });
    let result = async {
        let (contract_key, identity) = conversation_identity(contract_id)?;
        let key_bytes: [u8; 32] = contract_key
            .id()
            .as_bytes()
            .try_into()
            .map_err(|_| "contract instance id is not 32 bytes".to_string())?;
        let (conversation_id, message_part, device_vks) = {
            let convs = DM_CONVERSATIONS.peek();
            let conv = convs
                .get(&contract_id)
                .ok_or_else(|| "unknown DM conversation".to_string())?;
            let part = if conv.state.messages.messages.iter().any(|m| m.message.id == msg_id) {
                0
            } else {
                conv.parts
                    .iter()
                    .find_map(|(&p, part_state)| {
                        part_state
                            .state
                            .messages
                            .messages
                            .iter()
                            .any(|m| m.message.id == msg_id)
                            .then_some(p)
                    })
                    .unwrap_or(message.message.part)
            };
            let vks = conv
                .state
                .device(&message.message.author, &message.message.device)
                .or_else(|| conv.state.device_any(&message.message.device))
                .or_else(|| {
                    conv.parts.values().find_map(|p| {
                        p.state
                            .device(&message.message.author, &message.message.device)
                            .or_else(|| p.state.device_any(&message.message.device))
                    })
                })
                .map(|dev| dev.verifying_keys.clone())
                .ok_or_else(|| "sender device verifying keys not found in conversation".to_string())?;
            (conv.state.meta.conversation_id, part, vks)
        };
        let bytes = dm_delegate::decrypt_message(
            identity,
            key_bytes,
            conversation_id,
            message_part,
            device_vks,
            message,
        )
        .await?;
        Ok::<String, String>(String::from_utf8_lossy(&bytes).to_string())
    }
    .await;
    DM_DECRYPT_IN_FLIGHT.with_mut(|set| {
        set.remove(&msg_id);
    });
    match result {
        Ok(text) => {
            DM_DECRYPT_FAILED.with_mut(|failed| {
                failed.remove(&msg_id);
            });
            DM_PLAINTEXT_CACHE.with_mut(|cache| {
                cache.insert(msg_id, text.clone());
            });
            Ok(text)
        }
        Err(err) => {
            if !is_transient_decrypt_error(&err) {
                DM_DECRYPT_FAILED.with_mut(|failed| {
                    failed.insert(msg_id);
                });
            }
            Err(err)
        }
    }
}

/// Decrypt all visible messages (and reaction control messages targeting visible
/// messages) in `contract_id` not yet cached, in-flight, or permanently failed.
pub async fn decrypt_and_cache_conversation(contract_id: ContractInstanceId) {
    let my_id = dm_delegate::active_identity_for_ops();
    let blocked_at =
        crate::components::app::dm_inbox_contract::blocked_at_for_conversation_peek(contract_id);
    let pending: Vec<fora_dm_core::AuthorizedDmMessage> = {
        let convs = DM_CONVERSATIONS.peek();
        let cache = DM_PLAINTEXT_CACHE.peek();
        let in_flight = DM_DECRYPT_IN_FLIGHT.peek();
        let failed = DM_DECRYPT_FAILED.peek();
        convs
            .get(&contract_id)
            .map(|c| {
                let all_msgs = c.all_messages();
                let visible_ids: HashSet<fora_dm_core::DmMessageId> = all_msgs
                    .iter()
                    .filter(|m| {
                        crate::components::app::dm_inbox_contract::is_message_visible_peek(
                            contract_id,
                            m,
                            my_id,
                        )
                    })
                    .map(|m| m.message.id)
                    .collect();
                all_msgs
                    .into_iter()
                    .filter(|m| {
                        if cache.contains_key(&m.message.id)
                            || in_flight.contains(&m.message.id)
                            || failed.contains(&m.message.id)
                        {
                            return false;
                        }
                        if visible_ids.contains(&m.message.id) {
                            return true;
                        }
                        // Also decrypt reaction control messages targeting visible messages
                        // (unless sent by a blocked peer after `blocked_at`).
                        if m.message.content_type == fora_dm_core::CONTENT_TYPE_SYSTEM {
                            if let Some(target_id) = m.message.reply_to {
                                if visible_ids.contains(&target_id) {
                                    let hidden_by_block = blocked_at.is_some_and(|ba| {
                                        my_id != Some(m.message.author)
                                            && m.message.created_at >= ba
                                    });
                                    return !hidden_by_block;
                                }
                            }
                        }
                        false
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    for msg in pending {
        let _ = decrypt_message(contract_id, msg).await;
    }
}

/// Rebuild the local conversation map from the delegate index after a reload
/// or a profile switch, then fetch each state.
pub async fn load_conversations() -> Result<(), String> {
    let identity = dm_delegate::active_identity_for_ops()
        .ok_or_else(|| "no active profile for the DM identity".to_string())?;
    let conversations = match dm_delegate::send_request(
        DmDelegateRequestMsg::ListConversations { identity },
    )
    .await?
    {
        DmDelegateResponseMsg::Conversations { conversations } => conversations,
        DmDelegateResponseMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected ListConversations response: {other:?}")),
    };
    let code_hash = WasmAsset::DmContract.code_hash();
    static LOADED_DM_IDENTITY: std::sync::LazyLock<
        std::sync::Mutex<Option<fora_dm_core::DmIdentityId>>,
    > = std::sync::LazyLock::new(|| std::sync::Mutex::new(None));
    let identity_changed = {
        let mut guard = LOADED_DM_IDENTITY
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let changed = *guard != Some(identity);
        *guard = Some(identity);
        changed
    };
    if identity_changed {
        DM_CONVERSATIONS.with_mut(|conversations| conversations.clear());
        DM_PART_INDEX.with_mut(|idx| idx.clear());
        DM_PLAINTEXT_CACHE.with_mut(|cache| cache.clear());
        DM_DECRYPT_IN_FLIGHT.with_mut(|set| set.clear());
        DM_DECRYPT_FAILED.with_mut(|set| set.clear());
        *crate::components::messages_view::DM_SELECTED.write() = None;
    }
    let mut to_fetch = Vec::new();
    for conversation in conversations {
        let contract_id = ContractInstanceId::new(conversation.contract_key);
        crate::components::app::dm_inbox_contract::register_delegate_conversation_meta(
            contract_id,
            conversation.peer,
            conversation.title.clone(),
        );
        let needs_fetch = DM_CONVERSATIONS
            .peek()
            .get(&contract_id)
            .map(|c| !c.synced)
            .unwrap_or(true);
        if !DM_CONVERSATIONS.peek().contains_key(&contract_id) {
            let key = ContractKey::from_id_and_code(contract_id, code_hash);
            DM_CONVERSATIONS.with_mut(|conversations| {
                conversations.insert(
                    contract_id,
                    DmConversation {
                        key,
                        params: DmParamsV1::root([0u8; 32]),
                        state: DmStateV1::default(),
                        synced: false,
                        parts: std::collections::BTreeMap::new(),
                    },
                );
            });
        }
        if needs_fetch {
            to_fetch.push(contract_id);
        }
    }
    for contract_id in to_fetch {
        let _ = fetch_conversation(contract_id).await;
    }
    Ok(())
}

/// Remove a conversation from in-memory state and the DM delegate.
/// Used to clean up failed half-created conversations and deleted unscoped orphans.
pub async fn remove_conversation(contract_id: ContractInstanceId) -> Result<(), String> {
    DM_CONVERSATIONS.with_mut(|conversations| {
        conversations.remove(&contract_id);
    });
    DM_PART_INDEX.with_mut(|idx| {
        idx.retain(|_, (root, _)| *root != contract_id);
    });
    #[cfg(feature = "no-sync")]
    {
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let Some(identity) = dm_delegate::active_identity_for_ops() else {
            return Ok(());
        };
        let Ok(contract_key) = <[u8; 32]>::try_from(contract_id.as_bytes()) else {
            return Ok(());
        };
        match dm_delegate::send_request(DmDelegateRequestMsg::RemoveConversation {
            identity,
            contract_key,
        })
        .await?
        {
            DmDelegateResponseMsg::Ok => Ok(()),
            DmDelegateResponseMsg::Error { message } => Err(message),
            other => Err(format!("unexpected RemoveConversation response: {other:?}")),
        }
    }
}
