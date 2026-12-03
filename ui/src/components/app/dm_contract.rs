//! Client for the `plaza-dm` contract.
//!
//! Creates a conversation contract from the active DM identity/device, keeps a
//! local map of conversation states, sends deltas and routes contract
//! responses. The Messages UI is built on top of this module.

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
    decode_delta, decode_state, encode, DmParamsV1, DmStateDeltaV1, DmStateV1, PROTOCOL_VERSION,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const DM_PROTOCOL_VERSION: u16 = PROTOCOL_VERSION;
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
pub struct DmConversation {
    pub key: ContractKey,
    pub params: DmParamsV1,
    pub state: DmStateV1,
    pub synced: bool,
}

pub static DM_CONVERSATIONS: GlobalSignal<HashMap<ContractInstanceId, DmConversation>> =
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

pub fn is_known_conversation(key: &ContractInstanceId) -> bool {
    DM_CONVERSATIONS.read().contains_key(key)
}

/// Wait until `DM_CONVERSATIONS[contract_id].synced` becomes true (Put/Update
/// confirmed by the Freenet node), up to `timeout_ms`.
async fn wait_for_synced(contract_id: ContractInstanceId, timeout_ms: u64) -> bool {
    let steps = (timeout_ms / 50).max(1);
    for _ in 0..steps {
        let is_synced = DM_CONVERSATIONS
            .read()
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

/// True when the active local DM identity is present in `conversation.state.members`.
pub fn is_local_member_in_conversation(contract_id: ContractInstanceId) -> bool {
    let Some(identity) = dm_delegate::active_identity_for_ops() else {
        return false;
    };
    DM_CONVERSATIONS
        .read()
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
) -> Result<ed25519_dalek::Signature, String> {
    match dm_delegate::send_request(DmDelegateRequestMsg::SignIdentity {
        identity,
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

    let params = DmParamsV1 {
        protocol_version: DM_PROTOCOL_VERSION,
        contract_secret,
    };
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
        subscribe: true,
        blocking_subscribe: false,
    };
    if let Err(error) = send_contract_request(request).await {
        DM_CONVERSATIONS.with_mut(|conversations| conversations.remove(&contract_id));
        return Err(error);
    }

    // Wait for PutResponse so the contract is live on Freenet before we send
    // any follow-up message delta or notify the recipient's inbox.
    let _ = wait_for_synced(contract_id, 6_000).await;
    info!("Created DM conversation {contract_id} with embedded invite");
    Ok((contract_id, token, 0, conversation_key))
}

/// Create a 1:1 conversation contract owned by the active DM identity.
pub async fn create_conversation() -> Result<ContractInstanceId, String> {
    create_conversation_with_meta([0u8; 32], None).await
}

/// Create a 1:1 conversation contract and persist the peer's public key bytes
/// and display nickname in the DM delegate so names survive reloads and devices.
pub async fn create_conversation_with_meta(
    peer: [u8; 32],
    title: Option<String>,
) -> Result<ContractInstanceId, String> {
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
    if let Err(error) = state.verify(&DmParamsV1 {
        protocol_version: DM_PROTOCOL_VERSION,
        contract_secret,
    }) {
        return Err(format!("creator state does not verify: {error}"));
    }

    let params = DmParamsV1 {
        protocol_version: DM_PROTOCOL_VERSION,
        contract_secret,
    };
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
        subscribe: true,
        blocking_subscribe: false,
    };
    if let Err(error) = send_contract_request(request).await {
        DM_CONVERSATIONS.with_mut(|conversations| conversations.remove(&contract_id));
        return Err(error);
    }
    info!("Created DM conversation {contract_id}");
    Ok(contract_id)
}

/// Fetch the latest state for a conversation already present in the map and
/// keep the node subscribed for real-time message updates.
pub async fn fetch_conversation(contract_id: ContractInstanceId) -> Result<(), String> {
    let key = DM_CONVERSATIONS
        .read()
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
        .read()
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
        let conversations = DM_CONVERSATIONS.read();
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

    send_contract_request(ContractRequest::Update {
        key,
        data: UpdateData::Delta(bytes.into()),
    })
    .await
    .map_err(|error| {
        let _ = &params;
        error
    })
}

fn is_dm_key(key: &ContractKey) -> bool {
    DM_CONVERSATIONS.read().contains_key(key.id())
}

pub fn is_dm_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => is_dm_key(key),
        _ => false,
    }
}

/// Route a contract response that belongs to a DM conversation.
pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            if !is_dm_key(&key) {
                return Ok(());
            }
            let state = decode_state(state.as_ref())
                .map_err(|error| format!("decode DM state: {error}"))?;
            DM_CONVERSATIONS.with_mut(|conversations| {
                if let Some(conversation) = conversations.get_mut(key.id()) {
                    if let Err(error) = state.verify(&conversation.params) {
                        dioxus::logger::tracing::warn!(
                            "Ignoring invalid DM state from GetResponse: {error}"
                        );
                        return;
                    }
                    if conversation.state.meta.conversation_id == state.meta.conversation_id
                        && !conversation.state.members.members.is_empty()
                    {
                        if let Err(error) = conversation.state.merge(&conversation.params, &state) {
                            dioxus::logger::tracing::warn!(
                                "DM GetResponse merge failed ({error}); keeping merged/remote state"
                            );
                            // Prefer the remote state only if it has at least as many messages
                            // and members so a stale Get never wipes out locally sent messages.
                            if state.messages.messages.len()
                                >= conversation.state.messages.messages.len()
                                && state.members.members.len()
                                    >= conversation.state.members.members.len()
                            {
                                conversation.state = state;
                            }
                        }
                    } else {
                        conversation.state = state;
                    }
                    conversation.synced = true;
                }
            });
        }
        ContractResponse::PutResponse { key } => {
            mark_synced(&key);
        }
        ContractResponse::UpdateResponse { key, .. } => {
            mark_synced(&key);
        }
        ContractResponse::UpdateNotification { key, update } => {
            if !is_dm_key(&key) {
                return Ok(());
            }
            // Apply the incoming delta/state immediately so messages arrive in
            // real time without an extra full-contract Get round-trip.
            let mut applied = false;
            DM_CONVERSATIONS.with_mut(|conversations| {
                let Some(conversation) = conversations.get_mut(key.id()) else {
                    return;
                };
                match &update {
                    UpdateData::State(bytes) if !bytes.as_ref().is_empty() => {
                        if let Ok(incoming) = decode_state(bytes.as_ref()) {
                            if incoming.verify(&conversation.params).is_ok() {
                                if conversation.state.meta.conversation_id
                                    == incoming.meta.conversation_id
                                    && !conversation.state.members.members.is_empty()
                                {
                                    if conversation
                                        .state
                                        .merge(&conversation.params, &incoming)
                                        .is_ok()
                                    {
                                        conversation.synced = true;
                                        applied = true;
                                    }
                                } else {
                                    conversation.state = incoming;
                                    conversation.synced = true;
                                    applied = true;
                                }
                            }
                        }
                    }
                    UpdateData::Delta(bytes) if !bytes.as_ref().is_empty() => {
                        if let Ok(delta) = decode_delta(bytes.as_ref()) {
                            if conversation
                                .state
                                .apply_delta(&conversation.params, &delta)
                                .is_ok()
                            {
                                conversation.synced = true;
                                applied = true;
                            }
                        }
                    }
                    UpdateData::StateAndDelta { state, delta } => {
                        let mut ok = false;
                        if !state.as_ref().is_empty() {
                            if let Ok(incoming) = decode_state(state.as_ref()) {
                                if incoming.verify(&conversation.params).is_ok() {
                                    if conversation.state.meta.conversation_id
                                        == incoming.meta.conversation_id
                                        && !conversation.state.members.members.is_empty()
                                    {
                                        if conversation
                                            .state
                                            .merge(&conversation.params, &incoming)
                                            .is_ok()
                                        {
                                            ok = true;
                                        }
                                    } else {
                                        conversation.state = incoming;
                                        ok = true;
                                    }
                                }
                            }
                        }
                        if !delta.as_ref().is_empty() {
                            if let Ok(d) = decode_delta(delta.as_ref()) {
                                if conversation
                                    .state
                                    .apply_delta(&conversation.params, &d)
                                    .is_ok()
                                {
                                    ok = true;
                                }
                            }
                        }
                        if ok {
                            conversation.synced = true;
                            applied = true;
                        }
                    }
                    _ => {}
                }
            });
            if !applied {
                fetch_conversation(*key.id()).await?;
            }
        }
        ContractResponse::SubscribeResponse { key, subscribed } => {
            if subscribed && is_dm_key(&key) {
                fetch_conversation(*key.id()).await?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn mark_synced(key: &ContractKey) {
    DM_CONVERSATIONS.with_mut(|conversations| {
        if let Some(conversation) = conversations.get_mut(key.id()) {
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
    values.sort_by_key(|(_, conversation)| {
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
        .unwrap_or_else(|| trimmed.split('#').last().unwrap_or(trimmed).to_string());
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

/// Create a signed single-use invite and return its raw join components.
pub async fn create_invite_parts(
    contract_id: ContractInstanceId,
) -> Result<([u8; 32], u32, [u8; 32]), String> {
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
    let key = match dm_delegate::send_request(DmDelegateRequestMsg::GetConversationKey {
        identity,
        contract_key: key_bytes,
        key_version,
    })
    .await?
    {
        DmDelegateResponseMsg::ConversationKey { key: Some(key), .. } => key,
        DmDelegateResponseMsg::Error { message } => return Err(message),
        _ => return Err("conversation key is not available".to_string()),
    };

    let mut token = [0u8; 32];
    let mut invite_id = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    OsRng.fill_bytes(&mut invite_id);
    let now = chrono::Utc::now().timestamp_millis();
    let invite = match dm_delegate::send_request(DmDelegateRequestMsg::CreateInvite {
        identity,
        invite_id,
        token,
        created_at: now,
        expires_at: now + 7 * 24 * 60 * 60 * 1000,
        bound_identity: None,
    })
    .await?
    {
        DmDelegateResponseMsg::InviteCreated { invite } => invite,
        DmDelegateResponseMsg::Error { message } => return Err(message),
        other => return Err(format!("unexpected CreateInvite response: {other:?}")),
    };

    publish_delta(
        contract_id,
        DmStateDeltaV1 {
            invites: Some(vec![invite]),
            ..Default::default()
        },
    )
    .await?;

    Ok((token, key_version, key))
}

/// Create a signed single-use invite and return the join link.
pub async fn create_invite(contract_id: ContractInstanceId) -> Result<String, String> {
    let (token, key_version, key) = create_invite_parts(contract_id).await?;
    let token_b58 = bs58::encode(token).into_string();
    let key_b58 = bs58::encode(key).into_string();
    Ok(crate::util::freenet_open_url(&format!(
        "/dm/join/{contract_id}/{token_b58}/{key_version}/{key_b58}"
    )))
}

fn conversation_identity(
    contract_id: ContractInstanceId,
) -> Result<(ContractKey, fora_dm_core::DmIdentityId), String> {
    let key = DM_CONVERSATIONS
        .read()
        .get(&contract_id)
        .map(|conversation| conversation.key)
        .ok_or_else(|| "unknown DM conversation".to_string())?;
    let identity = dm_delegate::active_identity_for_ops()
        .ok_or_else(|| "no active profile for the DM identity".to_string())?;
    Ok((key, identity))
}

/// Register a conversation from a join link and fetch its state.
pub async fn join_conversation(
    contract_id: ContractInstanceId,
    identity: fora_dm_core::DmIdentityId,
    key_version: u32,
    key: [u8; 32],
) -> Result<(), String> {
    join_conversation_with_meta(contract_id, identity, key_version, key, [0u8; 32], None).await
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
    let params = DmParamsV1 {
        protocol_version: DM_PROTOCOL_VERSION,
        contract_secret: [0u8; 32],
    };
    DM_CONVERSATIONS.with_mut(|conversations| {
        conversations.entry(contract_id).or_insert_with(|| DmConversation {
            key: contract_key,
            params: params.clone(),
            state: DmStateV1::default(),
            synced: false,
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
        .read()
        .get(&contract_id)
        .map(|conversation| conversation.state.clone())
        .ok_or_else(|| "unknown DM conversation".to_string())?;
    let expected = fora_dm_core::token_hash(&token);
    if !state
        .invites
        .invites
        .iter()
        .any(|invite| invite.token_hash == expected && invite.used_at.is_none())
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
    dioxus::logger::tracing::info!("DM join: registering the conversation");
    join_conversation_with_meta(contract_id, identity, key_version, key, peer, title).await?;
    let expected_hash = fora_dm_core::token_hash(&token);
    for attempt in 0..80u32 {
        let ready = DM_CONVERSATIONS
            .read()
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
                        .any(|i| i.token_hash == expected_hash && i.used_at.is_none())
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

pub async fn send_message(
    contract_id: ContractInstanceId,
    text: String,
) -> Result<(), String> {
    send_message_with_reply(contract_id, text, None).await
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
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let plaintext_copy = plaintext.clone();
    let message = match dm_delegate::send_request(DmDelegateRequestMsg::EncryptMessage {
        identity,
        device_id: device.device_id,
        contract_key: key_bytes,
        key_version,
        plaintext: plaintext.into_bytes(),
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
    let msg_id = message.message.id;
    DM_PLAINTEXT_CACHE.with_mut(|cache| {
        cache.insert(msg_id, plaintext_copy);
    });
    publish_delta(
        contract_id,
        DmStateDeltaV1 {
            messages: Some(vec![message]),
            ..Default::default()
        },
    )
    .await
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
        let bytes = dm_delegate::decrypt_message(identity, key_bytes, message).await?;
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
            DM_DECRYPT_FAILED.with_mut(|failed| {
                failed.insert(msg_id);
            });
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
                let visible_ids: HashSet<fora_dm_core::DmMessageId> = c
                    .state
                    .messages
                    .messages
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
                c.state
                    .messages
                    .messages
                    .iter()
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
                    .cloned()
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
        if !DM_CONVERSATIONS.read().contains_key(&contract_id) {
            let key = ContractKey::from_id_and_code(contract_id, code_hash);
            DM_CONVERSATIONS.with_mut(|conversations| {
                conversations.insert(
                    contract_id,
                    DmConversation {
                        key,
                        params: DmParamsV1 {
                            protocol_version: DM_PROTOCOL_VERSION,
                            contract_secret: [0u8; 32],
                        },
                        state: DmStateV1::default(),
                        synced: false,
                    },
                );
            });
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
    #[cfg(feature = "no-sync")]
    {
        return Ok(());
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
