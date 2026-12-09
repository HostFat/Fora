//! Persistent delivery-confirmation tracking and retry outbox for topic and
//! section contract updates.
//!
//! Unconfirmed `ContractRequest::Update` deltas are persisted in the encrypted
//! chat delegate (`PENDING_DELTAS_STORAGE_KEY`) until `UpdateResponse` (or
//! `PutResponse`) confirms them, so page reloads or WebSocket/node restarts
//! never silently drop a submitted reply or newly indexed topic.

use crate::components::app::chat_delegate::{send_delegate_request, PENDING_DELTAS_STORAGE_KEY};
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use dioxus::prelude::*;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::sections::SectionId;
use fora_core::chat_delegate::{ChatDelegateKey, ChatDelegateRequestMsg, ChatDelegateResponseMsg};
use fora_core::crypto::KeySetId;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::UpdateData;
use freenet_stdlib::prelude::ContractInstanceId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

const MAX_QUEUED_TOPIC_DELTAS: usize = 48;
const MAX_QUEUED_SECTION_DELTAS: usize = 32;
const MAX_OUTBOX_BYTES: usize = 1024 * 1024;
const RETRY_GRACE_MS: i64 = 15_000;
const MAX_ENTRY_AGE_MS: i64 = 12 * 60 * 60 * 1000;
const MAX_RETRY_ATTEMPTS: u8 = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStatus {
    Sending { sent_at_ms: i64 },
    Confirmed { confirmed_at_ms: i64 },
    Failed { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct QueuedTopicDelta {
    contract_id: [u8; 32],
    owner: KeySetId,
    topic_id: [u8; 32],
    part: u32,
    bytes: Vec<u8>,
    sent_at_ms: i64,
    #[serde(default)]
    attempts: u8,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct QueuedSectionDelta {
    contract_id: [u8; 32],
    owner: KeySetId,
    section: SectionId,
    page: u32,
    bytes: Vec<u8>,
    sent_at_ms: i64,
    #[serde(default)]
    attempts: u8,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedOutboxV1 {
    #[serde(default)]
    topic_deltas: Vec<QueuedTopicDelta>,
    #[serde(default)]
    section_deltas: Vec<QueuedSectionDelta>,
}

pub static DELIVERY_STATUS: GlobalSignal<HashMap<ContractInstanceId, DeliveryStatus>> =
    Global::new(HashMap::new);

static OUTBOX: LazyLock<Mutex<PersistedOutboxV1>> =
    LazyLock::new(|| Mutex::new(PersistedOutboxV1::default()));
static OUTBOX_LOAD_STARTED: AtomicBool = AtomicBool::new(false);
static OUTBOX_LOAD_COMPLETE: AtomicBool = AtomicBool::new(cfg!(feature = "no-sync"));
static OUTBOX_SAVE_SCHEDULED: AtomicBool = AtomicBool::new(false);
static OUTBOX_SAVE_DIRTY: AtomicBool = AtomicBool::new(false);
static OUTBOX_RETRY_RUNNING: AtomicBool = AtomicBool::new(false);

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn cid_bytes(cid: ContractInstanceId) -> [u8; 32] {
    let mut out = [0u8; 32];
    let src = cid.as_bytes();
    let n = src.len().min(32);
    out[..n].copy_from_slice(&src[..n]);
    out
}

fn schedule_save() {
    if crate::components::app::chat_delegate::LOCAL_RESET.load(Ordering::SeqCst) {
        return;
    }
    OUTBOX_SAVE_DIRTY.store(true, Ordering::SeqCst);
    if !OUTBOX_LOAD_COMPLETE.load(Ordering::SeqCst) {
        return;
    }
    if OUTBOX_SAVE_SCHEDULED.swap(true, Ordering::SeqCst) {
        return;
    }
    crate::util::safe_spawn_local(async {
        struct SaveGuard;
        impl Drop for SaveGuard {
            fn drop(&mut self) {
                OUTBOX_SAVE_SCHEDULED.store(false, Ordering::SeqCst);
            }
        }
        let mut _guard = Some(SaveGuard);
        loop {
            crate::util::sleep(std::time::Duration::from_millis(800)).await;
            if crate::components::app::chat_delegate::LOCAL_RESET.load(Ordering::SeqCst) {
                return;
            }
            OUTBOX_SAVE_DIRTY.store(false, Ordering::SeqCst);
            drop(_guard.take());
            let _ = save_outbox_now().await;
            if !OUTBOX_SAVE_DIRTY.load(Ordering::SeqCst) {
                return;
            }
            if OUTBOX_SAVE_SCHEDULED.swap(true, Ordering::SeqCst) {
                return;
            }
            _guard = Some(SaveGuard);
        }
    });
}

async fn save_outbox_now() -> Result<(), String> {
    if crate::components::app::chat_delegate::LOCAL_RESET.load(Ordering::SeqCst) {
        return Ok(());
    }
    let snapshot = OUTBOX
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&snapshot, &mut bytes)
        .map_err(|e| format!("serialize pending outbox: {e}"))?;
    if bytes.len() > MAX_OUTBOX_BYTES {
        return Err("pending outbox exceeded 1 MiB cap".to_string());
    }
    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(PENDING_DELTAS_STORAGE_KEY.to_vec()),
        value: bytes,
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::StoreResponse { result, .. }) => result,
        Ok(other) => Err(format!("unexpected outbox store response: {other:?}")),
        Err(e) => Err(e),
    }
}

/// Load persisted unconfirmed topic & section deltas at startup and replay any
/// still-pending entries once the node connection is up.
pub async fn load_persisted_outbox() {
    if OUTBOX_LOAD_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let response = send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(PENDING_DELTAS_STORAGE_KEY.to_vec()),
    })
    .await;
    match response {
        Ok(ChatDelegateResponseMsg::GetResponse {
            value: Some(bytes), ..
        }) => {
            if let Ok(loaded) = fora_core::cbor_de::decode_slice::<PersistedOutboxV1>(&bytes) {
                let now = now_ms();
                let mut restored_ids = Vec::new();
                {
                    let mut ob = OUTBOX.lock().unwrap_or_else(|e| e.into_inner());
                    for item in loaded.topic_deltas {
                        if now.saturating_sub(item.sent_at_ms) <= MAX_ENTRY_AGE_MS
                            && item.attempts < MAX_RETRY_ATTEMPTS
                            && ob.topic_deltas.len() < MAX_QUEUED_TOPIC_DELTAS
                        {
                            restored_ids.push((ContractInstanceId::new(item.contract_id), item.sent_at_ms));
                            ob.topic_deltas.push(item);
                        }
                    }
                    for item in loaded.section_deltas {
                        if now.saturating_sub(item.sent_at_ms) <= MAX_ENTRY_AGE_MS
                            && item.attempts < MAX_RETRY_ATTEMPTS
                            && ob.section_deltas.len() < MAX_QUEUED_SECTION_DELTAS
                        {
                            restored_ids.push((ContractInstanceId::new(item.contract_id), item.sent_at_ms));
                            ob.section_deltas.push(item);
                        }
                    }
                }
                if !restored_ids.is_empty() {
                    DELIVERY_STATUS.with_mut(|map| {
                        for (cid, sent_at_ms) in restored_ids {
                            map.entry(cid).or_insert(DeliveryStatus::Sending { sent_at_ms });
                        }
                    });
                }
            }
            OUTBOX_LOAD_COMPLETE.store(true, Ordering::SeqCst);
            if OUTBOX_SAVE_DIRTY.load(Ordering::SeqCst) {
                schedule_save();
            }
            retry_due_outbox(true).await;
        }
        Ok(ChatDelegateResponseMsg::GetResponse { value: None, .. }) => {
            OUTBOX_LOAD_COMPLETE.store(true, Ordering::SeqCst);
            if OUTBOX_SAVE_DIRTY.load(Ordering::SeqCst) {
                schedule_save();
            }
        }
        _ => {
            OUTBOX_LOAD_STARTED.store(false, Ordering::SeqCst);
        }
    }
}

pub fn record_topic_sending(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    contract_id: ContractInstanceId,
    bytes: Vec<u8>,
) {
    let ts = now_ms();
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, topic_id, part, bytes);
        DELIVERY_STATUS.with_mut(|map| {
            map.insert(contract_id, DeliveryStatus::Confirmed { confirmed_at_ms: ts });
        });
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let raw_id = cid_bytes(contract_id);
        {
            let mut ob = OUTBOX.lock().unwrap_or_else(|e| e.into_inner());
            // Deduplicate identical delta payloads for the same contract.
            if !ob
                .topic_deltas
                .iter()
                .any(|e| e.contract_id == raw_id && e.bytes == bytes)
            {
                if ob.topic_deltas.len() >= MAX_QUEUED_TOPIC_DELTAS {
                    ob.topic_deltas.remove(0);
                }
                ob.topic_deltas.push(QueuedTopicDelta {
                    contract_id: raw_id,
                    owner,
                    topic_id: *topic_id.as_bytes(),
                    part,
                    bytes,
                    sent_at_ms: ts,
                    attempts: 0,
                });
            }
        }
        DELIVERY_STATUS.with_mut(|map| {
            map.insert(contract_id, DeliveryStatus::Sending { sent_at_ms: ts });
        });
        schedule_save();
    }
}

pub fn record_section_sending(
    owner: KeySetId,
    section: SectionId,
    page: u32,
    contract_id: ContractInstanceId,
    bytes: Vec<u8>,
) {
    let ts = now_ms();
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, section, page, bytes);
        DELIVERY_STATUS.with_mut(|map| {
            map.insert(contract_id, DeliveryStatus::Confirmed { confirmed_at_ms: ts });
        });
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let raw_id = cid_bytes(contract_id);
        {
            let mut ob = OUTBOX.lock().unwrap_or_else(|e| e.into_inner());
            if !ob
                .section_deltas
                .iter()
                .any(|e| e.contract_id == raw_id && e.bytes == bytes)
            {
                if ob.section_deltas.len() >= MAX_QUEUED_SECTION_DELTAS {
                    ob.section_deltas.remove(0);
                }
                ob.section_deltas.push(QueuedSectionDelta {
                    contract_id: raw_id,
                    owner,
                    section,
                    page,
                    bytes,
                    sent_at_ms: ts,
                    attempts: 0,
                });
            }
        }
        DELIVERY_STATUS.with_mut(|map| {
            map.insert(contract_id, DeliveryStatus::Sending { sent_at_ms: ts });
        });
        schedule_save();
    }
}

pub fn mark_confirmed(contract_id: ContractInstanceId) {
    let ts = now_ms();
    let raw_id = cid_bytes(contract_id);
    let removed = {
        let mut ob = OUTBOX.lock().unwrap_or_else(|e| e.into_inner());
        let before = ob.topic_deltas.len() + ob.section_deltas.len();
        ob.topic_deltas.retain(|e| e.contract_id != raw_id);
        ob.section_deltas.retain(|e| e.contract_id != raw_id);
        before != ob.topic_deltas.len() + ob.section_deltas.len()
    };
    let should_mark_confirmed = removed
        || DELIVERY_STATUS
            .peek()
            .get(&contract_id)
            .is_some_and(|st| matches!(st, DeliveryStatus::Sending { .. } | DeliveryStatus::Failed { .. }));
    if should_mark_confirmed {
        DELIVERY_STATUS.with_mut(|map| {
            map.insert(contract_id, DeliveryStatus::Confirmed { confirmed_at_ms: ts });
        });
    }
    if removed {
        schedule_save();
    }
}

pub fn mark_failed(contract_id: ContractInstanceId, reason: String) {
    DELIVERY_STATUS.with_mut(|map| {
        map.insert(contract_id, DeliveryStatus::Failed { reason });
    });
}

pub fn discard_for_board(owner: KeySetId) {
    let changed = {
        let mut ob = OUTBOX.lock().unwrap_or_else(|e| e.into_inner());
        let before = ob.topic_deltas.len() + ob.section_deltas.len();
        ob.topic_deltas.retain(|e| e.owner != owner);
        ob.section_deltas.retain(|e| e.owner != owner);
        before != ob.topic_deltas.len() + ob.section_deltas.len()
    };
    if changed {
        schedule_save();
    }
}

pub fn delivery_status(contract_id: ContractInstanceId) -> Option<DeliveryStatus> {
    DELIVERY_STATUS.read().get(&contract_id).cloned()
}

/// Immediately retry all queued deltas for `contract_id` (triggered by the
/// user's 1-click "Retry" button).
pub async fn retry_contract_now(contract_id: ContractInstanceId) {
    #[cfg(feature = "no-sync")]
    {
        mark_confirmed(contract_id);
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let raw_id = cid_bytes(contract_id);
        let (topic_items, section_items) = {
            let ob = OUTBOX.lock().unwrap_or_else(|e| e.into_inner());
            let t: Vec<QueuedTopicDelta> = ob
                .topic_deltas
                .iter()
                .filter(|e| e.contract_id == raw_id)
                .cloned()
                .collect();
            let s: Vec<QueuedSectionDelta> = ob
                .section_deltas
                .iter()
                .filter(|e| e.contract_id == raw_id)
                .cloned()
                .collect();
            (t, s)
        };
        let ts = now_ms();
        DELIVERY_STATUS.with_mut(|map| {
            map.insert(contract_id, DeliveryStatus::Sending { sent_at_ms: ts });
        });
        for item in topic_items {
            let key = crate::components::app::topic_contract::topic_key_for(
                item.owner,
                MessageId::from_bytes(item.topic_id),
                item.part,
            );
            let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(item.bytes.into()),
            }))
            .await;
        }
        for item in section_items {
            let key = crate::components::app::section_contract::section_page_key(
                item.owner,
                item.section,
                item.page,
            );
            let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(item.bytes.into()),
            }))
            .await;
        }
    }
}

/// Replay unconfirmed topic and section deltas that have waited longer than
/// `RETRY_GRACE_MS` (or all of them immediately when `force == true`, e.g. on
/// reconnect or startup).
pub async fn retry_due_outbox(force: bool) {
    #[cfg(feature = "no-sync")]
    {
        let _ = force;
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if OUTBOX_RETRY_RUNNING.swap(true, Ordering::SeqCst) {
            return;
        }
        struct RunningGuard;
        impl Drop for RunningGuard {
            fn drop(&mut self) {
                OUTBOX_RETRY_RUNNING.store(false, Ordering::SeqCst);
            }
        }
        let _guard = RunningGuard;

        let now = now_ms();
        let (due_topics, due_sections, pruned) = {
            let mut ob = OUTBOX.lock().unwrap_or_else(|e| e.into_inner());
            let before = ob.topic_deltas.len() + ob.section_deltas.len();
            ob.topic_deltas.retain(|e| {
                now.saturating_sub(e.sent_at_ms) <= MAX_ENTRY_AGE_MS
                    && e.attempts < MAX_RETRY_ATTEMPTS
            });
            ob.section_deltas.retain(|e| {
                now.saturating_sub(e.sent_at_ms) <= MAX_ENTRY_AGE_MS
                    && e.attempts < MAX_RETRY_ATTEMPTS
            });
            let pruned = before != ob.topic_deltas.len() + ob.section_deltas.len();

            let mut dt = Vec::new();
            for item in ob.topic_deltas.iter_mut() {
                if force || now.saturating_sub(item.sent_at_ms) >= RETRY_GRACE_MS {
                    item.attempts = item.attempts.saturating_add(1);
                    dt.push(item.clone());
                }
            }
            let mut ds = Vec::new();
            for item in ob.section_deltas.iter_mut() {
                if force || now.saturating_sub(item.sent_at_ms) >= RETRY_GRACE_MS {
                    item.attempts = item.attempts.saturating_add(1);
                    ds.push(item.clone());
                }
            }
            (dt, ds, pruned)
        };

        if pruned || !due_topics.is_empty() || !due_sections.is_empty() {
            schedule_save();
        }

        for item in due_topics {
            let key = crate::components::app::topic_contract::topic_key_for(
                item.owner,
                MessageId::from_bytes(item.topic_id),
                item.part,
            );
            let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(item.bytes.into()),
            }))
            .await;
        }
        for item in due_sections {
            let key = crate::components::app::section_contract::section_page_key(
                item.owner,
                item.section,
                item.page,
            );
            let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(item.bytes.into()),
            }))
            .await;
        }
    }
}
