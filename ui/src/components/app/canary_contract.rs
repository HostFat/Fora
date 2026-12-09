//! Client synchronization and signing helpers for Owner Canary (`fora-canary-contract`)
//! plus passive computation of the owner's latest signed activity on the forum.

use crate::board_data::BoardData;
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::BOARDS;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_canary_core::{
    CanaryModeV1, CanaryParametersV1, CanaryPayloadV1, CanaryRecordV1, CanaryStateV1, CanaryTextV1,
    SigningKeySet, IDENTITY_KEY_ALGS, MAX_INTERVAL_DAYS, MAX_STATE_BYTES, MIN_INTERVAL_DAYS,
};
use fora_core::board_state::privacy::PrivacyMode;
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

const DAY_MS: i64 = 86_400_000;
const WEEK_MS: i64 = 7 * DAY_MS;
/// Unix epoch (1970-01-01) was Thursday; shifting by +3 days aligns floor division to Monday 00:00 UTC.
const MONDAY_OFFSET_MS: i64 = 3 * DAY_MS;
const AUTO_HEARTBEAT_MIN_SPACING_MS: i64 = WEEK_MS;
const EXPIRING_SOON_WINDOW_MS: i64 = 7 * DAY_MS;

/// Quantize a Unix millisecond timestamp down to Monday 00:00:00 UTC so raw
/// canary contract bytes never expose the owner's hour, timezone, or weekday.
pub fn quantize_utc_week_ms(ms: i64) -> i64 {
    let aligned = (ms.saturating_add(MONDAY_OFFSET_MS)).div_euclid(WEEK_MS) * WEEK_MS
        - MONDAY_OFFSET_MS;
    aligned.max(0)
}

fn quantized_canary_timestamps(now: i64, existing: Option<&CanaryRecordV1>) -> (i64, i64) {
    let week_start = quantize_utc_week_ms(now);
    let prev_updated = existing.map(|r| r.payload.updated_at).unwrap_or(0);
    let updated_at = if prev_updated >= week_start {
        prev_updated.saturating_add(1)
    } else {
        week_start
    };
    (week_start, updated_at)
}

pub static CANARY_STATES: GlobalSignal<HashMap<KeySetId, CanaryStateV1>> =
    Global::new(HashMap::new);

static INSTANCE_TO_OWNER: LazyLock<Mutex<HashMap<ContractInstanceId, KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PROBED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static PUBLISHED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static AUTO_BEAT_IN_FLIGHT: LazyLock<Mutex<HashMap<KeySetId, i64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut p) = PROBED_INSTANCES.lock() {
        p.clear();
    }
    if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
        pubd.clear();
    }
    if let Ok(mut ab) = AUTO_BEAT_IN_FLIGHT.lock() {
        ab.clear();
    }
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn hybrid_sk(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), IDENTITY_KEY_ALGS)
        .map_err(|e| format!("Failed to derive canary signing key: {e:?}"))
}

fn root_owner_signing_key(bd: &BoardData, owner: KeySetId) -> Option<ForaSigningKey> {
    if let Some(sk) = &bd.owner_sk {
        if sk.key_set_id() == owner {
            return Some(sk.clone());
        }
    }
    if bd.self_sk.key_set_id() == owner {
        return Some(bd.self_sk.clone());
    }
    bd.owner_sk.clone()
}

pub fn canary_params(owner: KeySetId) -> CanaryParametersV1 {
    CanaryParametersV1::new(owner.to_bytes())
}

pub fn canary_key(owner: KeySetId) -> ContractKey {
    let params = canary_params(owner);
    let key = contract_key_for(
        WasmAsset::CanaryContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TO_OWNER.lock() {
        m.insert(*key.id(), owner);
    }
    key
}

pub fn is_canary_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    INSTANCE_TO_OWNER
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&id))
}

pub fn ensure_canary_loaded(owner: KeySetId) {
    let key = canary_key(owner);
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

fn merge_incoming_bytes(cid: ContractInstanceId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_STATE_BYTES {
        return;
    }
    let owner = {
        let Ok(m) = INSTANCE_TO_OWNER.lock() else {
            return;
        };
        m.get(&cid).copied()
    };
    let Some(owner) = owner else {
        return;
    };
    let params = canary_params(owner);
    let Ok(incoming) = crate::util::try_from_cbor_slice::<CanaryStateV1>(raw) else {
        return;
    };
    if incoming.verify(&params).is_err() {
        return;
    }
    if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
        pubd.insert(cid);
    }
    let mut states = CANARY_STATES.write();
    let entry = states.entry(owner).or_default();
    let _ = entry.merge(&params, &incoming);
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

fn seal_text(board_data: &BoardData, plain: &str) -> Result<CanaryTextV1, String> {
    let trimmed = plain.trim();
    if board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Public {
        return Ok(CanaryTextV1::Plain(trimmed.to_string()));
    }
    let (key, ver) = board_data
        .get_secret()
        .ok_or_else(|| "Missing private forum encryption key.".to_string())?;
    let (ciphertext, nonce) = encrypt_with_symmetric_key(key, trimmed.as_bytes(), ver);
    Ok(CanaryTextV1::Sealed {
        ciphertext,
        nonce,
        secret_version: ver,
    })
}

pub fn decode_canary_text(board_data: &BoardData, text: &CanaryTextV1) -> String {
    match text {
        CanaryTextV1::Plain(s) => s.clone(),
        CanaryTextV1::Sealed {
            ciphertext,
            nonce,
            secret_version: _,
        } => {
            for (candidate, ver) in board_data.image_secret_candidates() {
                if let Ok(bytes) = decrypt_with_symmetric_key(&candidate, ciphertext, nonce, ver) {
                    if let Ok(s) = String::from_utf8(bytes) {
                        return s;
                    }
                }
            }
            "[Encrypted]".to_string()
        }
    }
}

async fn push_canary_state(owner: KeySetId, state: CanaryStateV1) -> Result<(), String> {
    let params = canary_params(owner);
    state.verify(&params)?;
    let key = canary_key(owner);
    let cid = *key.id();

    {
        let mut states = CANARY_STATES.write();
        let entry = states.entry(owner).or_default();
        entry.merge(&params, &state)?;
    }

    #[cfg(feature = "no-sync")]
    {
        let _ = cid;
        return Ok(());
    }

    #[cfg(not(feature = "no-sync"))]
    {
        let merged = CANARY_STATES.peek().get(&owner).cloned().unwrap_or(state);
        let bytes = to_cbor_vec(&merged);
        if bytes.len() > MAX_STATE_BYTES {
            return Err("Canary state exceeds contract limit.".to_string());
        }
        let already_published = PUBLISHED_INSTANCES
            .lock()
            .ok()
            .is_some_and(|p| p.contains(&cid));

        if already_published {
            let upd = ClientRequest::ContractOp(ContractRequest::Update {
                key: key.clone(),
                data: UpdateData::State(bytes.clone().into()),
            });
            if send_client_request(upd).await.is_ok() {
                return Ok(());
            }
        }

        let wasm_bytes = load_contract_code(WasmAsset::CanaryContract).await?;
        let container = ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(
            wasm_bytes.as_ref().clone().into(),
            Parameters::from(to_cbor_vec(&params)),
        )));
        let put = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::from(bytes.clone()),
            related_contracts: Default::default(),
            subscribe: true,
            blocking_subscribe: false,
        });
        match send_client_request(put).await {
            Ok(_) => {
                if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                    pubd.insert(cid);
                }
                Ok(())
            }
            Err(put_err) => {
                let upd = ClientRequest::ContractOp(ContractRequest::Update {
                    key,
                    data: UpdateData::State(bytes.into()),
                });
                send_client_request(upd)
                    .await
                    .map(|_| ())
                    .map_err(|_| put_err.to_string())
            }
        }
    }
}

pub async fn save_canary_config(
    owner: KeySetId,
    enabled: bool,
    interval_days: u16,
    mode: CanaryModeV1,
    statement: String,
) -> Result<(), String> {
    let clamped_days = interval_days.clamp(MIN_INTERVAL_DAYS, MAX_INTERVAL_DAYS);
    let (owner_sk, sealed_stmt) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        let owner_sk = root_owner_signing_key(bd, owner)
            .ok_or_else(|| "Only the root board owner key can configure the canary.".to_string())?;
        let trimmed = statement.trim();
        let stmt = if trimmed.is_empty() {
            None
        } else {
            Some(seal_text(bd, trimmed)?)
        };
        (owner_sk, stmt)
    };

    let existing = CANARY_STATES
        .peek()
        .get(&owner)
        .and_then(|s| s.record.clone());
    let hsk = hybrid_sk(&owner_sk)?;
    let (heartbeat_ms, updated_at) = quantized_canary_timestamps(now_ms(), existing.as_ref());
    let payload = CanaryPayloadV1 {
        board_owner: owner.to_bytes(),
        enabled,
        interval_days: clamped_days,
        mode,
        statement: sealed_stmt,
        heartbeat_ms,
        updated_at,
    };
    let rec = CanaryRecordV1::sign(payload, &hsk)?;
    push_canary_state(owner, CanaryStateV1 { record: Some(rec) }).await
}

pub async fn renew_canary_now(owner: KeySetId) -> Result<(), String> {
    let existing = CANARY_STATES
        .peek()
        .get(&owner)
        .and_then(|s| s.record.clone());
    let owner_sk = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        root_owner_signing_key(bd, owner)
            .ok_or_else(|| "Only the root board owner key can renew the canary.".to_string())?
    };

    let hsk = hybrid_sk(&owner_sk)?;
    let (heartbeat_ms, updated_at) = quantized_canary_timestamps(now_ms(), existing.as_ref());
    let payload = match existing {
        Some(prev) => CanaryPayloadV1 {
            board_owner: owner.to_bytes(),
            enabled: true,
            interval_days: prev.payload.interval_days,
            mode: prev.payload.mode,
            statement: prev.payload.statement,
            heartbeat_ms,
            updated_at,
        },
        None => CanaryPayloadV1 {
            board_owner: owner.to_bytes(),
            enabled: true,
            interval_days: 90,
            mode: CanaryModeV1::AutoOnOpen,
            statement: None,
            heartbeat_ms,
            updated_at,
        },
    };
    let rec = CanaryRecordV1::sign(payload, &hsk)?;
    push_canary_state(owner, CanaryStateV1 { record: Some(rec) }).await
}

/// If the logged-in user holds the root `owner_sk`, the canary is enabled with
/// `AutoOnOpen`, and we have moved into a new UTC week (>= 7d spacing), quietly
/// refresh the signed heartbeat in the background.
pub fn maybe_auto_heartbeat(owner: KeySetId) {
    let Some(rec) = CANARY_STATES
        .peek()
        .get(&owner)
        .and_then(|s| s.record.clone())
    else {
        return;
    };
    if !rec.payload.enabled || rec.payload.mode != CanaryModeV1::AutoOnOpen {
        return;
    }
    let has_owner_sk = BOARDS
        .peek()
        .map
        .get(&owner)
        .is_some_and(|b| !b.spectator && root_owner_signing_key(b, owner).is_some());
    if !has_owner_sk {
        return;
    }
    let now = now_ms();
    if quantize_utc_week_ms(now) <= quantize_utc_week_ms(rec.payload.heartbeat_ms)
        || now.saturating_sub(rec.payload.heartbeat_ms) < AUTO_HEARTBEAT_MIN_SPACING_MS
    {
        return;
    }
    if let Ok(mut m) = AUTO_BEAT_IN_FLIGHT.lock() {
        if let Some(&last_try) = m.get(&owner) {
            if now.saturating_sub(last_try) < AUTO_HEARTBEAT_MIN_SPACING_MS {
                return;
            }
        }
        m.insert(owner, now);
    }
    crate::util::safe_spawn_local(async move {
        let _ = renew_canary_now(owner).await;
    });
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryUiStatus {
    Disabled,
    Healthy {
        remaining_ms: i64,
        interval_days: u16,
        heartbeat_ms: i64,
        mode: CanaryModeV1,
        statement: Option<String>,
    },
    ExpiringSoon {
        remaining_ms: i64,
        interval_days: u16,
        heartbeat_ms: i64,
        mode: CanaryModeV1,
        statement: Option<String>,
    },
    Expired {
        overdue_ms: i64,
        interval_days: u16,
        heartbeat_ms: i64,
        mode: CanaryModeV1,
        statement: Option<String>,
    },
}

pub fn evaluate_canary_status(board_data: &BoardData, now_ms: i64) -> CanaryUiStatus {
    let Some(rec) = CANARY_STATES
        .read()
        .get(&board_data.owner_vk)
        .and_then(|s| s.record.clone())
    else {
        return CanaryUiStatus::Disabled;
    };
    if !rec.payload.enabled {
        return CanaryUiStatus::Disabled;
    }
    let statement = rec
        .payload
        .statement
        .as_ref()
        .map(|t| decode_canary_text(board_data, t))
        .filter(|s| !s.trim().is_empty());
    let ttl_ms = (rec.payload.interval_days as i64).saturating_mul(DAY_MS);
    let expires_at = rec.payload.heartbeat_ms.saturating_add(ttl_ms);
    let remaining = expires_at.saturating_sub(now_ms);
    if remaining <= 0 {
        CanaryUiStatus::Expired {
            overdue_ms: now_ms.saturating_sub(expires_at),
            interval_days: rec.payload.interval_days,
            heartbeat_ms: rec.payload.heartbeat_ms,
            mode: rec.payload.mode,
            statement,
        }
    } else if remaining <= EXPIRING_SOON_WINDOW_MS {
        CanaryUiStatus::ExpiringSoon {
            remaining_ms: remaining,
            interval_days: rec.payload.interval_days,
            heartbeat_ms: rec.payload.heartbeat_ms,
            mode: rec.payload.mode,
            statement,
        }
    } else {
        CanaryUiStatus::Healthy {
            remaining_ms: remaining,
            interval_days: rec.payload.interval_days,
            heartbeat_ms: rec.payload.heartbeat_ms,
            mode: rec.payload.mode,
            statement,
        }
    }
}

/// Passive client-side calculation of the latest signed action by the forum
/// owner (zero network overhead, purely informational).
pub fn passive_last_owner_activity_ms(board_data: &BoardData) -> Option<i64> {
    let mut best: Option<i64> = None;
    let mut consider = |ms: i64| {
        if ms > 0 {
            best = Some(best.map_or(ms, |cur| cur.max(ms)));
        }
    };

    let cfg_ms =
        fora_core::board_state::rate_limit::system_time_ms(board_data.board_state.configuration.configuration.updated_at);
    consider(cfg_ms);

    let active_owner_id = board_data.current_owner_id();
    let root_owner_id = fora_core::board_state::member::MemberId::from(&board_data.owner_vk);

    for auth_entry in board_data.board_state.topics.entries.iter() {
        let auth = auth_entry.entry.author;
        if auth == active_owner_id || auth == root_owner_id {
            consider(auth_entry.entry.created_at);
            if let Some(act) = board_data
                .board_state
                .topics
                .activity_for(&auth_entry.entry.topic_id)
            {
                consider(act.activity.last_activity);
            }
        }
    }

    for entry in board_data.board_state.admin.admins.iter() {
        let ts = fora_core::board_state::rate_limit::system_time_ms(entry.admin.signed_at);
        consider(ts);
    }

    if let Some(rec) = CANARY_STATES
        .peek()
        .get(&board_data.owner_vk)
        .and_then(|s| s.record.as_ref())
    {
        consider(rec.payload.heartbeat_ms);
        consider(rec.payload.updated_at);
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_week_quantization_hides_time_and_weekday() {
        // 1970-01-05 00:00:00 UTC was Monday (day 4 since epoch).
        let mon_start = 4 * DAY_MS;
        let wed_afternoon = 6 * DAY_MS + 15 * 3_600_000 + 123_456;
        let sun_night = 10 * DAY_MS + 23 * 3_600_000 + 59 * 60_000;
        let next_mon = 11 * DAY_MS;

        assert_eq!(quantize_utc_week_ms(mon_start), mon_start);
        assert_eq!(quantize_utc_week_ms(wed_afternoon), mon_start);
        assert_eq!(quantize_utc_week_ms(sun_night), mon_start);
        assert_eq!(quantize_utc_week_ms(next_mon), next_mon);
    }
}
