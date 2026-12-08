//! Sharded per-board profile directory client.
//!
//! Nicknames live in `PROFILE_SHARD_COUNT` deterministic bucket contracts
//! addressed by `ProfileShardParametersV1::new(owner, bucket)`, matching
//! `member_contract`. On board open only the current user's bucket is loaded
//! (`GET`-only); topic and list views load the buckets of visible authors on
//! demand, and directory views (Members, Manage) load all buckets lazily.

use dioxus::prelude::*;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::WrappedState;
use fora_core::board_state::images::ImageRef;
use fora_core::board_state::mail_addresses::AuthorizedMailAddress;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_info::{AuthorizedMemberInfo, MemberInfoV1};
use fora_core::board_state::profiles::{
    merge_into, merge_into_mail_addresses, profile_shard_bucket, AvatarRecordV1,
    MemberStatsRecordV1, ProfileAvatarEntryV1, ProfileDeltaV1, ProfileEntryV1, ProfileMailEntryV1,
    ProfileShardParametersV1, ProfileStateV1, ProfileStatsEntryV1, PROFILE_SHARD_COUNT,
};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1};
use fora_core::crypto::{KeySetId, VerifyingKeySet};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use crate::components::app::send_client_request;
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::to_cbor_vec;

/// Cooldown before retrying an in-flight GET for an unsynced shard.
const UNSYNCED_RETRY_COOLDOWN_MS: i64 = 10_000;
/// Cooldown before retrying a targeted GET for a shard that returned NotFound.
const TARGETED_NOT_FOUND_COOLDOWN_MS: i64 = 15_000;
/// Cooldown before retrying a full-directory scan GET for an empty/NotFound shard.
const FULL_SCAN_NOT_FOUND_COOLDOWN_MS: i64 = 60_000;
/// Maximum populated profile shard buckets kept in RAM across all boards
/// (must be >= `PROFILE_SHARD_COUNT` so a full scan never evicts its own board).
const MAX_CACHED_PROFILE_SHARDS: usize = 128;
/// Maximum pending/negative-cache fetch records tracked outside reactive signals.
const MAX_PENDING_PROFILE_SHARD_FETCHES: usize = 512;

#[derive(Clone)]
struct PendingProfileShardFetch {
    params: ProfileShardParametersV1,
    last_fetch: i64,
    not_found_at: Option<i64>,
}

static PENDING_PROFILE_SHARDS: LazyLock<
    Mutex<HashMap<ContractInstanceId, PendingProfileShardFetch>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Default, Clone, Copy)]
struct ProfileSelfHealState {
    in_flight: bool,
    last_attempt_ms: i64,
    attempts: u32,
}

/// Tracks `(board_owner, self_member_id)` self-heal retry/backoff state so
/// transient network errors retry cleanly without looping tightly.
static SELF_HEALED_PROFILES: LazyLock<Mutex<HashMap<(KeySetId, MemberId), ProfileSelfHealState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn self_heal_cooldown_ms(attempts: u32) -> i64 {
    let shift = attempts.saturating_sub(1).min(3);
    (5_000_i64 << shift).min(60_000)
}

/// Reactive version counter bumped whenever a profile shard enters/leaves the
/// in-flight GET or legacy-migration probe state so author labels can show a
/// subtle loading indicator while nicknames are resolving.
pub static PROFILE_FETCH_TICK: GlobalSignal<u64> = Global::new(|| 0);

pub fn notify_profile_fetch_state_changed() {
    #[cfg(target_arch = "wasm32")]
    {
        crate::util::defer(|| {
            let next = PROFILE_FETCH_TICK.peek().wrapping_add(1);
            *PROFILE_FETCH_TICK.write() = next;
        });
    }
}

/// True whenever a member's real nickname has not been resolved yet.
///
/// Every Fora account has a nickname, so when a view is still falling back to
/// the truncated member ID (i.e. `display_nickname(member_id).is_none()`), we
/// keep the subtle loading indicator visible until the real nickname arrives
/// instead of letting it vanish on probe-queue limits or short cooldowns.
/// Reads reactive signals so author labels re-render as soon as shards arrive.
pub fn is_nickname_loading(_owner: KeySetId, _member_id: MemberId) -> bool {
    let _tick = *PROFILE_FETCH_TICK.read();
    true
}

/// If the current user has local profile records (nickname, DM mail address, or
/// custom avatar) on `owner` whose bucket is `bucket`, but the synced (or
/// `NotFound`) profile shard on Freenet is missing any of them, re-broadcast
/// them automatically with exponential backoff on transient failures.
pub fn maybe_self_heal_own_profile(owner: KeySetId, bucket: u16) {
    let candidate = {
        let boards = crate::components::app::BOARDS.peek();
        boards.map.get(&owner).and_then(|board| {
            if board.spectator || board.is_placeholder_state() {
                return None;
            }
            let self_vk = board.self_sk.verifying_key();
            let self_id = MemberId::from(&self_vk);
            if profile_shard_bucket(&self_id) != bucket {
                return None;
            }
            let local_info = board
                .board_state
                .member_info
                .member_info
                .iter()
                .filter(|mi| mi.member_info.member_id == self_id)
                .max_by_key(|mi| mi.member_info.version)
                .cloned()
                .or_else(|| {
                    board
                        .self_member_info
                        .as_ref()
                        .filter(|mi| mi.member_info.member_id == self_id)
                        .cloned()
                })
                .or_else(|| {
                    let profile_name = board
                        .profile_id
                        .as_deref()
                        .and_then(|pid| boards.profiles.iter().find(|p| p.id == pid))
                        .or_else(|| {
                            boards
                                .profiles
                                .iter()
                                .find(|p| p.signing_key.key_set_id() == board.self_sk.key_set_id())
                        })
                        .map(|p| p.name.trim().to_string())
                        .filter(|n| !n.is_empty())?;
                    let is_private = matches!(
                        board.board_state.configuration.configuration.privacy_mode,
                        fora_core::board_state::privacy::PrivacyMode::Private
                    );
                    let preferred_nickname = if is_private {
                        let (secret, secret_version) = board.get_secret()?;
                        crate::util::ecies::seal_bytes(
                            profile_name.as_bytes(),
                            secret,
                            secret_version,
                        )
                    } else {
                        fora_core::board_state::privacy::SealedBytes::public(
                            profile_name.into_bytes(),
                        )
                    };
                    let info = fora_core::board_state::member_info::MemberInfo {
                        member_id: self_id,
                        version: 0,
                        preferred_nickname,
                    };
                    Some(AuthorizedMemberInfo::new_with_member_key(
                        info,
                        &board.self_sk,
                    ))
                });

            let local_mail = board
                .board_state
                .mail_addresses
                .records
                .iter()
                .filter(|m| m.record.member_id == self_id)
                .max_by_key(|m| m.record.version)
                .cloned();

            let local_avatar = if board.board_state.configuration.configuration.avatars_enabled {
                board
                    .self_avatar
                    .as_ref()
                    .filter(|a| a.record.member_id == self_id)
                    .cloned()
            } else {
                None
            };

            let local_stats = board
                .self_stats
                .as_ref()
                .filter(|s| s.record.member_id == self_id)
                .cloned()
                .or_else(|| {
                    // Auto-initialize once for pre-V6 users who already created topics
                    // or have visible replies in locally cached conversations.
                    let (est_topics, est_replies) = estimate_local_own_stats(board, self_id);
                    if est_topics == 0 && est_replies == 0 {
                        return None;
                    }
                    let proof = crate::components::app::member_contract::build_member_proof(
                        owner, &self_vk,
                    );
                    Some(ProfileStatsEntryV1::new_self(
                        MemberStatsRecordV1 {
                            member_id: self_id,
                            topic_count: est_topics,
                            reply_count: est_replies,
                            version: 1,
                            updated_at: now_ms(),
                        },
                        &board.self_sk,
                        proof,
                    ))
                });

            if local_info.is_none()
                && local_mail.is_none()
                && local_avatar.is_none()
                && local_stats.is_none()
            {
                return None;
            }
            Some((
                self_id,
                self_vk,
                local_info,
                local_mail,
                local_avatar,
                local_stats,
            ))
        })
    };
    let Some((self_id, self_vk, local_info, local_mail, local_avatar, local_stats)) = candidate
    else {
        return;
    };
    let key = profile_shard_key(owner, bucket);
    let (need_info, need_mail, need_avatar, need_stats) = {
        let shards = PROFILE_SHARDS.peek();
        let shard = shards.get(key.id());
        let need_info = local_info.as_ref().is_some_and(|local| {
            !shard.is_some_and(|s| {
                s.state
                    .entries
                    .iter()
                    .any(|e| e.member_id() == self_id && e.info.version >= local.member_info.version)
            })
        });
        let need_mail = local_mail.as_ref().is_some_and(|local| {
            !shard.is_some_and(|s| {
                s.state.mail_addresses.iter().any(|e| {
                    e.record.member_id == self_id && e.record.version >= local.record.version
                })
            })
        });
        let need_avatar = local_avatar.as_ref().is_some_and(|local| {
            !shard.is_some_and(|s| {
                s.state.avatars.iter().any(|e| {
                    e.record.member_id == self_id && e.record.version >= local.record.version
                })
            })
        });
        let need_stats = local_stats.as_ref().is_some_and(|local| {
            !shard.is_some_and(|s| {
                s.state.stats.iter().any(|e| {
                    e.record.member_id == self_id && e.record.version >= local.record.version
                })
            })
        });
        (need_info, need_mail, need_avatar, need_stats)
    };
    if !need_info && !need_mail && !need_avatar && !need_stats {
        if let Ok(mut map) = SELF_HEALED_PROFILES.lock() {
            map.remove(&(owner, self_id));
        }
        return;
    }
    let now = now_ms();
    let should_heal = SELF_HEALED_PROFILES
        .lock()
        .map(|mut map| {
            let st = map.entry((owner, self_id)).or_default();
            if st.in_flight {
                return false;
            }
            if st.attempts > 0
                && now.saturating_sub(st.last_attempt_ms) < self_heal_cooldown_ms(st.attempts)
            {
                return false;
            }
            st.in_flight = true;
            st.last_attempt_ms = now;
            st.attempts = st.attempts.saturating_add(1);
            true
        })
        .unwrap_or(false);
    if !should_heal {
        return;
    }
    crate::util::safe_spawn_local(async move {
        if need_info {
            if let Some(info) = local_info {
                if let Err(err) = record_member_info(owner, info, self_vk.clone()).await {
                    dioxus::logger::tracing::debug!(
                        "Profile nickname self-heal skipped/failed for {owner}: {err}"
                    );
                } else {
                    dioxus::logger::tracing::info!(
                        "Self-healed missing own nickname in profile shard for {owner}"
                    );
                }
            }
        }
        if need_mail {
            if let Some(mail) = local_mail {
                if let Err(err) = record_mail_address(owner, mail, self_vk.clone()).await {
                    dioxus::logger::tracing::debug!(
                        "Profile mail self-heal skipped/failed for {owner}: {err}"
                    );
                } else {
                    dioxus::logger::tracing::info!(
                        "Self-healed missing own DM mail address in profile shard for {owner}"
                    );
                }
            }
        }
        if need_avatar {
            if let Some(avatar) = local_avatar {
                if let Err(err) = record_avatar_entry(owner, avatar, None).await {
                    dioxus::logger::tracing::debug!(
                        "Profile avatar self-heal skipped/failed for {owner}: {err}"
                    );
                } else {
                    dioxus::logger::tracing::info!(
                        "Self-healed missing own avatar in profile shard for {owner}"
                    );
                }
            }
        }
        if need_stats {
            if let Some(stats) = local_stats {
                if let Err(err) = record_stats_entry(owner, stats.clone()).await {
                    dioxus::logger::tracing::debug!(
                        "Profile stats self-heal skipped/failed for {owner}: {err}"
                    );
                } else {
                    crate::components::app::BOARDS.with_mut(|boards| {
                        if let Some(b) = boards.map.get_mut(&owner) {
                            if b.self_stats
                                .as_ref()
                                .is_none_or(|cur| stats.record.version >= cur.record.version)
                            {
                                b.self_stats = Some(stats);
                            }
                        }
                    });
                    dioxus::logger::tracing::info!(
                        "Self-healed missing own stats in profile shard for {owner}"
                    );
                }
            }
        }
        if let Ok(mut map) = SELF_HEALED_PROFILES.lock() {
            if let Some(st) = map.get_mut(&(owner, self_id)) {
                st.in_flight = false;
            }
        }
    });
}

/// Called when a legacy migration backward probe for a profile shard finishes
/// without finding any older generation on Freenet.
pub fn on_legacy_probe_exhausted(params_bytes: &[u8]) {
    if let Ok(params) = fora_core::cbor_de::decode_slice::<ProfileShardParametersV1>(params_bytes) {
        maybe_self_heal_own_profile(params.owner, params.bucket);
    }
}

/// Keep local `BoardData::self_avatar` in sync whenever the network delivers a
/// newer avatar record for the current user (e.g. a moderator clearing it) so
/// self-heal never resurrects a moderator-cleared avatar.
fn sync_local_self_avatar_from_shard(owner: KeySetId, avatars: &[ProfileAvatarEntryV1]) {
    if avatars.is_empty() {
        return;
    }
    crate::components::app::BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            let self_id = MemberId::from(&board.self_sk.verifying_key());
            if let Some(net) = avatars
                .iter()
                .filter(|a| a.record.member_id == self_id)
                .max_by_key(|a| a.record.version)
            {
                let should_update = board
                    .self_avatar
                    .as_ref()
                    .is_none_or(|local| net.record.version >= local.record.version);
                if should_update {
                    board.self_avatar = Some(net.clone());
                }
            }
        }
    });
}

/// Keep local `BoardData::self_stats` in sync whenever the network delivers a
/// newer (or moderator-reconciled) stats record for the current user.
fn sync_local_self_stats_from_shard(owner: KeySetId, stats: &[ProfileStatsEntryV1]) {
    if stats.is_empty() {
        return;
    }
    crate::components::app::BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            let self_id = MemberId::from(&board.self_sk.verifying_key());
            if let Some(net) = stats
                .iter()
                .filter(|s| s.record.member_id == self_id)
                .max_by_key(|s| (s.record.version, s.record.updated_at))
            {
                let should_update = board.self_stats.as_ref().is_none_or(|local| {
                    net.record.version > local.record.version
                        || (net.record.version == local.record.version
                            && net.record.updated_at >= local.record.updated_at)
                });
                if should_update {
                    board.self_stats = Some(net.clone());
                }
            }
        }
    });
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn evict_profile_shards(protect: ContractInstanceId) {
    let mut evicted = Vec::new();
    PROFILE_SHARDS.with_mut(|shards| {
        while shards.len() > MAX_CACHED_PROFILE_SHARDS {
            let victim = shards
                .iter()
                .filter(|(id, board)| **id != protect && !board.dirty)
                .min_by_key(|(_, board)| {
                    (
                        board.synced,
                        !board.state.entries.is_empty()
                            || !board.state.mail_addresses.is_empty()
                            || !board.state.avatars.is_empty(),
                        board.last_fetch,
                    )
                })
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    shards.remove(&id);
                    evicted.push(id);
                }
                None => break,
            }
        }
    });
    for id in evicted {
        crate::components::app::notify_contract_evicted("profile_shard", id);
    }
}

#[derive(Clone)]
pub struct ProfileShardBoard {
    pub params: ProfileShardParametersV1,
    pub state: ProfileStateV1,
    pub synced: bool,
    /// A local nickname has not been confirmed by the node yet.
    pub dirty: bool,
    pub last_fetch: i64,
}

pub static PROFILE_SHARDS: GlobalSignal<HashMap<ContractInstanceId, ProfileShardBoard>> =
    Global::new(HashMap::new);

/// Reset cached sync/subscription flags after a WebSocket disconnect so the
/// next load/view re-subscribes without discarding cached UI state.
pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut pending) = PENDING_PROFILE_SHARDS.lock() {
        pending.clear();
    }
    if let Ok(mut healed) = SELF_HEALED_PROFILES.lock() {
        healed.clear();
    }
    PROFILE_SHARDS.with_mut(|shards| {
        for board in shards.values_mut() {
            board.synced = false;
            board.last_fetch = 0;
        }
    });
    notify_profile_fetch_state_changed();
}

pub fn profile_shard_key(owner: KeySetId, bucket: u16) -> ContractKey {
    let params = ProfileShardParametersV1::new(owner, bucket);
    let parameters = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::ProfileContract, parameters)
}

async fn profile_shard_contract(
    owner: KeySetId,
    bucket: u16,
) -> Result<ContractContainer, String> {
    let params = ProfileShardParametersV1::new(owner, bucket);
    let code = load_contract_code(WasmAsset::ProfileContract).await?;
    Ok(ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
    )))
}

pub fn is_known_profile_contract(key: &ContractInstanceId) -> bool {
    PROFILE_SHARDS.peek().contains_key(key)
        || PENDING_PROFILE_SHARDS
            .lock()
            .ok()
            .is_some_and(|pending| pending.contains_key(key))
}

pub fn is_profile_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => {
            is_known_profile_contract(key.id())
        }
        ContractResponse::NotFound { instance_id } => is_known_profile_contract(instance_id),
        _ => false,
    }
}

async fn load_profile_shard_inner(
    owner: KeySetId,
    bucket: u16,
    not_found_cooldown_ms: i64,
) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, bucket, not_found_cooldown_ms);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if bucket >= PROFILE_SHARD_COUNT {
            return Err(format!("profile shard bucket {bucket} out of range"));
        }
        let key = profile_shard_key(owner, bucket);
        let contract_id = *key.id();
        let now = now_ms();
        // Read-only loads never PUT an empty shard contract; only
        // `record_member_info`/`record_mail_address` create a shard on demand.
        // Skip buckets that are already synced or were requested/confirmed-missing
        // within their cooldown window.
        if PROFILE_SHARDS
            .peek()
            .get(&contract_id)
            .is_some_and(|board| board.synced)
        {
            return Ok(());
        }
        let params = ProfileShardParametersV1::new(owner, bucket);
        {
            let mut pending = PENDING_PROFILE_SHARDS
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = pending.get(&contract_id) {
                if let Some(nf_at) = existing.not_found_at {
                    if now.saturating_sub(nf_at) < not_found_cooldown_ms {
                        return Ok(());
                    }
                } else if now.saturating_sub(existing.last_fetch) < UNSYNCED_RETRY_COOLDOWN_MS {
                    return Ok(());
                }
            }
            pending.insert(
                contract_id,
                PendingProfileShardFetch {
                    params,
                    last_fetch: now,
                    not_found_at: None,
                },
            );
            while pending.len() > MAX_PENDING_PROFILE_SHARD_FETCHES {
                let victim = pending
                    .iter()
                    .filter(|(id, _)| **id != contract_id)
                    .min_by_key(|(_, entry)| entry.last_fetch)
                    .map(|(id, _)| *id);
                match victim {
                    Some(id) => {
                        pending.remove(&id);
                    }
                    None => break,
                }
            }
        }
        notify_profile_fetch_state_changed();
        if let Err(error) = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: contract_id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await
        {
            if let Ok(mut pending) = PENDING_PROFILE_SHARDS.lock() {
                pending.remove(&contract_id);
            }
            notify_profile_fetch_state_changed();
            return Err(format!("get profile shard {bucket}: {error}"));
        }
        // Wake the UI once the GET retry window expires so a silently dropped
        // request never leaves the nickname loading indicator spinning forever.
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(std::time::Duration::from_millis(
                (UNSYNCED_RETRY_COOLDOWN_MS as u64).saturating_add(250),
            ))
            .await;
            notify_profile_fetch_state_changed();
        });
        Ok(())
    }
}

pub async fn load_profile_shard(owner: KeySetId, bucket: u16) -> Result<(), String> {
    load_profile_shard_inner(owner, bucket, TARGETED_NOT_FOUND_COOLDOWN_MS).await
}

/// Load only the profile buckets that contain the given member ids.
pub async fn load_profile_shards_for(
    owner: KeySetId,
    ids: impl IntoIterator<Item = MemberId>,
) {
    let buckets: HashSet<u16> = ids
        .into_iter()
        .map(|id| profile_shard_bucket(&id))
        .collect();
    for bucket in buckets {
        let _ = load_profile_shard(owner, bucket).await;
    }
}

/// Lazily load all profile buckets of a board (GET-only, no PUT of empty
/// contracts), used by views that enumerate the full member list. Synced and
/// recently requested/missing buckets are skipped.
pub async fn load_all_profile_shards(owner: KeySetId) {
    for bucket in 0..PROFILE_SHARD_COUNT {
        let _ = load_profile_shard_inner(owner, bucket, FULL_SCAN_NOT_FOUND_COOLDOWN_MS).await;
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let pending_params = PENDING_PROFILE_SHARDS
                .lock()
                .ok()
                .and_then(|mut pending| pending.remove(key.id()))
                .map(|entry| entry.params);
            let params = PROFILE_SHARDS
                .peek()
                .get(key.id())
                .map(|board| board.params.clone())
                .or(pending_params)
                .ok_or_else(|| "unknown profile shard key".to_string())?;
            let network = if state.as_ref().is_empty() {
                ProfileStateV1::default()
            } else {
                fora_core::cbor_de::decode_slice::<ProfileStateV1>(state.as_ref())
                    .map_err(|error| format!("decode profile shard state: {error}"))?
            };
            network
                .verify(&params)
                .map_err(|error| format!("profile shard state does not verify: {error}"))?;
            let now = now_ms();
            let mut hydrated_mail: Option<(KeySetId, Vec<AuthorizedMailAddress>)> = None;
            PROFILE_SHARDS.with_mut(|shards| {
                let board = shards.entry(*key.id()).or_insert_with(|| ProfileShardBoard {
                    params: params.clone(),
                    state: ProfileStateV1::default(),
                    synced: false,
                    dirty: false,
                    last_fetch: now,
                });
                // A Get can still carry the state from before our delta.
                // The shard is additive, so merging keeps the local entry.
                board.state = if board.dirty {
                    let mut merged = board.state.clone();
                    let delta = ProfileDeltaV1 {
                        owner_keys: network.owner_keys.clone(),
                        entries: network.entries.clone(),
                        mail_addresses: network.mail_addresses.clone(),
                        avatars: network.avatars.clone(),
                        stats: network.stats.clone(),
                    };
                    if merged.apply_delta(&params, &delta).is_ok() {
                        merged
                    } else {
                        network
                    }
                } else {
                    network
                };
                board.synced = true;
                board.last_fetch = now;
                if !board.state.mail_addresses.is_empty() {
                    hydrated_mail = Some((
                        params.owner,
                        board
                            .state
                            .mail_addresses
                            .iter()
                            .cloned()
                            .map(ProfileMailEntryV1::into_authorized)
                            .collect(),
                    ));
                }
            });
            evict_profile_shards(*key.id());
            notify_profile_fetch_state_changed();
            if let Some((owner, mail_entries)) = hydrated_mail {
                crate::components::app::BOARDS.with_mut(|boards| {
                    if let Some(board_data) = boards.map.get_mut(&owner) {
                        merge_into_mail_addresses(
                            &mut board_data.board_state.mail_addresses,
                            mail_entries,
                        );
                    }
                });
            }
            if let Some((shard_avatars, shard_stats)) = PROFILE_SHARDS
                .peek()
                .get(key.id())
                .map(|b| (b.state.avatars.clone(), b.state.stats.clone()))
            {
                sync_local_self_avatar_from_shard(params.owner, &shard_avatars);
                sync_local_self_stats_from_shard(params.owner, &shard_stats);
            }
            maybe_self_heal_own_profile(params.owner, params.bucket);
        }
        ContractResponse::NotFound { instance_id } => {
            let now = now_ms();
            let probe_params = PENDING_PROFILE_SHARDS
                .lock()
                .ok()
                .and_then(|mut pending| {
                    pending.get_mut(&instance_id).map(|entry| {
                        entry.not_found_at = Some(now);
                        entry.last_fetch = now;
                        entry.params.clone()
                    })
                })
                .or_else(|| {
                    PROFILE_SHARDS
                        .peek()
                        .get(&instance_id)
                        .map(|b| b.params.clone())
                });
            dioxus::logger::tracing::debug!(
                "Profile shard contract not found on network (empty bucket): {instance_id}"
            );
            if let Some(params) = probe_params {
                crate::components::app::contract_migration::maybe_start_child_probe(
                    crate::components::app::contract_migration::ContractKind::Profile,
                    params.owner,
                    instance_id,
                    to_cbor_vec(&params),
                )
                .await;
                if !crate::components::app::contract_migration::is_probe_active(
                    crate::components::app::contract_migration::ContractKind::Profile,
                    instance_id,
                ) {
                    maybe_self_heal_own_profile(params.owner, params.bucket);
                }
            }
            notify_profile_fetch_state_changed();
        }
        ContractResponse::PutResponse { key } => {
            PROFILE_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
            if let Err(err) = send_client_request(ClientRequest::ContractOp(
                ContractRequest::Subscribe {
                    key: *key.id(),
                    summary: None,
                },
            ))
            .await
            {
                dioxus::logger::tracing::warn!(
                    "Failed to subscribe to profile shard {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            PROFILE_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
        }
        ContractResponse::SubscribeResponse { .. } => {}
        ContractResponse::UpdateNotification { key, update } => {
            let (params, mut state) = PROFILE_SHARDS
                .peek()
                .get(key.id())
                .map(|board| (board.params.clone(), board.state.clone()))
                .ok_or_else(|| "unknown profile shard key".to_string())?;
            match update {
                UpdateData::State(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let network =
                            fora_core::cbor_de::decode_slice::<ProfileStateV1>(bytes.as_ref())
                                .map_err(|error| format!("decode profile shard update: {error}"))?;
                        let delta = ProfileDeltaV1 {
                            owner_keys: network.owner_keys,
                            entries: network.entries,
                            mail_addresses: network.mail_addresses,
                            avatars: network.avatars,
                            stats: network.stats,
                        };
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply profile shard state: {error}"))?;
                    }
                }
                UpdateData::Delta(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let delta =
                            fora_core::cbor_de::decode_slice::<ProfileDeltaV1>(bytes.as_ref())
                                .map_err(|error| format!("decode profile shard delta: {error}"))?;
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply profile shard delta: {error}"))?;
                    }
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        let network =
                            fora_core::cbor_de::decode_slice::<ProfileStateV1>(state_bytes.as_ref())
                                .map_err(|error| format!("decode profile shard update: {error}"))?;
                        let delta = ProfileDeltaV1 {
                            owner_keys: network.owner_keys,
                            entries: network.entries,
                            mail_addresses: network.mail_addresses,
                            avatars: network.avatars,
                            stats: network.stats,
                        };
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply profile shard state: {error}"))?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        let delta =
                            fora_core::cbor_de::decode_slice::<ProfileDeltaV1>(delta_bytes.as_ref())
                                .map_err(|error| format!("decode profile shard delta: {error}"))?;
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply profile shard delta: {error}"))?;
                    }
                }
                _ => {}
            }
            let mail_entries: Vec<AuthorizedMailAddress> = state
                .mail_addresses
                .iter()
                .cloned()
                .map(ProfileMailEntryV1::into_authorized)
                .collect();
            let shard_avatars = state.avatars.clone();
            let shard_stats = state.stats.clone();
            PROFILE_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
                    board.state = state;
                    board.synced = true;
                }
            });
            sync_local_self_avatar_from_shard(params.owner, &shard_avatars);
            sync_local_self_stats_from_shard(params.owner, &shard_stats);
            if !mail_entries.is_empty() {
                crate::components::app::BOARDS.with_mut(|boards| {
                    if let Some(board_data) = boards.map.get_mut(&params.owner) {
                        merge_into_mail_addresses(
                            &mut board_data.board_state.mail_addresses,
                            mail_entries,
                        );
                    }
                });
            }
        }
        _ => {}
    }
    Ok(())
}

/// Overlay verified entries from all loaded profile shards of `owner` onto
/// the board's legacy member-info list. Only entries belonging to current
/// board members (or the owner) and within `max_nickname_size` are shown.
pub fn apply_to_member_info(
    owner: KeySetId,
    state: &ChatBoardStateV1,
    legacy: &mut MemberInfoV1,
) {
    let entries: Vec<ProfileEntryV1> = {
        let shards = PROFILE_SHARDS.read();
        shards
            .values()
            .filter(|shard| shard.params.owner == owner)
            .flat_map(|shard| shard.state.entries.iter().cloned())
            .collect()
    };
    if entries.is_empty() {
        return;
    }
    let parameters = ChatBoardParametersV1 { owner };
    let owner_id = parameters.owner_id();
    let current_owner_id = state.ownership.current_owner(&parameters);
    let max_nickname = state.configuration.configuration.max_nickname_size;
    let members: HashSet<MemberId> = state
        .members
        .members
        .iter()
        .map(|member| member.member.id())
        .collect();
    let mut verified = Vec::new();
    for entry in entries {
        let member_id = entry.member_id();
        if member_id != owner_id
            && member_id != current_owner_id
            && state.public_owner_display_member() != Some(member_id)
            && !fora_core::board_state::roles::is_board_admin(state, &member_id)
            && !members.contains(&member_id)
            && crate::components::app::member_contract::find_member_entry(owner, member_id)
                .is_none()
        {
            continue;
        }
        if entry.info.preferred_nickname.declared_len() > max_nickname {
            continue;
        }
        // The contract already checked the signature and the key binding.
        verified.push(entry.authorized());
    }
    merge_into(&mut legacy.member_info, verified);
}

/// Publish one member's nickname into its deterministic profile shard contract.
pub async fn record_member_info(
    owner: KeySetId,
    info: AuthorizedMemberInfo,
    signer_key: VerifyingKeySet,
) -> Result<(), String> {
    let proof = crate::components::app::member_contract::build_member_proof(owner, &signer_key);
    let entry = ProfileEntryV1::from_authorized(info, signer_key).with_optional_proof(proof);
    let bucket = profile_shard_bucket(&entry.member_id());
    let params = ProfileShardParametersV1::new(owner, bucket);
    let key = profile_shard_key(owner, bucket);
    let contract_id = *key.id();
    let owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner)
        .or_else(|| {
            PROFILE_SHARDS
                .peek()
                .get(&contract_id)
                .and_then(|board| board.state.owner_keys.clone())
        })
        .ok_or_else(|| "missing board owner verifying keys for profile shard".to_string())?;
    entry.verify(&params, &owner_keys)?;
    let (already_synced, mut next_state) = PROFILE_SHARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, ProfileStateV1::default()));
    let delta = ProfileDeltaV1 {
        owner_keys: Some(owner_keys),
        entries: vec![entry],
        ..Default::default()
    };
    next_state
        .apply_delta(&params, &delta)
        .map_err(|error| format!("apply profile shard delta failed: {error}"))?;
    if let Ok(mut pending) = PENDING_PROFILE_SHARDS.lock() {
        pending.remove(&contract_id);
    }
    let now = now_ms();
    PROFILE_SHARDS.with_mut(|shards| {
        let board = shards.entry(contract_id).or_insert(ProfileShardBoard {
            params: params.clone(),
            state: ProfileStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_profile_shards(contract_id);
    #[cfg(feature = "no-sync")]
    {
        PROFILE_SHARDS.with_mut(|shards| {
            if let Some(board) = shards.get_mut(&contract_id) {
                board.synced = true;
                board.dirty = false;
            }
        });
        let _ = (already_synced, key, owner, bucket, next_state);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    if already_synced {
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(&delta).into()),
        }))
        .await
        .map_err(|error| format!("send profile shard delta failed: {error}"))
    } else {
        // The shard contract has not been confirmed on the node yet (`load_*`
        // is GET-only and never PUTs empty buckets). PUT creates the contract
        // on first write and is merged additively by the contract if another
        // peer already created it.
        let contract = profile_shard_contract(owner, bucket).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put profile shard failed: {error}"))
    }
}

/// Publish one member's Freenet Mail address (or clear tombstone) into its
/// deterministic profile shard contract.
pub async fn record_mail_address(
    owner: KeySetId,
    authorized: AuthorizedMailAddress,
    signer_key: VerifyingKeySet,
) -> Result<(), String> {
    let proof = crate::components::app::member_contract::build_member_proof(owner, &signer_key);
    let entry = ProfileMailEntryV1::from_authorized(authorized, signer_key, proof);
    let bucket = profile_shard_bucket(&entry.record.member_id);
    let params = ProfileShardParametersV1::new(owner, bucket);
    let key = profile_shard_key(owner, bucket);
    let contract_id = *key.id();
    let owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner)
        .or_else(|| {
            PROFILE_SHARDS
                .peek()
                .get(&contract_id)
                .and_then(|board| board.state.owner_keys.clone())
        })
        .ok_or_else(|| "missing board owner verifying keys for profile shard".to_string())?;
    entry.verify(&params, &owner_keys)?;
    let (already_synced, mut next_state) = PROFILE_SHARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, ProfileStateV1::default()));
    let delta = ProfileDeltaV1 {
        owner_keys: Some(owner_keys),
        entries: Vec::new(),
        mail_addresses: vec![entry],
        avatars: Vec::new(),
        stats: Vec::new(),
    };
    next_state
        .apply_delta(&params, &delta)
        .map_err(|error| format!("apply profile mail delta failed: {error}"))?;
    if let Ok(mut pending) = PENDING_PROFILE_SHARDS.lock() {
        pending.remove(&contract_id);
    }
    let now = now_ms();
    PROFILE_SHARDS.with_mut(|shards| {
        let board = shards.entry(contract_id).or_insert(ProfileShardBoard {
            params: params.clone(),
            state: ProfileStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_profile_shards(contract_id);
    #[cfg(feature = "no-sync")]
    {
        PROFILE_SHARDS.with_mut(|shards| {
            if let Some(board) = shards.get_mut(&contract_id) {
                board.synced = true;
                board.dirty = false;
            }
        });
        let _ = (already_synced, key, owner, bucket, next_state);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    if already_synced {
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(&delta).into()),
        }))
        .await
        .map_err(|error| format!("send profile mail delta failed: {error}"))
    } else {
        let contract = profile_shard_contract(owner, bucket).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put profile shard for mail failed: {error}"))
    }
}

/// Look up a member's latest signed avatar entry from loaded profile shards
/// (reactive: subscribes to `PROFILE_SHARDS`), falling back to locally stored
/// `BoardData::self_avatar` for the current user before the shard loads.
pub fn avatar_entry_for(owner: KeySetId, member_id: MemberId) -> Option<ProfileAvatarEntryV1> {
    let bucket = profile_shard_bucket(&member_id);
    let key = profile_shard_key(owner, bucket);
    let from_shard = PROFILE_SHARDS
        .read()
        .get(key.id())
        .and_then(|shard| {
            shard
                .state
                .avatars
                .iter()
                .find(|entry| entry.record.member_id == member_id)
                .cloned()
        });
    let from_local = crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .and_then(|board| board.self_avatar.as_ref())
        .filter(|entry| entry.record.member_id == member_id)
        .cloned();
    match (from_shard, from_local) {
        (Some(s), Some(l)) => {
            if s.record.version >= l.record.version {
                Some(s)
            } else {
                Some(l)
            }
        }
        (Some(s), None) => Some(s),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    }
}

/// Look up a member's active custom avatar `ImageRef`, if any (reactive).
pub fn avatar_ref_for(owner: KeySetId, member_id: MemberId) -> Option<ImageRef> {
    avatar_entry_for(owner, member_id).and_then(|entry| entry.record.avatar)
}

/// Non-reactive peek of a member's current avatar entry (used before mutating).
fn avatar_entry_peek(owner: KeySetId, member_id: MemberId) -> Option<ProfileAvatarEntryV1> {
    let bucket = profile_shard_bucket(&member_id);
    let key = profile_shard_key(owner, bucket);
    let from_shard = PROFILE_SHARDS
        .peek()
        .get(key.id())
        .and_then(|shard| {
            shard
                .state
                .avatars
                .iter()
                .find(|entry| entry.record.member_id == member_id)
                .cloned()
        });
    let from_local = crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .and_then(|board| board.self_avatar.as_ref())
        .filter(|entry| entry.record.member_id == member_id)
        .cloned();
    match (from_shard, from_local) {
        (Some(s), Some(l)) => {
            if s.record.version >= l.record.version {
                Some(s)
            } else {
                Some(l)
            }
        }
        (Some(s), None) => Some(s),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    }
}

/// Publish a signed avatar update (or `None` clear tombstone) into the member's
/// deterministic profile shard, and automatically retire any replaced/removed
/// `fora-blob` so superseded avatar files do not linger on Freenet.
async fn record_avatar_entry(
    owner: KeySetId,
    entry: ProfileAvatarEntryV1,
    old_avatar: Option<ImageRef>,
) -> Result<(), String> {
    let new_instance = entry.record.avatar.as_ref().map(|img| img.instance);
    let bucket = profile_shard_bucket(&entry.record.member_id);
    let params = ProfileShardParametersV1::new(owner, bucket);
    let key = profile_shard_key(owner, bucket);
    let contract_id = *key.id();
    let owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner)
        .or_else(|| {
            PROFILE_SHARDS
                .peek()
                .get(&contract_id)
                .and_then(|board| board.state.owner_keys.clone())
        })
        .ok_or_else(|| "missing board owner verifying keys for profile shard".to_string())?;
    entry.verify(&params, &owner_keys)?;

    let (already_synced, mut next_state) = PROFILE_SHARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, ProfileStateV1::default()));
    let delta = ProfileDeltaV1 {
        owner_keys: Some(owner_keys),
        entries: Vec::new(),
        mail_addresses: Vec::new(),
        avatars: vec![entry],
        stats: Vec::new(),
    };
    next_state
        .apply_delta(&params, &delta)
        .map_err(|error| format!("apply profile avatar delta failed: {error}"))?;
    if let Ok(mut pending) = PENDING_PROFILE_SHARDS.lock() {
        pending.remove(&contract_id);
    }
    let now = now_ms();
    PROFILE_SHARDS.with_mut(|shards| {
        let board = shards.entry(contract_id).or_insert(ProfileShardBoard {
            params: params.clone(),
            state: ProfileStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_profile_shards(contract_id);

    #[cfg(feature = "no-sync")]
    {
        PROFILE_SHARDS.with_mut(|shards| {
            if let Some(board) = shards.get_mut(&contract_id) {
                board.synced = true;
                board.dirty = false;
            }
        });
        let _ = (already_synced, key, owner, bucket, next_state);
    }
    #[cfg(not(feature = "no-sync"))]
    if already_synced {
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(&delta).into()),
        }))
        .await
        .map_err(|error| format!("send profile avatar delta failed: {error}"))?;
    } else {
        let contract = profile_shard_contract(owner, bucket).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put profile shard for avatar failed: {error}"))?;
    }

    // Automatically retire the replaced/removed blob from Freenet.
    if let Some(prev) = old_avatar {
        if new_instance != Some(prev.instance) {
            crate::util::owned_images::forget(prev.instance);
            crate::util::safe_spawn_local(async move {
                if let Err(err) = crate::util::images::retire_in_contract(prev.instance).await {
                    dioxus::logger::tracing::debug!(
                        "Old avatar blob retirement skipped/failed: {err}"
                    );
                }
            });
        }
    }
    Ok(())
}

/// Center-crop and resize `file` into a 128×128 WebP/JPEG (≤ 32 KiB), upload it
/// to `fora-blob` (sealed on private boards), publish the pointer in
/// `profile-contract`, and automatically retire any previous avatar blob.
pub async fn upload_and_set_own_avatar(owner: KeySetId, file: &web_sys::File) -> Result<(), String> {
    let (self_sk, current_owner, secret_opt, avatars_enabled) = {
        let boards = crate::components::app::BOARDS.peek();
        let board = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not found".to_string())?;
        if board.spectator {
            return Err("Join this forum to set an avatar.".to_string());
        }
        let cfg = &board.board_state.configuration.configuration;
        let is_private = cfg.privacy_mode == fora_core::board_state::privacy::PrivacyMode::Private;
        let secret = if is_private {
            let (s, ver) = board
                .get_secret()
                .ok_or_else(|| "Missing private forum encryption key".to_string())?;
            Some((*s, ver))
        } else {
            None
        };
        (
            board.self_sk.clone(),
            board.current_owner_key(),
            secret,
            cfg.avatars_enabled,
        )
    };
    if !avatars_enabled {
        return Err("Custom avatars are disabled on this forum.".to_string());
    }

    let prepared = crate::util::image_processing::prepare_avatar(file).await?;
    let preview_bytes = prepared.bytes.clone();
    let payload = crate::util::images::ImageUploadPayload {
        bytes: prepared.bytes,
        mime: prepared.mime.clone(),
        width: prepared.width,
        height: prepared.height,
    };
    let (instance, sha256, bytes_len, copy_opt) = crate::util::images::upload_image(
        payload,
        &self_sk,
        owner,
        current_owner,
        secret_opt,
        None,
    )
    .await?;

    let image_ref = ImageRef {
        instance,
        sha256,
        mime: prepared.mime,
        width: prepared.width,
        height: prepared.height,
        bytes: bytes_len,
        alt: "avatar".to_string(),
        display: 0,
        sealed: secret_opt.is_some(),
        animated: false,
        nsfw: false,
        thumb: None,
        placement: fora_core::board_state::images::ImagePlacement::After,
        align: fora_core::board_state::images::ImageAlign::Center,
    };

    if let Some(copy) = copy_opt {
        crate::util::owned_images::record(&image_ref, copy);
        crate::util::owned_images::mark_published(std::slice::from_ref(&image_ref));
    }
    // Warm local image cache immediately so the new avatar renders without waiting for a GET.
    crate::util::images::IMAGES.with_mut(|images| {
        images.insert(
            instance,
            crate::util::images::ImageFetch {
                expected: sha256,
                status: crate::util::images::ImageStatus::Ready(preview_bytes),
            },
        );
    });

    let self_vk = self_sk.verifying_key();
    let self_id = MemberId::from(&self_vk);
    let existing = avatar_entry_peek(owner, self_id);
    let old_avatar = existing.as_ref().and_then(|e| e.record.avatar.clone());
    let next_version = existing
        .as_ref()
        .map(|e| e.record.version.saturating_add(1))
        .unwrap_or(1);
    let record = AvatarRecordV1 {
        member_id: self_id,
        avatar: Some(image_ref),
        version: next_version,
        updated_at: now_ms(),
    };
    let proof = crate::components::app::member_contract::build_member_proof(owner, &self_vk);
    let entry = ProfileAvatarEntryV1::new_self(record, &self_sk, proof);
    crate::components::app::BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            board.self_avatar = Some(entry.clone());
        }
    });
    let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
    record_avatar_entry(owner, entry, old_avatar).await
}

/// Clear the current user's own custom avatar back to the identicon and
/// automatically retire the previous `fora-blob`.
pub async fn clear_own_avatar(owner: KeySetId) -> Result<(), String> {
    let self_sk = {
        let boards = crate::components::app::BOARDS.peek();
        let board = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not found".to_string())?;
        if board.spectator {
            return Err("Join this forum first.".to_string());
        }
        board.self_sk.clone()
    };
    let self_vk = self_sk.verifying_key();
    let self_id = MemberId::from(&self_vk);
    let existing = avatar_entry_peek(owner, self_id);
    let old_avatar = existing.as_ref().and_then(|e| e.record.avatar.clone());
    let next_version = existing
        .as_ref()
        .map(|e| e.record.version.saturating_add(1))
        .unwrap_or(1);
    let record = AvatarRecordV1 {
        member_id: self_id,
        avatar: None,
        version: next_version,
        updated_at: now_ms(),
    };
    let proof = crate::components::app::member_contract::build_member_proof(owner, &self_vk);
    let entry = ProfileAvatarEntryV1::new_self(record, &self_sk, proof);
    crate::components::app::BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            board.self_avatar = Some(entry.clone());
        }
    });
    let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
    record_avatar_entry(owner, entry, old_avatar).await
}

/// Owner/Admin moderation action: clear another member's custom avatar back to
/// the identicon and automatically retire the removed `fora-blob` from Freenet.
pub async fn moderator_clear_avatar(
    owner: KeySetId,
    target_member: MemberId,
) -> Result<(), String> {
    let (signing_sk, admin_proof, ownership_transfers) = {
        let boards = crate::components::app::BOARDS.peek();
        let board = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not found".to_string())?;
        if board.spectator {
            return Err("Moderators only.".to_string());
        }
        let is_owner = board.is_active_owner();
        let is_admin = board.is_active_admin();
        if !is_owner && !is_admin {
            return Err("Only the forum owner or an admin can remove another member's avatar.".to_string());
        }
        let sk = if is_owner {
            board.management_signer().0
        } else {
            board.self_sk.clone()
        };
        let signer_id = sk.member_id();
        let proof = fora_core::board_state::roles::admin_authority_proof(
            &board.board_state,
            &signer_id,
        );
        let transfers = board.board_state.ownership.transfers.clone();
        (sk, proof, transfers)
    };
    let existing = avatar_entry_peek(owner, target_member);
    let old_avatar = existing.as_ref().and_then(|e| e.record.avatar.clone());
    let next_version = existing
        .as_ref()
        .map(|e| e.record.version.saturating_add(1))
        .unwrap_or(1);
    let record = AvatarRecordV1 {
        member_id: target_member,
        avatar: None,
        version: next_version,
        updated_at: now_ms(),
    };
    let entry = ProfileAvatarEntryV1::new_moderator_clear(
        record,
        &signing_sk,
        admin_proof,
        ownership_transfers,
    );
    record_avatar_entry(owner, entry, old_avatar).await
}

// ---------------------------------------------------------------------------
// Per-member topic & reply counters (`ProfileStatsEntryV1`)
// ---------------------------------------------------------------------------

/// Estimate `(topic_count, reply_count)` for `member_id` from already-loaded
/// local state (board topic index + cached topic parts), performing zero
/// network fetches. Used to auto-initialize stats on pre-V6 boards.
fn estimate_local_own_stats(board: &crate::board_data::BoardData, member_id: MemberId) -> (u32, u32) {
    let merged = board.clone().with_merged_topics();
    let owner = board.owner_vk;
    let mut topics = 0u32;
    let mut replies = 0u32;
    for entry in &merged.board_state.topics.entries {
        let tid = entry.entry.topic_id;
        if merged.board_state.topics.is_hidden(&tid) {
            continue;
        }
        if entry.entry.author == member_id {
            topics = topics.saturating_add(1);
        }
        let max_part = merged.board_state.topics.part_of(&tid);
        for part in 0..=max_part {
            if let Some(state) = crate::components::app::topic_contract::topic_state_peek(owner, tid, part) {
                for (pid, post) in state.posts() {
                    if post.post.author == member_id && !state.is_deleted(*pid) {
                        replies = replies.saturating_add(1);
                    }
                }
            }
        }
    }
    (topics, replies)
}

/// Look up a member's latest signed stats entry from loaded profile shards
/// (reactive: subscribes to `PROFILE_SHARDS`), falling back to locally stored
/// `BoardData::self_stats` before the shard loads.
pub fn stats_entry_for(owner: KeySetId, member_id: MemberId) -> Option<ProfileStatsEntryV1> {
    let bucket = profile_shard_bucket(&member_id);
    let key = profile_shard_key(owner, bucket);
    let from_shard = PROFILE_SHARDS.read().get(key.id()).and_then(|shard| {
        shard
            .state
            .stats
            .iter()
            .find(|entry| entry.record.member_id == member_id)
            .cloned()
    });
    let from_local = crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .and_then(|board| board.self_stats.as_ref())
        .filter(|entry| entry.record.member_id == member_id)
        .cloned();
    match (from_shard, from_local) {
        (Some(s), Some(l)) => {
            if s.record.version > l.record.version
                || (s.record.version == l.record.version && s.record.updated_at >= l.record.updated_at)
            {
                Some(s)
            } else {
                Some(l)
            }
        }
        (Some(s), None) => Some(s),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    }
}

/// Return `(topic_count, reply_count)` for `member_id` on `owner` (reactive),
/// defaulting to `(0, 0)` when no stats record has been published yet.
pub fn stats_for(owner: KeySetId, member_id: MemberId) -> (u32, u32) {
    stats_entry_for(owner, member_id)
        .map(|entry| (entry.record.topic_count, entry.record.reply_count))
        .unwrap_or((0, 0))
}

/// Non-reactive peek of a member's current stats entry.
pub fn stats_entry_peek(owner: KeySetId, member_id: MemberId) -> Option<ProfileStatsEntryV1> {
    let bucket = profile_shard_bucket(&member_id);
    let key = profile_shard_key(owner, bucket);
    let from_shard = PROFILE_SHARDS.peek().get(key.id()).and_then(|shard| {
        shard
            .state
            .stats
            .iter()
            .find(|entry| entry.record.member_id == member_id)
            .cloned()
    });
    let from_local = crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .and_then(|board| board.self_stats.as_ref())
        .filter(|entry| entry.record.member_id == member_id)
        .cloned();
    match (from_shard, from_local) {
        (Some(s), Some(l)) => {
            if s.record.version > l.record.version
                || (s.record.version == l.record.version && s.record.updated_at >= l.record.updated_at)
            {
                Some(s)
            } else {
                Some(l)
            }
        }
        (Some(s), None) => Some(s),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    }
}

/// Publish a signed stats update into the member's deterministic profile shard.
async fn record_stats_entry(owner: KeySetId, entry: ProfileStatsEntryV1) -> Result<(), String> {
    let member_id = entry.record.member_id;
    let bucket = profile_shard_bucket(&member_id);
    let params = ProfileShardParametersV1::new(owner, bucket);
    let key = profile_shard_key(owner, bucket);
    let contract_id = *key.id();
    let owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner)
        .or_else(|| {
            PROFILE_SHARDS
                .peek()
                .get(&contract_id)
                .and_then(|board| board.state.owner_keys.clone())
        })
        .ok_or_else(|| "missing board owner verifying keys for profile shard".to_string())?;
    entry.verify(&params, &owner_keys)?;

    let (already_synced, mut next_state) = PROFILE_SHARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, ProfileStateV1::default()));
    let delta = ProfileDeltaV1 {
        owner_keys: Some(owner_keys),
        entries: Vec::new(),
        mail_addresses: Vec::new(),
        avatars: Vec::new(),
        stats: vec![entry],
    };
    next_state
        .apply_delta(&params, &delta)
        .map_err(|error| format!("apply profile stats delta failed: {error}"))?;
    if let Ok(mut pending) = PENDING_PROFILE_SHARDS.lock() {
        pending.remove(&contract_id);
    }
    let now = now_ms();
    PROFILE_SHARDS.with_mut(|shards| {
        let board = shards.entry(contract_id).or_insert(ProfileShardBoard {
            params: params.clone(),
            state: ProfileStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_profile_shards(contract_id);

    #[cfg(feature = "no-sync")]
    {
        PROFILE_SHARDS.with_mut(|shards| {
            if let Some(board) = shards.get_mut(&contract_id) {
                board.synced = true;
                board.dirty = false;
            }
        });
        let _ = (already_synced, key, owner, bucket, next_state);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    if already_synced {
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(&delta).into()),
        }))
        .await
        .map_err(|error| format!("send profile stats delta failed: {error}"))
    } else {
        let contract = profile_shard_contract(owner, bucket).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put profile shard for stats failed: {error}"))
    }
}

/// Adjust the current user's own `(topic_count, reply_count)` by signed deltas
/// (e.g. `(+1, 0)` on new topic, `(0, +1)` on new reply, `(-1, 0)` or `(0, -1)`
/// on own deletion) and publish to `profile-contract`.
pub async fn bump_own_stats(owner: KeySetId, topic_delta: i32, reply_delta: i32) {
    let Some((self_sk, board_snapshot)) = crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .filter(|b| !b.spectator)
        .map(|b| (b.self_sk.clone(), b.clone()))
    else {
        return;
    };
    let self_vk = self_sk.verifying_key();
    let self_id = MemberId::from(&self_vk);
    let existing = stats_entry_peek(owner, self_id);
    let (base_topics, base_replies, next_version) = match existing {
        Some(e) => (
            e.record.topic_count,
            e.record.reply_count,
            e.record.version.saturating_add(1),
        ),
        None => {
            // Note: `estimate_local_own_stats` already reflects the just-published
            // local topic/reply if it was inserted into local state; subtract any
            // positive delta before re-applying so we never double-count.
            let (est_t, est_r) = estimate_local_own_stats(&board_snapshot, self_id);
            let adj_t = if topic_delta > 0 {
                est_t.saturating_sub(topic_delta as u32)
            } else {
                est_t
            };
            let adj_r = if reply_delta > 0 {
                est_r.saturating_sub(reply_delta as u32)
            } else {
                est_r
            };
            (adj_t, adj_r, 1)
        }
    };
    let apply_delta = |base: u32, delta: i32| -> u32 {
        if delta >= 0 {
            base.saturating_add(delta as u32)
        } else {
            base.saturating_sub(delta.unsigned_abs())
        }
        .min(fora_core::board_state::profiles::MAX_MEMBER_STATS_COUNT)
    };
    let next_topics = apply_delta(base_topics, topic_delta);
    let next_replies = apply_delta(base_replies, reply_delta);
    let record = MemberStatsRecordV1 {
        member_id: self_id,
        topic_count: next_topics,
        reply_count: next_replies,
        version: next_version,
        updated_at: now_ms(),
    };
    let proof = crate::components::app::member_contract::build_member_proof(owner, &self_vk);
    let entry = ProfileStatsEntryV1::new_self(record, &self_sk, proof);
    crate::components::app::BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            board.self_stats = Some(entry.clone());
        }
    });
    let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
    if let Err(err) = record_stats_entry(owner, entry).await {
        dioxus::logger::tracing::debug!("Failed to publish updated own stats for {owner}: {err}");
    }
}

/// Owner/Admin moderation action: override/reconcile any member's `(topic_count, reply_count)`
/// in `profile-contract`.
pub async fn moderator_override_stats(
    owner: KeySetId,
    target_member: MemberId,
    topic_count: u32,
    reply_count: u32,
) -> Result<(), String> {
    let (signing_sk, admin_proof, ownership_transfers) = {
        let boards = crate::components::app::BOARDS.peek();
        let board = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not found".to_string())?;
        if board.spectator {
            return Err("Moderators only.".to_string());
        }
        let is_owner = board.is_active_owner();
        let is_admin = board.is_active_admin();
        if !is_owner && !is_admin {
            return Err(
                "Only the forum owner or an admin can reconcile member counters.".to_string(),
            );
        }
        let sk = if is_owner {
            board.management_signer().0
        } else {
            board.self_sk.clone()
        };
        let signer_id = sk.member_id();
        let proof = fora_core::board_state::roles::admin_authority_proof(
            &board.board_state,
            &signer_id,
        );
        let transfers = board.board_state.ownership.transfers.clone();
        (sk, proof, transfers)
    };
    let existing = stats_entry_peek(owner, target_member);
    let next_version = existing
        .as_ref()
        .map(|e| e.record.version.saturating_add(1))
        .unwrap_or(1);
    let record = MemberStatsRecordV1 {
        member_id: target_member,
        topic_count: topic_count.min(fora_core::board_state::profiles::MAX_MEMBER_STATS_COUNT),
        reply_count: reply_count.min(fora_core::board_state::profiles::MAX_MEMBER_STATS_COUNT),
        version: next_version,
        updated_at: now_ms(),
    };
    let entry = ProfileStatsEntryV1::new_moderator_override(
        record,
        &signing_sk,
        admin_proof,
        ownership_transfers,
    );
    record_stats_entry(owner, entry).await
}

/// Mathematically certain inconsistency detected locally against the board's
/// section indexes (zero extra network fetches).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatsInconsistency {
    pub declared_topics: u32,
    pub declared_replies: u32,
    pub max_possible_topics: u32,
    pub max_possible_replies: u32,
}

/// Detect mathematically impossible declared counters for `member_id` on `board`
/// using only the board's already-loaded section topic indexes.
///
/// To avoid false positives on forums with role-restricted sections that the
/// current viewer cannot read, over-reporting checks are skipped whenever the
/// board contains any restricted section inaccessible to the viewer.
pub fn stats_inconsistency_for(
    board: &crate::board_data::BoardData,
    member_id: MemberId,
) -> Option<StatsInconsistency> {
    let entry = stats_entry_for(board.owner_vk, member_id)?;
    let declared_topics = entry.record.topic_count;
    let declared_replies = entry.record.reply_count;
    if declared_topics == 0 && declared_replies == 0 {
        return None;
    }
    // Skip if board has restricted sections the viewer cannot read (the author
    // might have legitimate posts inside those hidden sections).
    let viewer_id = MemberId::from(&board.self_sk.verifying_key());
    let viewer_is_owner = !board.spectator && board.is_active_owner();
    let viewer_is_admin = !board.spectator && board.is_active_admin();
    let has_unreadable_restricted = board.board_state.sections.sections.iter().any(|s| {
        if s.section.deleted || s.section.allowed_roles.is_empty() {
            return false;
        }
        if viewer_is_owner || viewer_is_admin {
            return false;
        }
        let viewer_roles = board.board_state.roles.active_roles_of(&viewer_id);
        !s.section
            .allowed_roles
            .iter()
            .any(|rid| viewer_roles.iter().any(|r| r.id == *rid))
    });
    if has_unreadable_restricted {
        return None;
    }

    let mut total_topics = 0u32;
    let mut total_replies = 0u32;
    for te in &board.board_state.topics.entries {
        if board.board_state.topics.is_hidden(&te.entry.topic_id) {
            continue;
        }
        total_topics = total_topics.saturating_add(1);
        let rc = board
            .board_state
            .topics
            .activity_for(&te.entry.topic_id)
            .map(|a| a.activity.reply_count)
            .unwrap_or(0);
        total_replies = total_replies.saturating_add(rc);
    }

    // Small grace margin (+5) avoids false alarms from brief propagation delays
    // or recently deleted posts.
    let topics_impossible = declared_topics > total_topics.saturating_add(5);
    let replies_impossible = declared_replies > total_replies.saturating_add(5);
    if topics_impossible || replies_impossible {
        Some(StatsInconsistency {
            declared_topics,
            declared_replies,
            max_possible_topics: total_topics,
            max_possible_replies: total_replies,
        })
    } else {
        None
    }
}

/// Summary row produced by the Owner/Admin counter audit across all loaded topics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberStatsAuditRow {
    pub member_id: MemberId,
    pub declared_topics: u32,
    pub declared_replies: u32,
    pub observed_topics: u32,
    pub observed_replies: u32,
}

/// Compute exact observed `(topics, replies)` per member across all topics in
/// `board` whose parts are loaded in `TOPIC_CACHE`, and return every member
/// whose declared `profile-contract` counters differ from observed values.
pub fn compute_board_stats_audit(
    board: &crate::board_data::BoardData,
) -> (usize, usize, Vec<MemberStatsAuditRow>) {
    let merged = board.clone().with_merged_topics();
    let owner = board.owner_vk;
    let mut observed: HashMap<MemberId, (u32, u32)> = HashMap::new();
    let mut total_parts = 0usize;
    let mut loaded_parts = 0usize;

    for te in &merged.board_state.topics.entries {
        let tid = te.entry.topic_id;
        if merged.board_state.topics.is_hidden(&tid) {
            continue;
        }
        observed.entry(te.entry.author).or_default().0 += 1;
        let max_part = merged.board_state.topics.part_of(&tid);
        for part in 0..=max_part {
            total_parts += 1;
            if let Some(state) =
                crate::components::app::topic_contract::topic_state_peek(owner, tid, part)
            {
                if state.is_loaded() {
                    loaded_parts += 1;
                }
                for (pid, post) in state.posts() {
                    if !state.is_deleted(*pid) {
                        observed.entry(post.post.author).or_default().1 += 1;
                    }
                }
            }
        }
    }

    // Collect all members who either have observed posts or declared stats.
    let mut all_members: HashSet<MemberId> = observed.keys().copied().collect();
    {
        let shards = PROFILE_SHARDS.peek();
        for shard in shards.values().filter(|s| s.params.owner == owner) {
            for s in &shard.state.stats {
                all_members.insert(s.record.member_id);
            }
        }
    }

    let mut rows = Vec::new();
    for mid in all_members {
        let (obs_t, obs_r) = observed.get(&mid).copied().unwrap_or((0, 0));
        let (dec_t, dec_r) = stats_entry_peek(owner, mid)
            .map(|e| (e.record.topic_count, e.record.reply_count))
            .unwrap_or((0, 0));
        if dec_t != obs_t || dec_r != obs_r {
            rows.push(MemberStatsAuditRow {
                member_id: mid,
                declared_topics: dec_t,
                declared_replies: dec_r,
                observed_topics: obs_t,
                observed_replies: obs_r,
            });
        }
    }
    rows.sort_by_key(|r| {
        let diff = r.declared_topics.abs_diff(r.observed_topics)
            + r.declared_replies.abs_diff(r.observed_replies);
        (std::cmp::Reverse(diff), r.member_id)
    });
    (loaded_parts, total_parts, rows)
}
