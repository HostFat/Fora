//! Local Time Machine: automatic IndexedDB forum snapshots + sudden
//! mass-deletion detection & freeze + export + 1-Click Fork from healthy snapshot.
//!
//! Protects communities even against an owner or compromised admin wiping
//! sections/topics without notice: as long as a client had a healthy local
//! snapshot stored in IndexedDB, the healthy snapshot is frozen instead of
//! being overwritten by the wiped state, enabling a 1-Click Community Fork on
//! public forums (or encrypted-at-origin snapshot export on private forums).

use crate::board_data::BoardData;
use crate::components::app::{topic_contract, BOARDS};
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::KeySetId;
use freenet_stdlib::prelude::serde_json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

const SNAPSHOT_VERSION: u16 = 1;
const MIN_REFRESH_SPACING_MS: i64 = 15_000;
const MAX_SNAPSHOT_SECTIONS: usize = 128;
const MAX_SNAPSHOT_TOPICS: usize = 200;
const MAX_SNAPSHOT_REPLIES_PER_TOPIC: usize = 50;
const MAX_SNAPSHOT_MEMBERS: usize = 500;
const MAX_PERSISTED_FORUMS: usize = 20;
const MAX_DELEGATE_PAYLOAD_BYTES: usize = 512 * 1024;
const MAX_DELEGATE_PAYLOAD_BYTES_HOSTED: usize = 128 * 1024;
const DELEGATE_PERSIST_DEBOUNCE_MS: u64 = 90_000;

pub(crate) const fn effective_delegate_payload_budget(is_remote_gateway: bool) -> usize {
    if is_remote_gateway {
        MAX_DELEGATE_PAYLOAD_BYTES_HOSTED
    } else {
        MAX_DELEGATE_PAYLOAD_BYTES
    }
}

static TIME_MACHINE_LOADED: AtomicBool = AtomicBool::new(false);
static DELEGATE_PERSIST_GEN: AtomicU64 = AtomicU64::new(0);
static DELEGATE_PERSIST_PENDING: AtomicBool = AtomicBool::new(false);

pub fn is_time_machine_loaded() -> bool {
    TIME_MACHINE_LOADED.load(Ordering::SeqCst)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedForumTimeMachineV1 {
    #[serde(default)]
    records: BTreeMap<String, BoardTimeMachineRecord>,
}

/// Apply Forum Time Machine snapshots persisted in `chat_delegate` (survives
/// Freenet's opaque-origin sandboxed iframe where IndexedDB is blocked).
/// Accepts both compact `FTM1` (CBOR+LZ4) blobs and legacy JSON blobs.
pub fn apply_persisted_time_machine(raw: Option<Vec<u8>>) {
    TIME_MACHINE_LOADED.store(true, Ordering::SeqCst);
    let Some(bytes) = raw else {
        return;
    };
    let Ok(loaded) =
        crate::util::compact_codec::decode_compact_or_json::<PersistedForumTimeMachineV1>(&bytes)
    else {
        return;
    };
    TIME_MACHINE_RECORDS.with_mut(|map| {
        for (b58, mut rec) in loaded.records {
            if let Ok(owner) = KeySetId::from_base58(&b58) {
                if let Ok(mut h) = HYDRATED_BOARDS.lock() {
                    h.insert(b58.clone());
                }
                // Always keep the persisted healthy snapshot intact, but require
                // the live synced board to re-confirm any alert so stale partial-
                // hydration alerts never flash after a reload.
                rec.alert = None;
                let should_insert = match map.get(&owner) {
                    None => true,
                    Some(existing) => {
                        existing.alert.is_none()
                            && rec.healthy.captured_at_ms > existing.healthy.captured_at_ms
                    }
                };
                if should_insert {
                    map.insert(owner, rec);
                }
            }
        }
    });
}

fn encode_persisted_time_machine_budgeted(
    mut entries: Vec<(String, BoardTimeMachineRecord)>,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    entries.sort_by(|a, b| {
        b.1.alert
            .is_some()
            .cmp(&a.1.alert.is_some())
            .then_with(|| b.1.healthy.captured_at_ms.cmp(&a.1.healthy.captured_at_ms))
    });
    entries.truncate(MAX_PERSISTED_FORUMS);
    // Strip `previous` before delegate persistence to halve storage size while keeping
    // the frozen `healthy` baseline and any active `alert` intact.
    for (_, rec) in &mut entries {
        rec.previous = None;
    }

    let try_encode = |list: &[(String, BoardTimeMachineRecord)]| -> Option<Vec<u8>> {
        let payload = PersistedForumTimeMachineV1 {
            records: list.iter().cloned().collect(),
        };
        crate::util::compact_codec::encode_compact(&payload).ok()
    };

    let mut bytes = try_encode(&entries)?;
    if bytes.len() <= max_bytes {
        return Some(bytes);
    }

    // Step 1: trim replies on non-alerted forums (10 -> 0 per topic).
    for cap in [10usize, 0usize] {
        for (_, rec) in &mut entries {
            if rec.alert.is_none() {
                for t in &mut rec.healthy.topics {
                    if t.replies.len() > cap {
                        let drop_n = t.replies.len() - cap;
                        t.replies.drain(0..drop_n);
                    }
                }
            }
        }
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }

    // Step 2: trim topics on non-alerted forums (60 -> 25).
    for cap in [60usize, 25usize] {
        for (_, rec) in &mut entries {
            if rec.alert.is_none() && rec.healthy.topics.len() > cap {
                rec.healthy.topics.truncate(cap);
            }
        }
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }

    // Step 3: drop oldest non-alerted forums one by one (always preserving alerted forums).
    while entries.len() > 1 && entries.last().is_some_and(|(_, r)| r.alert.is_none()) {
        entries.pop();
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }

    // Step 4: extreme fallback if alerted forums alone exceed budget — trim replies/topics
    // progressively while keeping forum metadata, sections, and recent topic headers.
    for cap in [10usize, 0usize] {
        for (_, rec) in &mut entries {
            for t in &mut rec.healthy.topics {
                if t.replies.len() > cap {
                    let drop_n = t.replies.len() - cap;
                    t.replies.drain(0..drop_n);
                }
            }
        }
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }
    for cap in [60usize, 25usize, 10usize] {
        for (_, rec) in &mut entries {
            if rec.healthy.topics.len() > cap {
                rec.healthy.topics.truncate(cap);
            }
        }
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }

    Some(bytes)
}

fn flush_time_machine_to_delegate_now() {
    #[cfg(not(feature = "no-sync"))]
    {
        let entries: Vec<(String, BoardTimeMachineRecord)> = TIME_MACHINE_RECORDS
            .peek()
            .iter()
            .map(|(owner, rec)| (owner.to_base58(), rec.clone()))
            .collect();
        let budget = effective_delegate_payload_budget(crate::util::is_running_on_remote_gateway());
        if let Some(bytes) = encode_persisted_time_machine_budgeted(entries, budget) {
            crate::util::safe_spawn_local(async move {
                crate::components::app::chat_delegate::store_auxiliary_key(
                    crate::components::app::chat_delegate::TIME_MACHINE_STORAGE_KEY,
                    bytes,
                )
                .await;
            });
        }
    }
}

/// Schedule a delegate write for Forum Time Machine snapshots.
/// - `urgent == true` (first snapshot, alert triggered/cleared, alert dismissed): flush immediately.
/// - `urgent == false` (routine snapshot refresh): coalesce writes over `DELEGATE_PERSIST_DEBOUNCE_MS`.
fn persist_time_machine_to_delegate(urgent: bool) {
    #[cfg(not(feature = "no-sync"))]
    {
        if urgent {
            DELEGATE_PERSIST_GEN.fetch_add(1, Ordering::SeqCst);
            DELEGATE_PERSIST_PENDING.store(false, Ordering::SeqCst);
            flush_time_machine_to_delegate_now();
            return;
        }
        if DELEGATE_PERSIST_PENDING.swap(true, Ordering::SeqCst) {
            return;
        }
        let gen = DELEGATE_PERSIST_GEN.load(Ordering::SeqCst);
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(std::time::Duration::from_millis(DELEGATE_PERSIST_DEBOUNCE_MS))
                .await;
            if DELEGATE_PERSIST_GEN.load(Ordering::SeqCst) != gen {
                return;
            }
            DELEGATE_PERSIST_PENDING.store(false, Ordering::SeqCst);
            flush_time_machine_to_delegate_now();
        });
    }
    #[cfg(feature = "no-sync")]
    {
        let _ = urgent;
    }
}

#[cfg(target_arch = "wasm32")]
const IDB_NAME: &str = "fora_time_machine_v1";
#[cfg(target_arch = "wasm32")]
const IDB_STORE: &str = "snapshots";

pub static TIME_MACHINE_RECORDS: GlobalSignal<HashMap<KeySetId, BoardTimeMachineRecord>> =
    Global::new(HashMap::new);

static HYDRATED_BOARDS: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static HYDRATING_BOARDS: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Debounce map tracking when a potential mass-deletion drop was first observed
/// with all relevant section contracts fully synced (`owner -> first_seen_ms`),
/// preventing transient false positives during rapid refreshes or reconnects.
static PENDING_MASS_DELETION_SINCE: LazyLock<Mutex<HashMap<KeySetId, i64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
const MASS_DELETION_CONFIRM_MS: i64 = 2_500;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineSectionSnapshot {
    pub id: [u8; 32],
    pub name: String,
    pub description: String,
    pub color: String,
    #[serde(default)]
    pub icon: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineMemberSnapshot {
    pub member_id: [u8; 32],
    pub nickname: String,
    pub was_owner: bool,
    pub topic_count: u32,
    pub reply_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineReplySnapshot {
    pub message_id: [u8; 32],
    pub author_id: [u8; 32],
    pub author_name: String,
    pub content: String,
    pub created_at: i64,
    #[serde(default)]
    pub edited: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineTopicSnapshot {
    pub topic_id: [u8; 32],
    pub section_id: [u8; 32],
    pub title: String,
    pub body: String,
    pub author_id: [u8; 32],
    pub author_name: String,
    pub created_at: i64,
    pub last_activity_ms: i64,
    #[serde(default)]
    pub edited: bool,
    pub reply_count: u32,
    #[serde(default)]
    pub replies: Vec<TimeMachineReplySnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardTimeMachineSnapshotV1 {
    pub version: u16,
    pub board_owner: [u8; 32],
    pub board_name: String,
    pub board_description: String,
    pub is_private: bool,
    pub owner_id: [u8; 32],
    pub owner_name: String,
    pub captured_at_ms: i64,
    pub active_section_count: usize,
    pub active_topic_count: usize,
    pub active_member_count: usize,
    #[serde(default)]
    pub sections: Vec<TimeMachineSectionSnapshot>,
    #[serde(default)]
    pub members: Vec<TimeMachineMemberSnapshot>,
    #[serde(default)]
    pub topics: Vec<TimeMachineTopicSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MassDeletionAlert {
    pub detected_at_ms: i64,
    pub prev_sections: usize,
    pub cur_sections: usize,
    pub prev_topics: usize,
    pub cur_topics: usize,
    pub snapshot_captured_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardTimeMachineRecord {
    pub healthy: BoardTimeMachineSnapshotV1,
    #[serde(default)]
    pub previous: Option<BoardTimeMachineSnapshotV1>,
    #[serde(default)]
    pub alert: Option<MassDeletionAlert>,
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn unseal_text(
    bd: &BoardData,
    sealed: &fora_core::board_state::privacy::SealedBytes,
) -> Option<String> {
    crate::util::ecies::unseal_bytes_with_secrets(sealed, &bd.secrets)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).to_string())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Pure mass-deletion detector comparing the last known healthy snapshot against live state.
pub fn evaluate_mass_deletion(
    healthy: &BoardTimeMachineSnapshotV1,
    live: &BoardTimeMachineSnapshotV1,
    detected_at_ms: i64,
) -> Option<MassDeletionAlert> {
    let topic_drop = healthy.active_topic_count >= 3
        && live.active_topic_count.saturating_mul(100)
            <= healthy.active_topic_count.saturating_mul(60);
    let section_drop = healthy.active_section_count >= 2
        && live.active_section_count.saturating_mul(100)
            <= healthy.active_section_count.saturating_mul(50);
    let wiped_to_zero = (healthy.active_topic_count >= 1 || healthy.active_section_count >= 1)
        && live.active_topic_count == 0
        && live.active_section_count == 0;

    if topic_drop || section_drop || wiped_to_zero {
        Some(MassDeletionAlert {
            detected_at_ms,
            prev_sections: healthy.active_section_count,
            cur_sections: live.active_section_count,
            prev_topics: healthy.active_topic_count,
            cur_topics: live.active_topic_count,
            snapshot_captured_at_ms: healthy.captured_at_ms,
        })
    } else {
        None
    }
}

/// Capture a local snapshot from a loaded (and topic/section-merged) `BoardData`.
pub fn capture_live_snapshot(board_data: &BoardData) -> BoardTimeMachineSnapshotV1 {
    let merged = board_data.clone().with_merged_topics();
    let cfg = &merged.board_state.configuration.configuration;
    let is_private = cfg.privacy_mode != PrivacyMode::Public;
    let owner_vk = merged.owner_vk;
    let board_name = merged.display_name();
    let board_description = cfg
        .display
        .description
        .as_ref()
        .and_then(|d| unseal_text(&merged, d))
        .unwrap_or_default();
    let owner_id = merged.owner_id();
    let nick_for = |mid: MemberId| -> String {
        merged
            .display_nickname(mid)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                let b58 = bs58::encode(mid.as_bytes()).into_string();
                b58.chars().take(10).collect()
            })
    };
    let owner_name = nick_for(owner_id);

    let active_sections: Vec<_> = merged
        .board_state
        .sections
        .sections
        .iter()
        .filter(|s| !s.section.deleted && !s.section.is_group && !s.section.hidden)
        .collect();
    let active_section_count = active_sections.len();
    let sections = active_sections
        .into_iter()
        .take(MAX_SNAPSHOT_SECTIONS)
        .map(|s| TimeMachineSectionSnapshot {
            id: *s.section.id.as_bytes(),
            name: truncate_utf8(&s.section.name, 100),
            description: truncate_utf8(s.section.description.as_deref().unwrap_or(""), 240),
            color: s.section.color.clone(),
            icon: s.section.icon.clone(),
        })
        .collect();

    let mut member_set: HashSet<MemberId> = HashSet::new();
    member_set.insert(owner_id);
    for m in &merged.board_state.members.members {
        member_set.insert(m.member.id());
    }
    for a in &merged.board_state.admin.admins {
        member_set.insert(a.admin.id());
    }
    let visible_topics: Vec<_> = merged
        .board_state
        .topics
        .entries
        .iter()
        .filter(|e| !merged.board_state.topics.is_hidden(&e.entry.topic_id))
        .cloned()
        .collect();
    let active_topic_count = visible_topics.len();
    for t in &visible_topics {
        member_set.insert(t.entry.author);
    }
    let active_member_count = member_set.len();

    let mut members: Vec<TimeMachineMemberSnapshot> = member_set
        .into_iter()
        .take(MAX_SNAPSHOT_MEMBERS)
        .map(|mid| {
            let (tc, rc) = crate::components::app::profile_contract::stats_entry_peek(owner_vk, mid)
                .map(|e| (e.record.topic_count, e.record.reply_count))
                .unwrap_or((0, 0));
            TimeMachineMemberSnapshot {
                member_id: *mid.as_bytes(),
                nickname: truncate_utf8(&nick_for(mid), 64),
                was_owner: mid == owner_id,
                topic_count: tc,
                reply_count: rc,
            }
        })
        .collect();
    members.sort_by(|a, b| a.member_id.cmp(&b.member_id));

    let mut sorted_topics = visible_topics;
    sorted_topics.sort_by(|a, b| b.entry.created_at.cmp(&a.entry.created_at));
    sorted_topics.truncate(MAX_SNAPSHOT_TOPICS);

    let mut topics = Vec::with_capacity(sorted_topics.len());
    for entry in sorted_topics {
        let tid = entry.entry.topic_id;
        let orig_sec = merged
            .board_state
            .topics
            .section_of(&tid)
            .0
            .or(entry.entry.section)
            .unwrap_or_else(|| MessageId::from_bytes([0u8; 32]));
        let mut title = unseal_text(&merged, &entry.entry.title)
            .map(|s| truncate_utf8(&s, 200))
            .unwrap_or_else(|| "Untitled topic".to_string());
        let mut body = unseal_text(&merged, &entry.entry.preview)
            .map(|s| truncate_utf8(&s, 4096))
            .unwrap_or_default();
        let mut edited = false;
        let mut replies: Vec<TimeMachineReplySnapshot> = Vec::new();
        let mut last_activity_ms = entry.entry.created_at;

        if let Some(head) = topic_contract::topic_head(owner_vk, tid) {
            if let Some(header) = &head.header {
                if let Some(t) = unseal_text(&merged, &header.header.title) {
                    if !t.trim().is_empty() {
                        title = truncate_utf8(&t, 200);
                    }
                }
                if let Some(b) = unseal_text(&merged, &header.header.body) {
                    body = truncate_utf8(&b, 8192);
                }
                if head
                    .latest_action(header.header.id(), fora_topic_core::TopicActionKind::Edit)
                    .is_some()
                {
                    edited = true;
                }
            }
            let mut post_list: Vec<_> = head.posts.values().cloned().collect();
            post_list.sort_by_key(|p| (p.post.created_at, p.post.id()));
            for p in post_list.into_iter().take(MAX_SNAPSHOT_REPLIES_PER_TOPIC) {
                let pid = p.post.id();
                if head.is_purged(pid)
                    || head
                        .latest_action(pid, fora_topic_core::TopicActionKind::Delete)
                        .is_some()
                {
                    continue;
                }
                let text = unseal_text(&merged, &p.post.content)
                    .map(|s| truncate_utf8(&s, 4096))
                    .unwrap_or_default();
                if text.trim().is_empty() {
                    continue;
                }
                let post_edited = head
                    .latest_action(pid, fora_topic_core::TopicActionKind::Edit)
                    .is_some();
                last_activity_ms = last_activity_ms.max(p.post.created_at);
                replies.push(TimeMachineReplySnapshot {
                    message_id: *pid.as_bytes(),
                    author_id: *p.post.author.as_bytes(),
                    author_name: truncate_utf8(&nick_for(p.post.author), 64),
                    content: text,
                    created_at: p.post.created_at,
                    edited: post_edited,
                });
            }
        }

        topics.push(TimeMachineTopicSnapshot {
            topic_id: *tid.as_bytes(),
            section_id: *orig_sec.as_bytes(),
            title,
            body,
            author_id: *entry.entry.author.as_bytes(),
            author_name: truncate_utf8(&nick_for(entry.entry.author), 64),
            created_at: entry.entry.created_at,
            last_activity_ms,
            edited,
            reply_count: replies.len() as u32,
            replies,
        });
    }

    BoardTimeMachineSnapshotV1 {
        version: SNAPSHOT_VERSION,
        board_owner: owner_vk.to_bytes(),
        board_name: truncate_utf8(&board_name, 100),
        board_description: truncate_utf8(&board_description, 240),
        is_private,
        owner_id: *owner_id.as_bytes(),
        owner_name: truncate_utf8(&owner_name, 64),
        captured_at_ms: now_ms(),
        active_section_count,
        active_topic_count,
        active_member_count,
        sections,
        members,
        topics,
    }
}

/// Apply a live observation against the current in-memory record (pure state transition).
pub fn apply_observation_to_record(
    existing: Option<BoardTimeMachineRecord>,
    live: BoardTimeMachineSnapshotV1,
    now_ms_val: i64,
) -> (Option<BoardTimeMachineRecord>, bool) {
    let live_non_empty = live.active_section_count > 0 || live.active_topic_count > 0;
    match existing {
        None => {
            if !live_non_empty {
                return (None, false);
            }
            (
                Some(BoardTimeMachineRecord {
                    healthy: live,
                    previous: None,
                    alert: None,
                }),
                true,
            )
        }
        Some(mut rec) => {
            if let Some(alert) = evaluate_mass_deletion(&rec.healthy, &live, now_ms_val) {
                let changed = rec.alert.as_ref().is_none_or(|a| {
                    a.cur_sections != alert.cur_sections || a.cur_topics != alert.cur_topics
                });
                // FREEZE `rec.healthy` so wiped state NEVER overwrites the last healthy snapshot!
                rec.alert = Some(alert);
                (Some(rec), changed)
            } else {
                let mut changed = false;
                if rec.alert.take().is_some() {
                    changed = true;
                }
                let counts_changed = rec.healthy.active_section_count != live.active_section_count
                    || rec.healthy.active_topic_count != live.active_topic_count
                    || rec.healthy.active_member_count != live.active_member_count;
                let stale = now_ms_val.saturating_sub(rec.healthy.captured_at_ms) >= MIN_REFRESH_SPACING_MS;
                if live_non_empty && (counts_changed || stale) {
                    rec.previous = Some(rec.healthy.clone());
                    rec.healthy = live;
                    changed = true;
                }
                (Some(rec), changed)
            }
        }
    }
}

/// True when the board and every active section that previously held healthy
/// topics have finished loading and syncing from the node, so a drop in visible
/// topic counts cannot be a partial-hydration artifact after a rapid refresh.
fn sections_ready_for_mass_deletion_check(
    bd: &BoardData,
    healthy: &BoardTimeMachineSnapshotV1,
) -> bool {
    if bd.is_awaiting_initial_sync() {
        return false;
    }
    if bd.board_state.mode == fora_core::board_state::BoardModeV1::SectionedTopicIndex {
        if !crate::components::app::section_contract::is_section_load_complete() {
            return false;
        }
        let active_sections: HashSet<[u8; 32]> = bd
            .board_state
            .sections
            .sections
            .iter()
            .filter(|s| !s.section.deleted && !s.section.is_group && !s.section.hidden)
            .map(|s| *s.section.id.as_bytes())
            .collect();
        let mut required_sections: HashSet<[u8; 32]> = HashSet::new();
        for t in &healthy.topics {
            if t.section_id != [0u8; 32] && active_sections.contains(&t.section_id) {
                required_sections.insert(t.section_id);
            }
        }
        for sec_bytes in required_sections {
            let sec_id = MessageId::from_bytes(sec_bytes);
            if !crate::components::app::section_contract::is_section_page0_ready_and_synced(
                bd.owner_vk,
                sec_id,
            ) {
                return false;
            }
        }
    }
    true
}

fn evaluate_guarded_observation(
    owner: KeySetId,
    bd: &BoardData,
    existing: Option<BoardTimeMachineRecord>,
    live: BoardTimeMachineSnapshotV1,
    now: i64,
) -> (Option<BoardTimeMachineRecord>, bool) {
    if let Some(ref rec) = existing {
        if evaluate_mass_deletion(&rec.healthy, &live, now).is_some() {
            if !sections_ready_for_mass_deletion_check(bd, &rec.healthy) {
                if let Ok(mut pending) = PENDING_MASS_DELETION_SINCE.lock() {
                    pending.remove(&owner);
                }
                // Keep the healthy snapshot frozen in RAM without flashing or
                // persisting a false-positive alert while sections are still loading.
                let mut quiet = rec.clone();
                quiet.alert = None;
                return (Some(quiet), false);
            }
            let first_seen = if let Ok(mut pending) = PENDING_MASS_DELETION_SINCE.lock() {
                let is_new = !pending.contains_key(&owner);
                let ts = *pending.entry(owner).or_insert(now);
                (ts, is_new)
            } else {
                (now, false)
            };
            if first_seen.1 {
                crate::util::safe_spawn_local(async move {
                    crate::util::sleep(std::time::Duration::from_millis(
                        (MASS_DELETION_CONFIRM_MS as u64) + 150,
                    ))
                    .await;
                    observe_board_for_time_machine(owner);
                });
            }
            if now.saturating_sub(first_seen.0) < MASS_DELETION_CONFIRM_MS {
                let mut quiet = rec.clone();
                quiet.alert = None;
                return (Some(quiet), false);
            }
        } else if let Ok(mut pending) = PENDING_MASS_DELETION_SINCE.lock() {
            pending.remove(&owner);
        }
    } else if let Ok(mut pending) = PENDING_MASS_DELETION_SINCE.lock() {
        pending.remove(&owner);
    }
    apply_observation_to_record(existing, live, now)
}

/// Observe a loaded forum and update / freeze its Time Machine snapshot (also hydrating IndexedDB).
pub fn observe_board_for_time_machine(owner: KeySetId) {
    let key_b58 = owner.to_base58();
    let Some(bd) = BOARDS.peek().map.get(&owner).cloned() else {
        return;
    };
    if bd.is_awaiting_initial_sync() {
        return;
    }
    let live = capture_live_snapshot(&bd);
    let now = now_ms();

    let needs_hydrate = {
        let hydrated = HYDRATED_BOARDS.lock().ok().is_some_and(|h| h.contains(&key_b58));
        if hydrated {
            false
        } else if let Ok(mut ing) = HYDRATING_BOARDS.lock() {
            ing.insert(key_b58.clone())
        } else {
            false
        }
    };

    if needs_hydrate {
        let key_clone = key_b58.clone();
        crate::util::safe_spawn_local(async move {
            let idb_rec = idb_load_record(&key_clone).await;
            if let Ok(mut h) = HYDRATED_BOARDS.lock() {
                h.insert(key_clone.clone());
            }
            if let Ok(mut ing) = HYDRATING_BOARDS.lock() {
                ing.remove(&key_clone);
            }
            let Some(current_bd) = BOARDS.peek().map.get(&owner).cloned() else {
                return;
            };
            if current_bd.is_awaiting_initial_sync() {
                if let Some(mut rec) = idb_rec {
                    rec.alert = None;
                    TIME_MACHINE_RECORDS.with_mut(|m| {
                        m.entry(owner).or_insert(rec);
                    });
                }
                return;
            }
            let current_live = capture_live_snapshot(&current_bd);
            let existing = TIME_MACHINE_RECORDS
                .peek()
                .get(&owner)
                .cloned()
                .or(idb_rec);
            let had_existing = existing.is_some();
            let prev_had_alert = existing.as_ref().is_some_and(|r| r.alert.is_some());
            let (next_opt, dirty) =
                evaluate_guarded_observation(owner, &current_bd, existing, current_live, now_ms());
            if let Some(next_rec) = next_opt {
                TIME_MACHINE_RECORDS.with_mut(|m| {
                    m.insert(owner, next_rec.clone());
                });
                if dirty {
                    let urgent = !had_existing || prev_had_alert != next_rec.alert.is_some();
                    persist_time_machine_to_delegate(urgent);
                    idb_save_record(&key_clone, &next_rec).await;
                }
            }
        });
        return;
    }

    let is_hydrated = HYDRATED_BOARDS.lock().ok().is_some_and(|h| h.contains(&key_b58));
    if !is_hydrated {
        return;
    }

    let existing = TIME_MACHINE_RECORDS.peek().get(&owner).cloned();
    let had_existing = existing.is_some();
    let prev_had_alert = existing.as_ref().is_some_and(|r| r.alert.is_some());
    let (next_opt, dirty) = evaluate_guarded_observation(owner, &bd, existing, live, now);
    if let Some(next_rec) = next_opt {
        if dirty {
            let urgent = !had_existing || prev_had_alert != next_rec.alert.is_some();
            TIME_MACHINE_RECORDS.with_mut(|m| {
                m.insert(owner, next_rec.clone());
            });
            persist_time_machine_to_delegate(urgent);
            crate::util::safe_spawn_local(async move {
                idb_save_record(&key_b58, &next_rec).await;
            });
        }
    }
}

/// User explicitly acknowledges an intentional cleanup and resets the baseline to live state.
pub fn dismiss_mass_deletion_alert(owner: KeySetId) {
    let Some(bd) = BOARDS.peek().map.get(&owner).cloned() else {
        return;
    };
    let live = capture_live_snapshot(&bd);
    let rec = BoardTimeMachineRecord {
        healthy: live,
        previous: TIME_MACHINE_RECORDS
            .peek()
            .get(&owner)
            .map(|r| r.healthy.clone()),
        alert: None,
    };
    TIME_MACHINE_RECORDS.with_mut(|m| {
        m.insert(owner, rec.clone());
    });
    persist_time_machine_to_delegate(true);
    let key_b58 = owner.to_base58();
    crate::util::safe_spawn_local(async move {
        idb_save_record(&key_b58, &rec).await;
    });
}

pub fn time_machine_record_for(owner: &KeySetId) -> Option<BoardTimeMachineRecord> {
    TIME_MACHINE_RECORDS.read().get(owner).cloned()
}

pub fn export_healthy_snapshot_download(owner: KeySetId) -> Result<(), String> {
    let rec = TIME_MACHINE_RECORDS
        .peek()
        .get(&owner)
        .cloned()
        .or_else(|| {
            BOARDS
                .peek()
                .map
                .get(&owner)
                .map(|bd| BoardTimeMachineRecord {
                    healthy: capture_live_snapshot(bd),
                    previous: None,
                    alert: None,
                })
        })
        .ok_or_else(|| "No local snapshot available yet for this forum.".to_string())?;
    let json = serde_json::to_string_pretty(&rec.healthy)
        .map_err(|e| format!("Failed to serialize snapshot: {e}"))?;

    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        let parts = js_sys::Array::new();
        parts.push(&wasm_bindgen::JsValue::from_str(&json));
        let opts = web_sys::BlobPropertyBag::new();
        opts.set_type("application/json;charset=utf-8");
        let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &opts)
            .map_err(|e| format!("Could not create snapshot blob: {e:?}"))?;
        let url = web_sys::Url::create_object_url_with_blob(&blob)
            .map_err(|e| format!("Could not create download link: {e:?}"))?;
        let document = web_sys::window()
            .and_then(|w| w.document())
            .ok_or("No browser document")?;
        let anchor: web_sys::HtmlAnchorElement = document
            .create_element("a")
            .map_err(|e| format!("Could not create download link: {e:?}"))?
            .dyn_into()
            .map_err(|_| "Anchor element cast failed")?;
        let safe_name: String = rec
            .healthy
            .board_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
            .collect();
        let date = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(rec.healthy.captured_at_ms)
            .unwrap_or(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH)
            .format("%Y-%m-%d")
            .to_string();
        let filename = format!("{}-healthy-snapshot-{date}.fora-snapshot.json", safe_name.trim_matches('-'));
        anchor.set_href(&url);
        anchor.set_download(&filename);
        let _ = anchor.set_attribute("style", "display:none");
        if let Some(body) = document.body() {
            let _ = body.append_child(&anchor);
            anchor.click();
            let _ = body.remove_child(&anchor);
        }
        let _ = web_sys::Url::revoke_object_url(&url);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = json;
    }
    Ok(())
}

// ── IndexedDB Persistence (wasm32) ───────────────────────────────────────────

#[cfg(target_arch = "wasm32")]
async fn idb_open() -> Option<web_sys::IdbDatabase> {
    use futures::channel::oneshot;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsCast;

    let window = web_sys::window()?;
    let factory = window.indexed_db().ok()??;
    let req = factory.open_with_u32(IDB_NAME, 1).ok()?;

    let on_upgrade = Closure::once(|evt: web_sys::Event| {
        if let Some(target) = evt.target() {
            if let Ok(open_req) = target.dyn_into::<web_sys::IdbOpenDbRequest>() {
                if let Ok(val) = open_req.result() {
                    if let Ok(db) = val.dyn_into::<web_sys::IdbDatabase>() {
                        if !db.object_store_names().contains(IDB_STORE) {
                            let _ = db.create_object_store(IDB_STORE);
                        }
                    }
                }
            }
        }
    });
    req.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));

    let (tx, rx) = oneshot::channel::<Option<web_sys::IdbDatabase>>();
    let tx_cell = std::rc::Rc::new(std::cell::RefCell::new(Some(tx)));
    let tx_ok = tx_cell.clone();
    let req_ok = req.clone();
    let on_ok = Closure::once(move |_: web_sys::Event| {
        let db = req_ok
            .result()
            .ok()
            .and_then(|v| v.dyn_into::<web_sys::IdbDatabase>().ok());
        if let Some(s) = tx_ok.borrow_mut().take() {
            let _ = s.send(db);
        }
    });
    let tx_err = tx_cell.clone();
    let on_err = Closure::once(move |_: web_sys::Event| {
        if let Some(s) = tx_err.borrow_mut().take() {
            let _ = s.send(None);
        }
    });
    req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref()));
    req.set_onerror(Some(on_err.as_ref().unchecked_ref()));

    let res = rx.await.ok().flatten();
    req.set_onupgradeneeded(None);
    req.set_onsuccess(None);
    req.set_onerror(None);
    drop(on_upgrade);
    drop(on_ok);
    drop(on_err);
    res
}

#[cfg(target_arch = "wasm32")]
async fn idb_load_record(board_key: &str) -> Option<BoardTimeMachineRecord> {
    use futures::channel::oneshot;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::{JsCast, JsValue};

    let db = idb_open().await?;
    let tx_idb = db
        .transaction_with_str_and_mode(IDB_STORE, web_sys::IdbTransactionMode::Readonly)
        .ok()?;
    let store = tx_idb.object_store(IDB_STORE).ok()?;
    let req = store.get(&JsValue::from_str(board_key)).ok()?;

    let (tx, rx) = oneshot::channel::<Option<String>>();
    let tx_cell = std::rc::Rc::new(std::cell::RefCell::new(Some(tx)));
    let tx_ok = tx_cell.clone();
    let req_ok = req.clone();
    let on_ok = Closure::once(move |_: web_sys::Event| {
        let raw = req_ok.result().ok().and_then(|v| v.as_string());
        if let Some(s) = tx_ok.borrow_mut().take() {
            let _ = s.send(raw);
        }
    });
    let tx_err = tx_cell.clone();
    let on_err = Closure::once(move |_: web_sys::Event| {
        if let Some(s) = tx_err.borrow_mut().take() {
            let _ = s.send(None);
        }
    });
    req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref()));
    req.set_onerror(Some(on_err.as_ref().unchecked_ref()));

    let json = rx.await.ok().flatten();
    req.set_onsuccess(None);
    req.set_onerror(None);
    drop(on_ok);
    drop(on_err);
    db.close();
    json.and_then(|s| serde_json::from_str::<BoardTimeMachineRecord>(&s).ok())
}

#[cfg(target_arch = "wasm32")]
async fn idb_save_record(board_key: &str, record: &BoardTimeMachineRecord) {
    use futures::channel::oneshot;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::{JsCast, JsValue};

    let Ok(json) = serde_json::to_string(record) else {
        return;
    };
    let Some(db) = idb_open().await else {
        return;
    };
    let Ok(tx_idb) = db.transaction_with_str_and_mode(IDB_STORE, web_sys::IdbTransactionMode::Readwrite) else {
        db.close();
        return;
    };
    let Ok(store) = tx_idb.object_store(IDB_STORE) else {
        db.close();
        return;
    };
    let Ok(req) = store.put_with_key(&JsValue::from_str(&json), &JsValue::from_str(board_key)) else {
        db.close();
        return;
    };

    let (tx, rx) = oneshot::channel::<()>();
    let tx_cell = std::rc::Rc::new(std::cell::RefCell::new(Some(tx)));
    let tx_ok = tx_cell.clone();
    let on_ok = Closure::once(move |_: web_sys::Event| {
        if let Some(s) = tx_ok.borrow_mut().take() {
            let _ = s.send(());
        }
    });
    let tx_err = tx_cell.clone();
    let on_err = Closure::once(move |_: web_sys::Event| {
        if let Some(s) = tx_err.borrow_mut().take() {
            let _ = s.send(());
        }
    });
    req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref()));
    req.set_onerror(Some(on_err.as_ref().unchecked_ref()));
    let _ = rx.await;
    req.set_onsuccess(None);
    req.set_onerror(None);
    drop(on_ok);
    drop(on_err);
    db.close();
}

#[cfg(not(target_arch = "wasm32"))]
async fn idb_load_record(_board_key: &str) -> Option<BoardTimeMachineRecord> {
    None
}

#[cfg(not(target_arch = "wasm32"))]
async fn idb_save_record(_board_key: &str, _record: &BoardTimeMachineRecord) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_snap(sections: usize, topics: usize, ts: i64) -> BoardTimeMachineSnapshotV1 {
        BoardTimeMachineSnapshotV1 {
            version: SNAPSHOT_VERSION,
            board_owner: [1u8; 32],
            board_name: "Test".to_string(),
            board_description: String::new(),
            is_private: false,
            owner_id: [2u8; 32],
            owner_name: "Alice".to_string(),
            captured_at_ms: ts,
            active_section_count: sections,
            active_topic_count: topics,
            active_member_count: 5,
            sections: Vec::new(),
            members: Vec::new(),
            topics: Vec::new(),
        }
    }

    #[test]
    fn mass_deletion_triggers_and_freezes_healthy_snapshot() {
        let healthy = mk_snap(4, 10, 1_000);
        // Normal cleanup (10 -> 9 topics, 4 -> 4 sections) does NOT alert
        assert!(evaluate_mass_deletion(&healthy, &mk_snap(4, 9, 2_000), 2_000).is_none());

        // >= 40% topic drop (10 -> 5 topics) DOES alert
        let dropped_topics = mk_snap(4, 5, 3_000);
        assert!(evaluate_mass_deletion(&healthy, &dropped_topics, 3_000).is_some());

        // >= 50% section drop (4 -> 2 sections) DOES alert
        let dropped_sections = mk_snap(2, 10, 4_000);
        assert!(evaluate_mass_deletion(&healthy, &dropped_sections, 4_000).is_some());

        // Wipe to zero from even small 1-section forum DOES alert
        assert!(evaluate_mass_deletion(&mk_snap(1, 1, 1_000), &mk_snap(0, 0, 5_000), 5_000).is_some());

        // Freeze behavior: `healthy` stays locked on 10 topics even when wiped state arrives!
        let rec = BoardTimeMachineRecord {
            healthy: healthy.clone(),
            previous: None,
            alert: None,
        };
        let (next, changed) = apply_observation_to_record(Some(rec), dropped_topics, 3_000);
        let next = next.unwrap();
        assert!(changed);
        assert!(next.alert.is_some());
        assert_eq!(next.healthy.active_topic_count, 10);
    }

    #[test]
    fn persisted_time_machine_strips_previous_respects_budget_and_preserves_alerts() {
        let mk_heavy_snap = |seed: u8, ts: i64| -> BoardTimeMachineSnapshotV1 {
            let mut snap = mk_snap(4, 30, ts);
            snap.board_owner = [seed; 32];
            snap.topics = (0..30)
                .map(|i| TimeMachineTopicSnapshot {
                    topic_id: [i as u8; 32],
                    section_id: [seed; 32],
                    title: format!("Topic {seed}-{i}"),
                    body: format!("Unique body content {} {}", seed, (i * 7919) % 10000),
                    author_id: [seed; 32],
                    author_name: "Bob".to_string(),
                    created_at: ts + i as i64,
                    last_activity_ms: ts + i as i64,
                    edited: false,
                    reply_count: 15,
                    replies: (0..15)
                        .map(|r| TimeMachineReplySnapshot {
                            message_id: [(i ^ r) as u8; 32],
                            author_id: [r as u8; 32],
                            author_name: "Carol".to_string(),
                            content: format!("Reply {seed}-{i}-{r} payload {}", (i * 31 + r * 97)),
                            created_at: ts + r as i64,
                            edited: false,
                        })
                        .collect(),
                })
                .collect();
            snap
        };

        let alerted_key = "alerted_forum_key".to_string();
        let alerted_rec = BoardTimeMachineRecord {
            healthy: mk_heavy_snap(1, 1_000),
            previous: Some(mk_heavy_snap(1, 500)),
            alert: Some(MassDeletionAlert {
                detected_at_ms: 2_000,
                prev_sections: 4,
                cur_sections: 1,
                prev_topics: 30,
                cur_topics: 2,
                snapshot_captured_at_ms: 1_000,
            }),
        };
        let mut entries = vec![(alerted_key.clone(), alerted_rec)];
        for idx in 2u8..=8u8 {
            entries.push((
                format!("normal_forum_{idx}"),
                BoardTimeMachineRecord {
                    healthy: mk_heavy_snap(idx, 10_000 + idx as i64),
                    previous: Some(mk_heavy_snap(idx, 5_000)),
                    alert: None,
                },
            ));
        }

        // Tight budget forces progressive trimming while preserving the alerted forum and stripping `previous`.
        let budget = 8 * 1024;
        let encoded = encode_persisted_time_machine_budgeted(entries, budget)
            .expect("budgeted encoding must succeed");
        assert!(
            encoded.len() <= budget,
            "encoded size {} exceeded budget {}",
            encoded.len(),
            budget
        );
        let decoded: PersistedForumTimeMachineV1 =
            crate::util::compact_codec::decode_compact_or_json(&encoded)
                .expect("compact payload must decode");
        assert!(
            decoded.records.contains_key(&alerted_key),
            "alerted forum must never be evicted"
        );
        for rec in decoded.records.values() {
            assert!(
                rec.previous.is_none(),
                "persisted delegate record must strip `previous`"
            );
        }
    }

    #[test]
    fn hosted_gateway_tightens_forum_time_machine_delegate_budget() {
        assert_eq!(
            effective_delegate_payload_budget(false),
            MAX_DELEGATE_PAYLOAD_BYTES
        );
        assert_eq!(
            effective_delegate_payload_budget(true),
            MAX_DELEGATE_PAYLOAD_BYTES_HOSTED
        );
        assert_eq!(MAX_DELEGATE_PAYLOAD_BYTES_HOSTED, 128 * 1024);
    }
}
